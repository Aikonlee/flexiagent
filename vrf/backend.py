"""Backends for VRF segmentation enforcement."""

import copy
import ipaddress
import json
import os
import subprocess
import tempfile
from collections import Counter
from typing import Protocol


class Backend(Protocol):
    def apply(self, vrfs):
        ...

    def read_back(self):
        ...


class NullBackend(Backend):
    """In-memory backend for deployments without an enforcement implementation."""

    def __init__(self):
        self._vrfs = []

    def apply(self, vrfs):
        self._vrfs = [
            {**vrf, "linuxTableId": vrf["vrfId"], "vppTableId": vrf["vrfId"]}
            for vrf in vrfs
        ]

    def read_back(self):
        return self._vrfs


def _run_ip(argv):
    if os.path.isfile("/usr/bin/ip"):
        argv = ["/usr/bin/ip", *argv[1:]]
    return subprocess.run(argv, capture_output=True, text=True, timeout=10)


def _field(obj, name, default=None):
    return obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)


def _ipv4(address):
    union = _field(address, "un", address)
    return ipaddress.IPv4Address(_field(union, "ip4", union))


def _prefix_key(prefix):
    address = _field(prefix, "address")
    if address is None:
        iface = ipaddress.IPv4Interface(str(prefix))
        return iface.ip.packed, iface.network.prefixlen
    return _ipv4(address).packed, int(_field(prefix, "len"))


def _matches_route(detail, table, route, index):
    live = _field(detail, "route", detail)
    if _field(live, "table_id") != table:
        return False
    prefix = _field(live, "prefix")
    address = _field(prefix, "address")
    if address is not None:
        prefix = f"{_ipv4(address)}/{_field(prefix, 'len')}"
    if str(prefix) != route["destination"]:
        return False
    paths = _field(live, "paths", [])
    if len(paths) != 1:
        return False
    path = paths[0]
    return (_field(path, "sw_if_index") == index
            and _field(path, "type", 0) == 0 and _field(path, "proto", 0) == 0
            and str(_ipv4(_field(_field(path, "nh"), "address"))) == route["gateway"])


def _destination(row):
    dst = row.get("dst")
    if dst == "default":
        return "0.0.0.0/0"
    if dst and "/" not in dst:
        return dst + "/32"
    return dst


class LinuxVppVrfBackend(Backend):
    """Reconcile owned IPv4 tables and verify both data planes independently."""

    def __init__(self, vpp_client, ip_runner=None, state_path=None, resolver=None):
        if not callable(getattr(vpp_client, "call", None)):
            raise RuntimeError("VPP client unavailable")
        self._vpp = vpp_client
        self._runner = ip_runner or _run_ip
        self._path = state_path
        self._resolver = resolver
        self._vrfs = []

    def _call(self, api, **kwargs):
        rv = self._vpp.call(api, **kwargs)
        if rv is None or getattr(rv, "retval", 0) != 0:
            raise RuntimeError(f"{api} failed: {getattr(rv, 'retval', None)}")
        return rv

    def _ip(self, *args, absent=()):
        result = self._runner(["ip", *map(str, args)])
        if result.returncode:
            error = result.stderr or ""
            if any(message in error for message in absent):
                return None
            raise RuntimeError(f"ip {args} failed: {error}")
        return result.stdout or ""

    def _load(self):
        if self._path is None:
            return copy.deepcopy(self._vrfs)
        from .handler import _validate_vrfs

        try:
            with open(self._path, encoding="utf-8") as stream:
                return _validate_vrfs(json.load(stream)["vrfs"])
        except FileNotFoundError:
            return []

    def _save(self, vrfs):
        if self._path is None:
            self._vrfs = copy.deepcopy(vrfs)
            return
        directory = os.path.dirname(os.path.abspath(self._path))
        tmp = tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False)
        try:
            with tmp:
                json.dump({"vrfs": vrfs}, tmp)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, self._path)
        except BaseException:
            os.unlink(tmp.name)
            raise

    def _resolve(self, vrfs):
        resolved = {}
        interfaces = None
        for vrf in vrfs:
            for member in vrf["members"]:
                dev = member["devId"]
                if dev in resolved:
                    continue
                try:
                    if self._resolver is None:
                        import fwutils

                        if interfaces is None:
                            interfaces = fwutils.get_linux_interfaces(cached=False)
                        key = dev if dev in interfaces else fwutils.dev_id_to_full(dev)
                        name = interfaces[key]["name"]
                        vpp_name = fwutils.dev_id_to_vpp_if_name(dev)
                        index = fwutils.vpp_if_name_to_sw_if_index(vpp_name) if vpp_name else None
                    else:
                        name, index = getattr(self._resolver, "resolve", self._resolver)(dev)
                    if not isinstance(name, str) or not name.strip() or type(index) is not int or index <= 0:
                        raise ValueError("invalid interface")
                except Exception as exc:
                    raise RuntimeError("Cannot resolve VRF member") from exc
                resolved[dev] = name, index
        return resolved

    def _table(self, table, add):
        self._call("ip_table_add_del", is_add=add, table={
            "table_id": table, "is_ip6": False, "name": f"vrf-{table}",
        })

    def _bind(self, index, table):
        interface = dict(sw_if_index=index, is_ipv6=False)
        current = self._call("sw_interface_get_table", **interface)
        if _field(current, "vrf_id") == table:
            return

        def addresses():
            return [_field(row, "prefix") for row in self._call("ip_address_dump", **interface)]

        def change(prefix, add):
            self._call("sw_interface_add_del_address", sw_if_index=index,
                       is_add=add, del_all=False, prefix=prefix)

        # VPP rejects table changes while IPv4 addresses are configured.
        original = addresses()
        keys = [_prefix_key(prefix) for prefix in original]
        try:
            for prefix in original:
                change(prefix, False)
            self._call("sw_interface_set_table", vrf_id=table, **interface)
            for prefix in original:
                change(prefix, True)
            if original:
                if Counter(map(_prefix_key, addresses())) != Counter(keys):
                    raise RuntimeError(f"IPv4 address mismatch on VPP interface {index}")
        except Exception:
            if original:
                try:
                    live = set(map(_prefix_key, addresses()))
                except Exception:
                    live = set()
                for prefix, key in zip(original, keys):
                    if key not in live:
                        try:
                            change(prefix, True)
                        except Exception:
                            # Continue recovery and preserve the original failure.
                            pass
            raise

    def _route(self, table, route, index, add):
        if self._resolver is None:
            from fwutils import ip_str_to_bytes

            network, length = ip_str_to_bytes(route["destination"])
            gateway, _ = ip_str_to_bytes(route["gateway"])
        else:
            # Injected environments can run without importing the agent.
            prefix = ipaddress.IPv4Network(route["destination"])
            network, length = prefix.network_address.packed, prefix.prefixlen
            gateway = ipaddress.IPv4Address(route["gateway"]).packed
        self._call("ip_route_add_del", is_add=add, route={
            "table_id": table,
            "prefix": {"address": {"af": 0, "un": {"ip4": network}}, "len": length},
            "n_paths": 1,
            "paths": [{"type": 0, "proto": 0, "label_stack": [0] * 16,
                       "sw_if_index": index,
                       "nh": {"address": {"af": 0, "un": {"ip4": gateway}}}}],
        })

    def _delete_route(self, prefix, table):
        self._ip("route", "del", prefix, "table", table,
                 absent=("No such process", "No such file", "FIB table does not exist"))

    def apply(self, vrfs):
        previous = self._load()
        resolved = self._resolve(vrfs + previous)
        desired = {v["vrfId"]: v for v in vrfs}
        active = set()
        for table, vrf in desired.items():
            master = f"vrf-{table}"
            self._table(table, True)
            if self._ip("link", "show", "dev", master,
                        absent=("does not exist", "Cannot find device")) is None:
                self._ip("link", "add", master, "type", "vrf", "table", table)
            self._ip("link", "set", "dev", master, "up")
            for member in vrf["members"]:
                name, index = resolved[member["devId"]]
                active.add((name, index))
                self._bind(index, table)
                self._ip("link", "set", "dev", name, "master", master)

        # Delete changed prefixes before replacement, including metric changes.
        # Keep every source master alive until all old leaks are removed.
        for old in previous:
            table = old["vrfId"]
            new = desired.get(table, {})
            for route in old["routes"]:
                if route not in new.get("routes", []):
                    self._route(table, route, resolved[route["devId"]][1], False)
                    self._delete_route(route["destination"], table)
            for leak in old["exports"]:
                if leak not in new.get("exports", []):
                    self._delete_route(leak["prefix"], leak["to"])
            for member in old["members"]:
                name, index = resolved[member["devId"]]
                if (name, index) not in active:
                    self._bind(index, 0)
                    self._ip("link", "set", "dev", name, "nomaster")

        for table, vrf in desired.items():
            for route in vrf["routes"]:
                name, index = resolved[route["devId"]]
                self._route(table, route, index, True)
                self._ip("route", "replace", route["destination"], "via", route["gateway"],
                         "dev", name, "metric", route["metric"], "table", table)
            for leak in vrf["exports"]:
                self._ip("route", "replace", leak["prefix"], "dev", f"vrf-{table}",
                         "table", leak["to"])

        for old in previous:
            table = old["vrfId"]
            if table not in desired:
                self._table(table, False)
                self._ip("link", "del", f"vrf-{table}", absent=("Cannot find device",))
        self._save(vrfs)

    def _rows(self, *args):
        rows = json.loads(self._ip("-j", *args))
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError("Invalid ip JSON")
        return rows

    def _verified(self, vrf, tables, routes):
        table = vrf["vrfId"]
        master = f"vrf-{table}"
        if table not in tables:
            return False
        link, = self._rows("link", "show", "dev", master)
        if "type" not in link and "linkinfo" not in link:
            link, = self._rows("-d", "link", "show", "dev", master)
        info = link.get("linkinfo", {})
        flags = link.get("flags")
        up = link.get("operstate") == "UP" if flags is None else isinstance(flags, list) and "UP" in flags
        if (info.get("info_kind", link.get("type")) != "vrf"
                or int(info.get("info_data", {}).get("table", table)) != table
                or not up):
            return False
        resolved = self._resolve([vrf])
        for name, index in resolved.values():
            member, = self._rows("link", "show", "dev", name)
            reply = self._call("sw_interface_get_table", sw_if_index=index, is_ipv6=False)
            binding = _field(reply, "vrf_id")
            if member.get("master") != master or type(binding) is not int or binding != table:
                return False

        if vrf["routes"]:
            try:
                dump = self._call("ip_route_dump", table={"table_id": table, "is_ip6": False})
            except TypeError:
                dump = self._call("ip_route_dump")
            dump = list(dump)
            for route in vrf["routes"]:
                name, index = resolved[route["devId"]]
                if not any(_destination(row) == route["destination"]
                           and row.get("gateway") == route["gateway"]
                           and row.get("dev") == name
                           and str(row.get("metric", 0)) == str(route["metric"])
                           for row in routes(table)):
                    return False
                if not any(_matches_route(item, table, route, index) for item in dump):
                    return False
        for leak in vrf["exports"]:
            if not any(_destination(row) == leak["prefix"] and row.get("dev") == master
                       for row in routes(leak["to"])):
                return False
        return True

    def read_back(self):
        try:
            vrfs = self._load()
            if not vrfs:
                return []
            tables = set()
            for detail in self._call("ip_table_dump"):
                table = _field(detail, "table", detail)
                if not _field(table, "is_ip6", False):
                    tables.add(_field(table, "table_id"))
        except Exception:
            return []

        cache = {}

        def routes(table):
            if table not in cache:
                cache[table] = self._rows("route", "show", "table", table)
            return cache[table]

        result = []
        for vrf in vrfs:
            try:
                if self._verified(vrf, tables, routes):
                    table = vrf["vrfId"]
                    result.append({**vrf, "linuxTableId": table, "vppTableId": table})
            except Exception:
                # A failed probe cannot establish effective state for this VRF.
                continue
        return result
