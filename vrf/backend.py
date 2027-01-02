"""Backends for VRF segmentation enforcement."""

import copy
import ipaddress
import json
import os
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
            {**vrf, "linuxTableId": None, "vppTableId": vrf["vrfId"]}
            for vrf in vrfs
        ]

    def read_back(self):
        return self._vrfs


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
            and ("preference" not in route or _field(path, "preference") == route["preference"])
            and _field(path, "type", 0) == 0 and _field(path, "proto", 0) == 0
            and str(_ipv4(_field(_field(path, "nh"), "address"))) == route["gateway"])


def _route_plan(vrfs):
    """Derive imports from the persisted snapshot, never from other imports."""
    if not any(v["exports"] for v in vrfs):
        return {v["vrfId"]: {r["destination"]: r for r in v["routes"]} for v in vrfs}
    from .handler import _validate_vrfs

    try:
        _validate_vrfs(vrfs)
    except (ValueError, TypeError, KeyError) as exc:
        raise RuntimeError(f"Invalid VRF exports: {exc}") from exc

    owned = {v["vrfId"]: {r["destination"]: r for r in v["routes"]} for v in vrfs}
    plan = {table: routes.copy() for table, routes in owned.items()}
    for vrf in vrfs:
        source = vrf["vrfId"]
        for export in vrf["exports"]:
            target, prefix = export["to"], export["prefix"]
            route = owned[source].get(prefix)
            if route is None:
                raise RuntimeError(f"Missing source route {prefix} in VRF {source}")
            if prefix in plan[target]:
                raise RuntimeError(f"Route ownership conflict for {prefix} in VRF {target}")
            # VPP fib_path.preference is an unsigned byte.
            if route["metric"] > 255:
                raise RuntimeError(f"Export metric exceeds VPP preference range for {prefix}")
            plan[source][prefix] = plan[target][prefix] = dict(route, preference=route["metric"])
    return plan


class LinuxVppVrfBackend(Backend):
    """Reconcile owned IPv4 tables and verify live VPP state."""

    def __init__(self, vpp_client, ip_runner=None, state_path=None, resolver=None):
        if not callable(getattr(vpp_client, "call", None)):
            raise RuntimeError("VPP client unavailable")
        self._vpp = vpp_client
        self._path = state_path
        self._pending = None if state_path is None else f"{state_path}.pending"
        self._resolver = resolver
        self._vrfs = []

    def _call(self, api, **kwargs):
        rv = self._vpp.call(api, **kwargs)
        if rv is None or _field(rv, "retval", 0) != 0:
            raise RuntimeError(f"{api} failed: {_field(rv, 'retval', None)}")
        return rv

    def _load(self):
        if self._path is None:
            return copy.deepcopy(self._vrfs)
        return self._read_file(self._path)

    @staticmethod
    def _read_file(path):
        from .handler import _validate_vrfs

        try:
            with open(path, encoding="utf-8") as stream:
                return _validate_vrfs(json.load(stream)["vrfs"])
        except FileNotFoundError:
            return []

    def _save(self, vrfs):
        if self._path is None:
            self._vrfs = copy.deepcopy(vrfs)
            return
        self._write_file(self._path, vrfs)

    @staticmethod
    def _write_file(path, vrfs):
        directory = os.path.dirname(os.path.abspath(path))
        tmp = tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False)
        try:
            with tmp:
                json.dump({"vrfs": vrfs}, tmp)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        except BaseException:
            os.unlink(tmp.name)
            raise

    def _resolve(self, vrfs):
        resolved = {}
        for vrf in vrfs:
            for member in vrf["members"]:
                dev = member["devId"]
                if dev in resolved:
                    continue
                try:
                    if self._resolver is None:
                        import fwutils

                        vpp_name = fwutils.dev_id_to_vpp_if_name(dev)
                        index = fwutils.vpp_if_name_to_sw_if_index(vpp_name) if vpp_name else None
                    else:
                        _, index = getattr(self._resolver, "resolve", self._resolver)(dev)
                    if type(index) is not int or index <= 0:
                        raise ValueError("invalid interface")
                except Exception as exc:
                    raise RuntimeError("Cannot resolve VRF member") from exc
                resolved[dev] = index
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
        prefix = ipaddress.IPv4Network(route["destination"])
        network, length = prefix.network_address.packed, prefix.prefixlen
        gateway = ipaddress.IPv4Address(route["gateway"]).packed
        self._call("ip_route_add_del", is_add=add, route={
            "table_id": table,
            "prefix": {"address": {"af": 0, "un": {"ip4": network}}, "len": length},
            "n_paths": 1,
            "paths": [{"type": 0, "proto": 0, "sw_if_index": index,
                       **({"preference": route["preference"]} if "preference" in route else {}),
                       "n_labels": 0, "label_stack": [0] * 16,
                       "nh": {"address": {"ip4": gateway}}}],
        })

    def _tables(self):
        tables = (_field(row, "table", row) for row in self._call("ip_table_dump"))
        return {_field(t, "table_id") for t in tables if not _field(t, "is_ip6", False)}

    def _routes(self, table):
        return list(self._call("ip_route_dump", table={"table_id": table, "is_ip6": False}))

    def _unbind(self, index, table):
        current = self._call("sw_interface_get_table", sw_if_index=index, is_ipv6=False)
        if _field(current, "vrf_id") == table:
            self._bind(index, 0)

    def _reconcile(self, previous, vrfs, resolved, live, old_routes, routes, rollback=False):
        def run(operation, *args):
            try:
                operation(*args)
            except Exception:
                if not rollback:
                    raise
                # Keep trying independent repairs without masking the apply error.

        desired = {v["vrfId"]: v for v in vrfs}
        for table, vrf in desired.items():
            if live is None or table not in live:
                run(self._table, table, True)
            for member in vrf["members"]:
                run(self._bind, resolved[member["devId"]], table)

        for old in previous:
            table = old["vrfId"]
            if not rollback and table not in live:
                continue
            new = desired.get(table, {})
            for member in old["members"]:
                if member not in new.get("members", []):
                    run(self._unbind, resolved[member["devId"]], table)
            stale = [r for prefix, r in old_routes[table].items()
                     if routes.get(table, {}).get(prefix) != r]
            # A crash can leave only some routes installed. During rollback
            # the dump itself may have failed, so try each delete directly.
            dump = self._routes(table) if stale and not rollback else []
            for route in stale:
                index = resolved[route["devId"]]
                if rollback or any(_matches_route(row, table, route, index) for row in dump):
                    run(self._route, table, route, index, False)
            if table not in desired:
                run(self._table, table, False)

        for table, planned in routes.items():
            for route in planned.values():
                run(self._route, table, route, resolved[route["devId"]], True)

    def _recover_pending(self):
        if self._pending is None or not os.path.exists(self._pending):
            return
        previous = self._load()
        pending = self._read_file(self._pending)
        if any(v["exports"] for v in pending + previous):
            self._apply(pending, previous, _route_plan(pending), recovering=True)
            return
        owned = {v["vrfId"] for v in previous}
        orphans = [v for v in pending if v["vrfId"] not in owned]
        if orphans:
            live = self._tables()
            orphans = [v for v in orphans if v["vrfId"] in live]
            self._reconcile(orphans, [], self._resolve(orphans), live, _route_plan(orphans), {})
        os.unlink(self._pending)

    def apply(self, vrfs):
        plan = _route_plan(vrfs)  # Validate before even recovering an interrupted transaction.
        self._recover_pending()
        self._apply(vrfs, self._load(), plan)

    def _apply(self, vrfs, previous, plan, recovering=False):
        old_plan = _route_plan(previous)
        resolved = self._resolve(vrfs + previous)
        live = self._tables()
        if self._pending is not None and not recovering:
            self._write_file(self._pending, vrfs)
        try:
            self._reconcile(previous, vrfs, resolved, live, old_plan, plan)
            if len(self._read_back(vrfs)) != len(vrfs):
                raise RuntimeError("VPP VRF verification failed")
            self._check_withdrawals(previous, plan, resolved)
            self._save(vrfs)
        except Exception:
            try:
                live = self._tables()
            except Exception:
                live = None
            restored = False
            try:
                self._reconcile(vrfs, previous, resolved, live, plan, old_plan, rollback=True)
                if any(v["exports"] for v in previous + vrfs):
                    self._check_withdrawals(vrfs, old_plan, resolved)
                    restored = len(self._read_back(previous)) == len(previous)
                else:
                    restored = True
            except Exception:
                pass
            if self._pending is not None and restored and not recovering:
                try:
                    os.unlink(self._pending)
                except OSError:
                    pass
            raise
        if self._pending is not None:
            os.unlink(self._pending)

    def _check_withdrawals(self, previous, desired, resolved):
        if not any(v["exports"] for v in previous):
            return
        live = self._tables()
        for vrf in previous:
            owned = {r["destination"]: r for r in vrf["routes"]}
            for export in vrf["exports"]:
                table, prefix = export["to"], export["prefix"]
                if table not in live or prefix in desired.get(table, {}):
                    continue
                route = owned[prefix]
                index = resolved[route["devId"]]
                if any(_matches_route(row, table, route, index) for row in self._routes(table)):
                    raise RuntimeError(f"Export withdrawal failed for {prefix} in VRF {table}")

    def _verified(self, vrf, tables, plan):
        table = vrf["vrfId"]
        if table not in tables:
            return False
        resolved = self._resolve([vrf])
        for index in resolved.values():
            reply = self._call("sw_interface_get_table", sw_if_index=index, is_ipv6=False)
            binding = _field(reply, "vrf_id")
            if type(binding) is not int or binding != table:
                return False
        checks = [(table, plan[table][r["destination"]]) for r in vrf["routes"]]
        for export in vrf["exports"]:
            target = export["to"]
            if target not in tables:
                return False
            checks.append((target, plan[target][export["prefix"]]))
        dumps = {}
        for target, route in checks:
            if target not in dumps:
                dumps[target] = self._routes(target)
            index = resolved[route["devId"]]
            if not any(_matches_route(item, target, route, index) for item in dumps[target]):
                return False
        return True

    def _read_back(self, vrfs):
        if not vrfs:
            return []
        tables = self._tables()
        plan = _route_plan(vrfs)
        result = []
        for vrf in vrfs:
            try:
                if self._verified(vrf, tables, plan):
                    result.append({**vrf, "linuxTableId": None, "vppTableId": vrf["vrfId"]})
            except Exception:
                # A failed probe cannot establish effective state for this VRF.
                continue
        return result

    def read_back(self):
        try:
            self._recover_pending()
            return self._read_back(self._load())
        except Exception:
            return []
