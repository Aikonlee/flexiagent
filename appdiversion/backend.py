"""Linux application diversion.

Device-unverified inventory hook: fwglobals.g.applications_api.installed_app_cgroups
must map installed identifiers to cgroup-v2 paths relative to the hierarchy root.
Lab qualification must confirm the inventory tracks the actual socket owners and
workload lifecycle. Missing entries never authorize unscoped steering.
"""

import copy
import hashlib
import json
import os
import re
import subprocess
import tempfile

from typing import Protocol


class Backend(Protocol):
    def apply(self, policies):
        ...

    def read_back(self):
        ...


class NullBackend(Backend):
    """In-memory backend for deployments without an enforcement implementation."""

    def __init__(self):
        self._policies = []

    def apply(self, policies):
        self._policies = policies

    def read_back(self):
        return self._policies


def _run(argv):
    binary = "/usr/bin/" + argv[0]
    if os.path.isfile(binary):
        argv = [binary, *argv[1:]]
    return subprocess.run(argv, capture_output=True, text=True, timeout=10)


def _number(value):
    return int(str(value), 0)


def _check_path(path):
    if not isinstance(path, str):
        raise ValueError("missing cgroup")
    path = path.removeprefix("/sys/fs/cgroup/").removeprefix("/")
    if any(part in ("", ".", "..") or not re.fullmatch(r"[a-zA-Z0-9_.@:-]+", part)
           for part in path.split("/")):
        raise ValueError("invalid cgroup")
    return path


def _artifact(policy, path, dev, table, priority, mark):
    if not all(type(n) is int for n in (table, priority, mark)):
        raise ValueError("invalid allocation type")
    if not (7000 <= table <= 7999 and 900 <= priority <= 999
            and 0xDA000000 <= mark <= 0xDA00FFFF):
        raise ValueError("invalid allocation")
    if policy["egress"]["kind"] == "underlay":
        if dev is not None:
            raise ValueError("unexpected device")
    elif not isinstance(dev, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", dev):
        raise ValueError("invalid device")
    comment = f"flexiwan-diversion:{policy['id']}:{policy['revision']}"
    if len(comment.encode()) >= 128 or any(ord(c) < 32 or c in '"\\' for c in comment):
        raise ValueError("unsafe nft comment")
    return dict(cgroup=_check_path(path), dev=dev, table=table, priority=priority,
                mark=mark, nft=f"flexiwan_diversion_{table}", comment=comment,
                dst=policy["match"].get("destination", "default") if dev else None)


def _selector(policy, a):
    match = policy["match"]
    path = a["cgroup"]
    parts = ["socket", "cgroupv2", "level", path.count("/") + 1, f'"{path}"']
    for axis, field in (("source", "saddr"), ("destination", "daddr")):
        if axis in match:
            parts.extend(["ip", field, match[axis]])
    ports = match["ports"]
    low, high = ports["from"], ports["to"]
    parts.extend([match["protocol"], "dport", low if low == high else f"{low}-{high}"])
    if "interfaceMark" in match:
        parts.extend(["meta", "mark", match["interfaceMark"]])
    return [*parts, "meta", "mark", "set", a["mark"], "accept", "comment", f'"{a["comment"]}"']


def _selector_matches(row, policy, a):
    """Compare nft JSON expressions in execution order, including the mark write."""
    expr = iter(row.get("expr", []))

    def matches(left, right, *alternatives):
        term = next(expr)["match"]
        return (term["left"] in (left, *alternatives) and term["op"] == "=="
                and term["right"] in right)

    path = a["cgroup"]
    socket = {"socket": {"key": "cgroupv2", "level": path.count("/") + 1}}
    # nftables 1.1.3 omits the cgroupv2 level in JSON output.
    if not matches(socket, [path, "/" + path], {"socket": {"key": "cgroupv2"}}):
        return False
    match = policy["match"]
    for axis, field in (("source", "saddr"), ("destination", "daddr")):
        if axis in match:
            addr, length = match[axis].split("/")
            values = [match[axis], {"prefix": {"addr": addr, "len": int(length)}}]
            if length == "32":
                values.append(addr)
            if not matches({"payload": {"protocol": "ip", "field": field}}, values):
                return False
    ports = match["ports"]
    low, high = ports["from"], ports["to"]
    value = low if low == high else {"range": [low, high]}
    if not matches({"payload": {"protocol": match["protocol"], "field": "dport"}}, [value]):
        return False
    meta = {"meta": {"key": "mark"}}
    if "interfaceMark" in match and not matches(meta, [match["interfaceMark"]]):
        return False
    write = next(expr)["mangle"]
    return (write["key"] == meta and _number(write["value"]) == a["mark"]
            and list(expr) == [{"accept": None}])


def _rule_matches(row, a):
    return (str(row.get("priority")) == str(a["priority"])
            and str(row.get("table")) in ({str(a["table"])} if a["dev"] else {"main", "254"})
            and _number(row.get("fwmark", 0)) == a["mark"]
            and _number(row.get("fwmask", 0xffffffff)) == 0xffffffff
            and row.get("src", "all") == row.get("dst", "all") == "all"
            and not set(row).intersection({"iif", "oif", "not", "uidrange", "ipproto",
                                           "sport", "dport", "suppress_prefixlength"}))


def _route_matches(row, a):
    dst = row.get("dst", "")
    if dst == "default":
        dst = "0.0.0.0/0"
    elif "/" not in dst:
        dst += "/32"
    return (dst == ("0.0.0.0/0" if a["dst"] == "default" else a["dst"])
            and row.get("dev") == a["dev"] and row.get("type", "unicast") == "unicast"
            and not any(k in row for k in ("gateway", "via", "multipath", "nexthops", "nhid"))
            and not row.get("metric"))


def _allocate(seed, start, size, used):
    for offset in range(size):
        candidate = start + (seed + offset) % size
        if candidate not in used:
            used.add(candidate)
            return candidate
    raise RuntimeError("No free steering allocation")


class LinuxSteeringBackend(Backend):
    """One isolated nft table and one routing allocation per policy."""

    def __init__(self, vpp_client=None, ip_runner=None, nft_runner=None, state_path=None, resolver=None):
        self._runners = {"ip": ip_runner or _run, "nft": nft_runner or _run}
        self._path = state_path
        self._resolver = resolver
        self._state = {"policies": [], "artifacts": {}}

    def _load(self):
        from .handler import _validate_policies

        if self._path is None:
            return copy.deepcopy(self._state)
        try:
            with open(self._path, encoding="utf-8") as stream:
                state = json.load(stream)
        except FileNotFoundError:
            return {"policies": [], "artifacts": {}}
        policies = _validate_policies(state["policies"])
        artifacts = state["artifacts"]
        if set(artifacts) != {p["id"] for p in policies} or policies != state["policies"]:
            raise ValueError("inconsistent steering state")
        for key in ("table", "priority", "mark"):
            if len({a[key] for a in artifacts.values()}) != len(policies):
                raise ValueError("duplicate allocation")
        for p in policies:
            a = artifacts[p["id"]]
            if a != _artifact(p, a["cgroup"], a["dev"], a["table"], a["priority"], a["mark"]):
                raise ValueError("invalid steering artifact")
        return state

    def _save(self, policies, artifacts):
        state = dict(policies=policies, artifacts=artifacts)
        if self._path is None:
            self._state = copy.deepcopy(state)
            return
        tmp = tempfile.NamedTemporaryFile(mode="w", dir=os.path.dirname(os.path.abspath(self._path)),
                                          delete=False)
        try:
            with tmp:
                json.dump(state, tmp)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, self._path)
        except BaseException:
            os.unlink(tmp.name)
            raise

    def _resolve(self, policies):
        apps, devices = {}, {}
        interfaces = None
        for p in policies:
            identifier = p["subject"]["identifier"]
            dev = p["egress"].get("devId")
            try:
                if identifier not in apps:
                    if self._resolver is None:
                        import fwglobals

                        path = fwglobals.g.applications_api.installed_app_cgroups[identifier]
                    else:
                        resolve = getattr(self._resolver, "resolve_app", self._resolver)
                        path = resolve(identifier)["cgroup"]
                    apps[identifier] = _check_path(path)
                if dev and dev not in devices:
                    if self._resolver is None:
                        import fwutils

                        if interfaces is None:
                            interfaces = fwutils.get_linux_interfaces(cached=False)
                        key = dev if dev in interfaces else fwutils.dev_id_to_full(dev)
                        name = interfaces[key]["name"]
                    else:
                        name = getattr(self._resolver, "resolve_dev", self._resolver)(dev)
                    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name):
                        raise ValueError("invalid tap")
                    devices[dev] = name
            except Exception as exc:
                raise RuntimeError("Cannot resolve application or egress") from exc
        return [(apps[p["subject"]["identifier"]], devices.get(p["egress"].get("devId")))
                for p in policies]

    def _command(self, tool, *args):
        try:
            result = self._runners[tool]([tool, *map(str, args)])
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"{tool} failed") from exc
        if result.returncode:
            raise RuntimeError(f"{tool} {args} failed: {result.stderr}")
        return result.stdout

    def _rows(self, *args):
        rows = json.loads(self._command("ip", "-j", *args))
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise RuntimeError("Invalid ip JSON")
        return rows

    def _nft(self):
        objects = {}
        for item in json.loads(self._command("nft", "-j", "list", "ruleset"))["nftables"]:
            (kind, row), = item.items()
            if row.get("family") == "ip":
                name = row["name"] if kind == "table" else row["table"]
                objects.setdefault(name, {}).setdefault(kind, []).append(row)
        return objects

    def _vrf_tables(self):
        # The diversion range is a subset of the VRF range. Even an empty
        # VRF without a route or explicit lookup rule reserves its table.
        tables = set()
        # iproute2 6.15 can emit {} for each non-VRF link.
        for row in self._rows("-d", "link", "show", "type", "vrf"):
            if not isinstance(row, dict):
                continue
            linkinfo = row.get("linkinfo")
            if not isinstance(linkinfo, dict):
                continue
            data = linkinfo.get("info_data")
            if not isinstance(data, dict) or "table" not in data:
                continue
            try:
                tables.add(int(data["table"]))
            except (TypeError, ValueError):
                continue
        return tables

    def _rule(self, action, a):
        self._command("ip", "rule", action, "priority", a["priority"], "fwmark",
                      f"{a['mark']}/0xffffffff", "lookup", a["table"] if a["dev"] else "main")

    def _route(self, action, a):
        self._command("ip", "route", action, a["dst"], "dev", a["dev"], "table", a["table"])

    @staticmethod
    def _chain(obj):
        chains = obj.get("chain", [])
        return (len(chains) == 1 and chains[0].get("name") == "output"
                and chains[0].get("hook") == "output" and chains[0].get("type") == "route"
                and chains[0].get("prio") in (-150, "mangle") and chains[0].get("policy") == "accept")

    @staticmethod
    def _owned(obj, a):
        return [r for r in obj.get("rule", []) if r.get("chain") == "output"
                and r.get("comment") == a["comment"]]

    def _reusable(self, p, a, objects, routes, rules):
        live = routes.get(str(a["table"]), [])
        if live and (not a["dev"] or len(live) != 1 or not _route_matches(live[0], a)):
            return False
        for row in rules:
            if (str(row.get("priority")) == str(a["priority"])
                    or str(row.get("table")) == str(a["table"])
                    or _number(row.get("fwmark", 0)) == a["mark"]):
                if not _rule_matches(row, a):
                    return False
        obj = objects.get(a["nft"])
        if obj is None:
            return True
        owned = self._owned(obj, a)
        if not self._chain(obj) or len(owned) != 1:
            return False
        try:
            return _selector_matches(owned[0], p, a)
        except (KeyError, TypeError, ValueError, StopIteration):
            return False

    def _withdraw(self, a, objects, rules, routes):
        obj = objects.get(a["nft"], {})
        owned = self._owned(obj, a)
        for row in owned:
            self._command("nft", "delete", "rule", "ip", a["nft"], "output", "handle", row["handle"])
        if (self._chain(obj) and set(obj) <= {"table", "chain", "rule"}
                and len(owned) == len(obj.get("rule", []))):
            self._command("nft", "delete", "chain", "ip", a["nft"], "output")
            self._command("nft", "delete", "table", "ip", a["nft"])
        if any(_rule_matches(r, a) for r in rules):
            self._rule("del", a)
        if a["dev"] and any(_route_matches(r, a) for r in routes):
            self._route("del", a)

    def apply(self, policies):
        previous = self._load()
        old = previous["artifacts"]
        if not policies and not old:
            self._save([], {})
            return
        resolved = self._resolve(policies + previous["policies"])
        rules = self._rows("rule", "show")
        objects = self._nft()
        routes = {}
        for row in self._rows("route", "show", "table", "all"):
            routes.setdefault(str(row.get("table", "main")), []).append(row)
        vrfs = self._vrf_tables()
        tables = vrfs | {a["table"] for a in old.values()}
        for value in [*routes, *(str(r.get("table")) for r in rules)]:
            if value.isdecimal():
                tables.add(int(value))
        tables.update(i for i in range(7000, 8000) if f"flexiwan_diversion_{i}" in objects)
        priorities = {a["priority"] for a in old.values()} | {int(r.get("priority", 0)) for r in rules}
        inputs = {p["match"].get("interfaceMark") for p in policies}
        marks = inputs | {a["mark"] for a in old.values()} | {_number(r.get("fwmark", 0)) for r in rules}
        prior = {p["id"]: p for p in previous["policies"]}
        desired = {}
        for p, (path, dev) in zip(policies, resolved):
            key = p["id"]
            a = old.get(key)
            if (a and prior[key] == p and (path, dev) == (a["cgroup"], a["dev"])
                    and a["mark"] not in inputs and a["table"] not in vrfs
                    and self._reusable(p, a, objects, routes, rules)):
                desired[key] = a
                continue
            seed = int.from_bytes(hashlib.sha256(key.encode()).digest()[:4], "big")
            desired[key] = _artifact(p, path, dev, _allocate(seed, 7000, 1000, tables),
                                     _allocate(seed, 900, 100, priorities),
                                     _allocate(seed, 0xDA000000, 65536, marks))

        for p in policies:
            a = desired[p["id"]]
            live = routes.get(str(a["table"]), [])
            if a["dev"] and not any(_route_matches(r, a) for r in live):
                if live:
                    raise RuntimeError("Routing table occupied")
                self._route("add", a)
            if not any(_rule_matches(r, a) for r in rules):
                self._rule("add", a)
            name = a["nft"]
            obj = objects.get(name)
            if obj is None:
                self._command("nft", "create", "table", "ip", name, ";",
                              "add", "chain", "ip", name, "output",
                              "{ type route hook output priority mangle; policy accept; }", ";",
                              "add", "rule", "ip", name, "output", *_selector(p, a))

        for key, a in old.items():
            if desired.get(key) != a:
                self._withdraw(a, objects, rules, routes.get(str(a["table"]), []))
        self._save(policies, desired)

    def read_back(self):
        try:
            state = self._load()
            policies = state["policies"]
            if not policies:
                return []
            resolved = self._resolve(policies)
            rules = self._rows("rule", "show")
            objects = self._nft()
            vrfs = self._vrf_tables()
            for p, endpoints in zip(policies, resolved):
                a = state["artifacts"][p["id"]]
                obj = objects.get(a["nft"], {})
                if (a["table"] in vrfs or endpoints != (a["cgroup"], a["dev"]) or not self._chain(obj)
                        or len(obj.get("table", [])) != 1 or len(self._owned(obj, a)) != 1
                        or not _selector_matches(self._owned(obj, a)[0], p, a)
                        or sum(_rule_matches(r, a) for r in rules) != 1):
                    return []
                if a["dev"]:
                    route, = self._rows("route", "show", "table", a["table"])
                    if not _route_matches(route, a):
                        return []
            return policies
        except Exception:
            return []
