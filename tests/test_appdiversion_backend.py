"""Kernel-free steering integration tests."""

import importlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace as Record
import unittest
from unittest.mock import Mock, patch

from appdiversion import handler
from appdiversion.backend import LinuxSteeringBackend, NullBackend
from appdiversion.store import MemoryStore


def policy(key="a", revision=1, kind="interface"):
    egress = {"kind": kind}
    if kind != "underlay":
        egress["devId"] = "wan"
    if kind == "tunnel":
        egress.update(num=5, side="B")
    return dict(id=key, revision=revision, subject=dict(kind="app", identifier="web"),
                match=dict(protocol="tcp", ports={"from": 80, "to": 90},
                           destination="192.0.2.0/24"), egress=egress)


def expressions(argv, json_socket_level=True):
    result = []

    def match(left, right):
        result.append({"match": {"left": left, "op": "==", "right": right}})

    pos = argv.index("socket")
    socket = {"key": "cgroupv2"}
    if json_socket_level:
        socket["level"] = int(argv[pos+3])
    match({"socket": socket}, json.loads(argv[pos+4]))
    pos += 5
    while argv[pos] == "ip":
        addr, length = argv[pos+2].split("/")
        match({"payload": {"protocol": "ip", "field": argv[pos+1]}},
              {"prefix": {"addr": addr, "len": int(length)}})
        pos += 3
    ports = list(map(int, argv[pos+2].split("-")))
    match({"payload": {"protocol": argv[pos], "field": "dport"}},
          ports[0] if len(ports) == 1 else {"range": ports})
    pos += 3
    meta = {"meta": {"key": "mark"}}
    if argv[pos+2] != "set":
        match(meta, int(argv[pos+2]))
        pos += 3
    result.append({"mangle": {"key": meta, "value": int(argv[pos+3])}})
    return [*result, {"accept": None}]


class Kernel:
    def __init__(self):
        self.calls = []
        self.rules = []
        self.routes = []
        self.nft = []
        self.json_socket_level = True
        self.fail = None
        self.vrfs = []

    def __call__(self, argv):
        self.calls.append(argv)
        if self.fail and argv[:len(self.fail)] == self.fail:
            return Record(returncode=1, stderr="denied")
        out = []
        if argv == ["ip", "-j", "rule", "show"]:
            out = self.rules
        elif argv[:3] == ["ip", "-j", "-d"]:
            out = self.vrfs
        elif argv[:5] == ["ip", "-j", "route", "show", "table"]:
            out = [r for r in self.routes if argv[-1] in ("all", r["table"])]
        elif argv[:2] == ["ip", "route"]:
            row = dict(dst=argv[3], dev=argv[5], table=argv[7])
            (self.routes.append if argv[2] == "add" else self.routes.remove)(row)
        elif argv[:2] == ["ip", "rule"]:
            mark, mask = argv[6].split("/")
            row = dict(priority=int(argv[4]), fwmark=hex(int(mark)), fwmask=mask, table=argv[8])
            (self.rules.append if argv[2] == "add" else self.rules.remove)(row)
        elif argv == ["nft", "-j", "list", "ruleset"]:
            out = {"nftables": self.nft}
        elif argv[:2] in (["nft", "create"], ["nft", "add"]):
            name = argv[4]
            if argv[1] == "create":
                self.nft.extend([dict(table=dict(family="ip", name=name)),
                                 dict(chain=dict(family="ip", table=name, name="output",
                                                 type="route", hook="output", prio=-150, policy="accept"))])
            self.nft.append(dict(rule=dict(family="ip", table=name, chain="output",
                                           expr=expressions(argv, self.json_socket_level),
                                           handle=len(self.nft)+1, comment=json.loads(argv[-1]))))
        elif argv[:2] == ["nft", "delete"]:
            kind, name = argv[2], argv[4]
            self.nft.remove(next(item for item in self.nft if kind in item
                                 and item[kind].get("table", item[kind].get("name")) == name
                                 and (kind != "rule" or str(item[kind]["handle"]) == argv[-1])))
        else:
            raise AssertionError(argv)
        return Record(returncode=0, stdout=json.dumps(out), stderr="")


class SteeringTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "state"
        self.kernel = Kernel()
        self.resolver = Record(resolve_app={"web": {"cgroup": "/apps/web"}}.get,
                               resolve_dev={"wan": "tap7"}.get)
        self.backend = self.fresh()

    def fresh(self):
        return LinuxSteeringBackend(object(), self.kernel, self.kernel, self.path, self.resolver)

    def test_program_restart_idempotent(self):
        self.backend.apply([policy()])
        route, = self.kernel.routes
        rule, = self.kernel.rules
        self.assertEqual(route, dict(dst="192.0.2.0/24", dev="tap7", table=rule["table"]))
        self.assertIn(int(rule["table"]), range(7000, 8000))
        self.assertIn(rule["priority"], range(900, 1000))
        cmd = " ".join(self.kernel.calls[-1])
        self.assertIn('socket cgroupv2 level 2 "apps/web" ip daddr 192.0.2.0/24 tcp dport 80-90', cmd)
        self.assertIn("meta mark set " + str(int(rule["fwmark"], 0)), cmd)
        self.assertIn("type route hook output priority mangle; policy accept;", cmd)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.kernel.calls.clear()
        self.fresh().apply([policy()])
        self.assertTrue(all(c[1] == "-j" for c in self.kernel.calls))
        self.assertEqual(self.fresh().read_back(), [policy()])

    def test_read_back_without_socket_level(self):
        self.kernel.json_socket_level = False
        self.backend.apply([policy()])
        self.assertEqual(self.backend.read_back(), [policy()])

    def test_shrink_and_revision(self):
        self.backend.apply([policy(), policy("b")])
        retained = self.kernel.rules[0]
        self.backend.apply([policy()])
        self.assertEqual(self.kernel.rules, [retained])
        self.assertEqual(len(self.kernel.routes), 1)
        self.assertEqual(len(self.kernel.nft), 3)
        self.backend.apply([policy(revision=2)])
        self.assertEqual([r["rule"]["comment"] for r in self.kernel.nft if "rule" in r],
                         ["flexiwan-diversion:a:2"])
        self.assertEqual(len(self.kernel.rules), 1)

    def test_foreign(self):
        k = self.kernel
        k.rules.append(dict(priority=900, table="7100", fwmark="0x7"))
        k.routes.append(dict(table="7100", dst="default", dev="eth9"))
        k.nft.append(dict(table=dict(family="ip", name="foreign")))
        before = (k.rules[:], k.routes[:], k.nft[:])
        self.backend.apply([])
        self.assertFalse(k.calls)
        self.backend.apply([policy()])
        self.fresh().apply([])
        self.assertEqual((k.rules, k.routes, k.nft), before)

    def test_only_empty_vrf_rows(self):
        self.kernel.vrfs = [{}, {}, {}]
        self.backend.apply([policy()])
        route, = self.kernel.routes
        self.assertIn(int(route["table"]), range(7000, 8000))

    def test_empty_vrf_reserves_table_among_empty_rows(self):
        self.backend.apply([policy()])
        table = int(self.kernel.routes[0]["table"])
        self.assertIn(table, range(7000, 8000))
        self.backend.apply([])
        self.kernel.vrfs = [{}, dict(linkinfo=dict(info_data=dict(table=table))), {}]
        self.backend.apply([policy()])
        self.assertNotEqual(int(self.kernel.routes[0]["table"]), table)

    def test_inventory_hook_and_in_memory(self):
        inventory = {}
        g = Record(applications_api=Record(installed_app_cgroups=inventory))
        utils = Mock()
        utils.get_linux_interfaces.return_value = {"full": {"name": "tap7"}}
        utils.dev_id_to_full.return_value = "full"
        backend = LinuxSteeringBackend(ip_runner=self.kernel, nft_runner=self.kernel)
        with patch.dict(sys.modules, {"fwglobals": Record(g=g), "fwutils": utils}):
            with self.assertRaises(RuntimeError):
                backend.apply([policy()])
            self.assertFalse(self.kernel.calls)
            inventory["web"] = "/sys/fs/cgroup/apps/web"
            backend.apply([policy()])
            utils.get_linux_interfaces.assert_called_once_with(cached=False)
            self.assertEqual(backend.read_back(), [policy()])
            self.assertFalse(self.path.exists())

    def test_variants(self):
        p = policy("b", kind="tunnel")
        p["match"] = dict(source="10.0.0.0/8", protocol="udp", ports={"from": 53, "to": 53},
                          interfaceMark=17)
        policies = [policy(), p, policy("c", kind="underlay")]
        self.backend.apply(policies)
        self.assertEqual(self.fresh().read_back(), policies)
        self.assertEqual([r["dst"] for r in self.kernel.routes], ["192.0.2.0/24", "default"])
        self.assertEqual(self.kernel.rules[-1]["table"], "main")
        self.assertIn("ip saddr 10.0.0.0/8 udp dport 53 meta mark 17",
                      " ".join(" ".join(c) for c in self.kernel.calls))

    def test_drift(self):
        k = self.kernel
        self.backend.apply([policy()])
        for rows in (k.rules, k.routes, k.nft):
            row = rows.pop()
            self.assertEqual(self.backend.read_back(), [])
            rows.append(row)
        write = k.nft[-1]["rule"]["expr"][-2]["mangle"]
        write["value"] += 1
        self.assertEqual(self.backend.read_back(), [])
        write["value"] -= 1
        k.nft[-1]["rule"]["comment"] += "0"
        self.assertEqual(self.backend.read_back(), [])
        k.__init__()
        self.assertEqual(self.fresh().read_back(), [])
        self.backend.apply([policy()])
        self.path.unlink()
        self.assertEqual(self.backend.read_back(), [])

    def test_corruption(self):
        for data in ("{", "{}", '{"policies":[],"artifacts":{"extra":{}}}'):
            self.path.write_text(data)
            self.assertEqual(self.backend.read_back(), [])
            with self.assertRaises((ValueError, KeyError)):
                self.backend.apply([])
        self.assertFalse(self.kernel.calls)

    def test_resolution_before_commands_including_removed(self):
        self.backend.apply([policy()])
        before = self.path.read_bytes()
        self.kernel.calls.clear()
        for key in ("resolve_app", "resolve_dev"):
            with patch.object(self.resolver, key, return_value=None):
                with self.assertRaises(RuntimeError):
                    self.backend.apply([])
            self.assertFalse(self.kernel.calls)
            self.assertEqual(self.path.read_bytes(), before)

    def test_command_failures(self):
        self.backend.apply([policy()])
        before = self.path.read_bytes()
        for prefix in (["ip", "route", "add"], ["nft", "create"]):
            self.kernel.fail = prefix
            with self.assertRaisesRegex(RuntimeError, "denied"):
                self.backend.apply([policy(revision=2)])
            self.assertEqual(self.kernel.calls[-1][:3 if prefix[0] == "ip" else 2], prefix)
            self.assertEqual(self.path.read_bytes(), before)
        self.kernel.fail = ["ip", "-j"]
        self.assertEqual(self.backend.read_back(), [])

    def test_handler(self):
        store = MemoryStore()
        params = dict(contract=1, generation=1, policies=[policy()])
        self.assertTrue(handler.apply_replace(params, store, self.backend)["ok"])
        reply = handler.read_actual(dict(contract=1, generation=2), store, self.fresh())
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["actual"], params)
        save = self.backend._save

        def reboot(*args):
            save(*args)
            self.kernel.__init__()

        with patch.object(self.backend, "_save", reboot):
            reply = handler.apply_replace(dict(params, generation=2), store, self.backend)
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["errorCode"], "MISMATCH")

    def test_api(self):
        params = dict(contract=1, generation=1, policies=[policy()])
        request = dict(message="app-diversion.replace", params=params)
        modules = {"fwobject": Record(FwObject=object),
                   "fwglobals": Record(g=Record(DATA_PATH=str(self.path)))}
        with patch.dict(sys.modules, modules):
            api = importlib.import_module("appdiversion.api")
            injected = NullBackend()
            instance = api.FWAPPDIVERSION_API(MemoryStore(), injected)
            self.assertTrue(instance.call(request)["message"]["ok"])
            self.assertEqual(injected.read_back(), [policy()])
            instance = api.FWAPPDIVERSION_API(MemoryStore())
            instance.log = Mock()
            self.assertIsNone(instance.backend)
            with patch("appdiversion.backend._run") as run:
                reply = instance.call(request)["message"]
                self.assertFalse(reply["ok"])
                self.assertEqual(reply["errorCode"], "APPLY_FAILED")
                run.assert_not_called()
            self.assertIsInstance(instance.backend, LinuxSteeringBackend)
            self.assertFalse(Path(instance.backend._path).exists())


if __name__ == "__main__":
    unittest.main()
