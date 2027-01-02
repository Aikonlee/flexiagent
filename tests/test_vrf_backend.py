"""In-process VPP simulation for VRF enforcement."""

import ipaddress
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace as Record
import unittest
from unittest.mock import Mock, patch

from tests.test_vrf_contract import domain, replace
from tests.test_vrf_contract_api import load_api
from vrf import handler
from vrf.backend import LinuxVppVrfBackend, _prefix_key
from vrf.store import MemoryStore


class Vpp:
    def __init__(self):
        self.calls = []
        self.tables = {}
        self.bindings = {}
        self.addresses = {}
        self.routes = {}
        self.fail = None

    def call(self, api, **kw):
        self.calls.append((api, kw))
        if api == self.fail:
            return Record(retval=-3)
        if api == "ip_table_dump":
            return [Record(table=Record(**t)) for t in self.tables.values()]
        if api == "sw_interface_dump":
            return [Record(sw_if_index=i) for i in self.bindings]
        if api == "sw_interface_get_table":
            return Record(retval=0, vrf_id=self.bindings.get(kw["sw_if_index"], 0))
        if api == "ip_route_dump":
            return [Record(route=r) for r in self.routes.values()
                    if r["table_id"] == kw["table"]["table_id"]]
        if api == "ip_address_dump":
            index = kw["sw_if_index"]
            return [Record(sw_if_index=index, prefix=p) for p in self.addresses.get(index, [])]
        if api == "sw_interface_add_del_address":
            addresses = self.addresses.setdefault(kw["sw_if_index"], [])
            if kw["is_add"]:
                addresses.append(kw["prefix"])
            else:
                addresses.remove(kw["prefix"])
        elif api == "sw_interface_set_table":
            if self.addresses.get(kw["sw_if_index"]):
                return Record(retval=-114)
            self.bindings[kw["sw_if_index"]] = kw["vrf_id"]
        elif api == "ip_table_add_del":
            table = kw["table"]
            if kw["is_add"]:
                self.tables[table["table_id"]] = table
            else:
                del self.tables[table["table_id"]]
        elif api == "ip_route_add_del":
            route = kw["route"]
            key = route["table_id"], str(route["prefix"])
            if kw["is_add"]:
                self.routes[key] = route
            else:
                del self.routes[key]
        else:
            raise AssertionError(api)
        return Record(retval=0)


class BackendTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "state"
        self.ip = Mock(side_effect=AssertionError("unexpected ip call"))
        self.addCleanup(self.ip.assert_not_called)
        self.pending = Path(str(self.path) + ".pending")
        self.vpp = Vpp()
        self.backend = self.fresh()
        self.store = MemoryStore()
        self.effective = dict(domain(), linuxTableId=None, vppTableId=1001)

    def fresh(self):
        return LinuxVppVrfBackend(self.vpp, self.ip, self.path, {"wan-blue": ("tap7", 7), "wan-red": ("tap8", 8)}.get)

    def seed_addresses(self):
        prefixes = [{"address": {"af": 0, "un": {"ip4": bytes([192, 168, n, 1])}}, "len": 24}
                    for n in (1, 2)]
        self.vpp.addresses[7] = prefixes.copy()
        return prefixes

    def test_bind_preserves_addresses(self):
        original = self.seed_addresses()
        self.backend.apply([domain()])
        self.assertEqual(self.vpp.bindings[7], 1001)
        self.assertCountEqual(self.vpp.addresses[7], original)
        self.assertEqual(self.backend.read_back(), [self.effective])

    def test_bind_preserves_papi_prefix(self):
        prefix = ipaddress.IPv4Interface("192.168.1.1/24")
        expected = _prefix_key(self.seed_addresses()[0])
        self.assertEqual(_prefix_key(prefix), expected)
        self.assertEqual(_prefix_key(str(prefix)), expected)

        self.vpp.addresses[7] = [prefix]
        self.backend._bind(7, 1001)
        self.assertEqual(self.vpp.bindings[7], 1001)
        self.assertEqual(self.vpp.addresses[7], [prefix])
        changes = [kw for api, kw in self.vpp.calls if api == "sw_interface_add_del_address"]
        self.assertEqual([kw["is_add"] for kw in changes], [False, True])
        for kw in changes:
            self.assertIs(kw["prefix"], prefix)

    def test_bind_accepts_fresh_prefix_objects(self):
        class Prefix:
            __hash__ = None

            def __init__(self):
                self.address = Record(un=Record(ip4=b"\xc0\xa8\x01\x01"))
                self.len = 24

        original = Prefix()
        self.vpp.addresses[7] = [original]
        call = self.vpp.call

        def fresh_readback(api, **kw):
            result = call(api, **kw)
            if api == "ip_address_dump" and self.vpp.bindings.get(7) == 1001:
                for row in result:
                    row.prefix = Prefix()
            return result

        with patch.object(self.vpp, "call", fresh_readback):
            self.backend._bind(7, 1001)
        self.assertEqual(self.vpp.bindings[7], 1001)
        self.assertEqual(self.vpp.addresses[7], [original])

    def test_removal_preserves_addresses(self):
        original = self.seed_addresses()
        self.backend.apply([domain()])
        self.backend.apply([])
        self.assertEqual(self.vpp.bindings[7], 0)
        self.assertCountEqual(self.vpp.addresses[7], original)

    def test_failed_bind_restores_addresses(self):
        original = self.seed_addresses()
        self.vpp.fail = "sw_interface_set_table"
        with self.assertRaisesRegex(RuntimeError, "sw_interface_set_table"):
            self.backend.apply([domain()])
        self.assertEqual(self.vpp.bindings.get(7, 0), 0)
        self.assertCountEqual(self.vpp.addresses[7], original)

    def test_missing_address_detected_and_retried(self):
        original = self.seed_addresses()
        call = self.vpp.call
        dropped = False

        def drop_first_add(api, **kw):
            nonlocal dropped
            if api == "sw_interface_add_del_address" and kw["is_add"] and not dropped:
                dropped = True
                return Record(retval=0)
            return call(api, **kw)

        with patch.object(self.vpp, "call", drop_first_add):
            with self.assertRaisesRegex(RuntimeError, "IPv4 address mismatch"):
                self.backend.apply([domain()])
        self.assertCountEqual(self.vpp.addresses[7], original)

    def test_already_bound_skips_address_changes(self):
        self.seed_addresses()
        self.vpp.bindings[7] = 1001
        self.backend.apply([domain()])
        for api, _ in self.vpp.calls:
            self.assertNotIn(api, ("ip_address_dump", "sw_interface_add_del_address",
                                   "sw_interface_set_table"))

    def test_empty_and_in_memory(self):
        backend = LinuxVppVrfBackend(self.vpp, self.ip, resolver=lambda dev: ("tap7", 7))
        self.assertEqual(backend.read_back(), [])
        backend.apply([])
        self.assertEqual(backend.read_back(), [])
        backend.apply([domain()])
        self.assertEqual(backend.read_back(), [self.effective])
        self.assertFalse(self.path.exists())

    def test_exact_programming_and_restart(self):
        self.backend.apply([domain()])
        self.assertEqual(self.vpp.calls[1:6], [
            ("ip_table_add_del", dict(is_add=True, table=dict(
                table_id=1001, is_ip6=False, name="vrf-1001"))),
            ("sw_interface_get_table", dict(sw_if_index=7, is_ipv6=False)),
            ("ip_address_dump", dict(sw_if_index=7, is_ipv6=False)),
            ("sw_interface_set_table", dict(sw_if_index=7, is_ipv6=False, vrf_id=1001)),
            ("ip_route_add_del", dict(is_add=True, route={
                "table_id": 1001, "n_paths": 1,
                "prefix": {"address": {"af": 0, "un": {"ip4": bytes([192, 0, 2, 0])}}, "len": 24},
                "paths": [{"type": 0, "proto": 0, "sw_if_index": 7,
                           "n_labels": 0, "label_stack": [0] * 16,
                           "nh": {"address": {"ip4": bytes([192, 0, 2, 1])}}}],
            })),
        ])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.path.read_text()), {"vrfs": [domain()]})
        self.assertEqual(self.fresh().read_back(), [self.effective])

    def test_route_path_uses_bare_address_union_and_fixed_label_stack(self):
        self.backend.apply([domain()])
        route, = (kw["route"] for api, kw in self.vpp.calls if api == "ip_route_add_del")
        path, = route["paths"]
        address = path["nh"]["address"]
        self.assertNotIn("af", address)
        self.assertNotIn("un", address)
        self.assertEqual(address["ip4"], bytes([192, 0, 2, 1]))
        self.assertEqual(path["n_labels"], 0)
        self.assertEqual(len(path["label_stack"]), 16)

    def test_read_back_without_interface_dump_table_fields(self):
        self.backend.apply([domain()])
        detail, = self.vpp.call("sw_interface_dump")
        self.assertFalse(hasattr(detail, "vrf_id"))
        self.assertFalse(hasattr(detail, "table_id"))
        self.vpp.calls.clear()
        self.assertEqual(self.backend.read_back(), [self.effective])
        self.assertIn(("sw_interface_get_table", dict(sw_if_index=7, is_ipv6=False)), self.vpp.calls)

    def test_read_back_rejects_member_in_default_table(self):
        self.backend.apply([domain()])
        self.vpp.bindings[7] = 0
        self.assertEqual(self.backend.read_back(), [])

    def test_idempotent(self):
        self.backend.apply([domain()])
        self.backend.apply([domain()])
        self.assertEqual(self.backend.read_back(), [self.effective])
        self.assertEqual(len(self.vpp.routes), 1)

    def test_move(self):
        self.backend.apply([domain()])
        self.vpp.calls.clear()
        self.fresh().apply([domain("red", 2000)])
        self.assertEqual([kw["vrf_id"] for api, kw in self.vpp.calls
                          if api == "sw_interface_set_table"], [2000])
        self.assertEqual(self.backend.read_back()[0]["vrfId"], 2000)

    def test_cleanup(self):
        self.backend.apply([domain()])
        self.vpp.calls.clear()
        self.fresh().apply([])
        self.assertEqual(self.vpp.bindings[7], 0)
        self.assertEqual(self.vpp.routes, {})
        self.assertEqual(self.vpp.tables, {})
        self.assertEqual(self.vpp.calls[-1][0], "ip_table_add_del")
        self.assertFalse(self.vpp.calls[-1][1]["is_add"])
        mutations = [api for api, _ in self.vpp.calls if api.endswith(("set_table", "add_del"))]
        self.assertEqual(mutations, ["sw_interface_set_table", "ip_route_add_del", "ip_table_add_del"])
        self.assertEqual(self.backend.read_back(), [])

    def test_vpp_failure(self):
        self.vpp.fail = "ip_route_add_del"
        with self.assertRaises(RuntimeError):
            self.backend.apply([domain()])
        reply = handler.apply_replace(replace(), self.store, self.backend)
        self.assertEqual(reply["errorCode"], "APPLY_FAILED")
        self.assertFalse(self.path.exists())
        self.assertIsNone(self.store.load())

    def test_failed_move_restores_previous(self):
        self.backend.apply([domain()])
        call = self.vpp.call

        def fail_new_route(api, **kw):
            if api == "ip_route_add_del" and kw["route"]["table_id"] == 2000:
                self.assertEqual(self.pending.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(self.pending.read_text()), {"vrfs": [red]})
                return Record(retval=-3)
            return call(api, **kw)

        red = domain("red", 2000)
        with patch.object(self.vpp, "call", fail_new_route):
            with self.assertRaisesRegex(RuntimeError, "ip_route_add_del failed: -3"):
                self.backend.apply([red])
        self.assertFalse(self.pending.exists())
        self.assertEqual(set(self.vpp.tables), {1001})
        self.assertEqual(self.fresh().read_back(), [self.effective])

    def test_verification_failure_rolls_back(self):
        self.vpp.fail = "ip_route_dump"
        with self.assertRaisesRegex(RuntimeError, "verification"):
            self.backend.apply([domain()])
        self.assertFalse(self.pending.exists())
        self.assertFalse(self.path.exists())
        self.assertEqual(self.vpp.bindings[7], 0)
        self.assertEqual(self.vpp.tables, {})
        self.assertEqual(self.vpp.routes, {})

    def test_crash_after_first_mutation(self):
        call = self.vpp.call

        def crash(api, **kw):
            if api == "ip_table_add_del":
                self.assertEqual(json.loads(self.pending.read_text()), {"vrfs": [domain()]})
                self.assertEqual(self.pending.stat().st_mode & 0o777, 0o600)
                call(api, **kw)
                raise SystemExit
            return call(api, **kw)

        with patch.object(self.vpp, "call", crash), self.assertRaises(SystemExit):
            self.backend.apply([domain()])
        self.assertIn(1001, self.vpp.tables)
        self.assertEqual(self.fresh().read_back(), [])
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.vpp.tables, {})

    def test_pending_recovery(self):
        red = domain("red", 2000, members=[{"devId": "wan-red"}],
                     routes=[dict(domain()["routes"][0], devId="wan-red")])
        self.backend.apply([domain()])
        for action in ("apply", "read_back"):
            with self.subTest(action=action):
                self.backend._table(2000, True)
                self.backend._bind(8, 2000)
                self.backend._route(2000, red["routes"][0], 8, True)
                self.pending.write_text(json.dumps({"vrfs": [domain(), red]}))
                self.vpp.calls.clear()
                backend = self.fresh()
                if action == "apply":
                    backend.apply([domain()])
                self.assertEqual(backend.read_back(), [self.effective])
                self.assertEqual(self.vpp.bindings, {7: 1001, 8: 0})
                self.assertEqual(set(self.vpp.tables), {1001})
                self.assertEqual(len(self.vpp.routes), 1)
                self.assertFalse(self.pending.exists())
                self.assertEqual([kw["table"]["table_id"] for api, kw in self.vpp.calls
                                  if api == "ip_table_add_del"], [2000])

    def test_pending_does_not_unbind_persisted_member(self):
        self.backend.apply([domain()])
        self.backend._table(2000, True)
        self.pending.write_text(json.dumps({"vrfs": [domain("red", 2000)]}))
        self.assertEqual(self.fresh().read_back(), [self.effective])
        self.assertFalse(self.pending.exists())

    def test_remove_member_and_route_keep_table(self):
        self.backend.apply([domain()])
        self.backend.apply([domain(members=[], routes=[])])
        self.assertEqual(self.vpp.bindings[7], 0)
        self.assertEqual(self.vpp.routes, {})
        self.assertIn(1001, self.vpp.tables)

    def test_unresolved_before_mutation(self):
        with self.assertRaises(RuntimeError):
            self.backend.apply([domain(), domain("red", 2000, members=[{"devId": "x"}], routes=[])])
        self.assertEqual(self.vpp.calls, [])

    def test_missing_corrupt_state(self):
        self.assertEqual(self.backend.read_back(), [])
        for data in ("{", "{}", '{"vrfs":[{}]}', '{"vrfs":null}'):
            self.path.write_text(data)
            self.assertEqual(self.backend.read_back(), [])

    def exported(self):
        return [domain(exports=[{"prefix": "192.0.2.0/24", "to": 2000}]),
                domain("red", 2000, members=[], routes=[])]

    def test_export_install_and_drift(self):
        vrfs = self.exported()
        self.backend.apply(vrfs)
        self.assertEqual(json.loads(self.path.read_text())["vrfs"], vrfs)
        expected = [dict(v, linuxTableId=None, vppTableId=v["vrfId"]) for v in vrfs]
        self.assertEqual(self.fresh().read_back(), expected)
        source, imported = self.vpp.routes.values()
        self.assertEqual(imported, dict(source, table_id=2000))
        path = imported["paths"][0]
        self.assertEqual(path["preference"], 10)
        for field, value in (("sw_if_index", 8), ("nh", {"address": {"ip4": bytes(4)}})):
            old = path[field]
            path[field] = value
            self.assertEqual(self.fresh().read_back(), expected[1:])
            path[field] = old

    def test_export_withdrawal(self):
        blue, red = self.exported()
        self.backend.apply([blue, red])
        self.fresh().apply([domain(), red])
        self.assertEqual([t for t, _ in self.vpp.routes], [1001])

    def test_export_source_removal(self):
        blue, red = self.exported()
        self.backend.apply([blue, red])
        self.vpp.calls.clear()
        with self.assertRaisesRegex(RuntimeError, "source route"):
            self.backend.apply([dict(blue, routes=[]), red])
        self.assertFalse(self.vpp.calls)
        self.assertEqual(len(self.fresh().read_back()), 2)
        self.fresh().apply([domain(routes=[]), red])
        self.assertFalse(self.vpp.routes)

    def test_export_route_change(self):
        vrfs = self.exported()
        self.backend.apply(vrfs)
        vrfs[0]["routes"][0].update(gateway="192.0.2.2", metric=42)
        self.fresh().apply(vrfs)
        self.assertEqual(len(self.vpp.routes), 2)
        for route in self.vpp.routes.values():
            path = route["paths"][0]
            self.assertEqual(path["nh"]["address"]["ip4"], bytes([192, 0, 2, 2]))
            self.assertEqual(path["preference"], 42)

    def test_export_missing_target(self):
        with self.assertRaisesRegex(RuntimeError, "target"):
            self.backend.apply(self.exported()[:1])
        self.assertFalse(self.vpp.calls)

    def test_export_target_owns_prefix(self):
        blue, red = self.exported()
        red.update(members=[{"devId": "wan-red"}],
                   routes=[dict(blue["routes"][0], devId="wan-red")])
        with self.assertRaisesRegex(RuntimeError, "ownership"):
            self.backend.apply([blue, red])
        self.assertFalse(self.vpp.calls)

    def test_export_ambiguous_ownership(self):
        blue, red = self.exported()
        other = domain("green", 3000, members=[{"devId": "wan-red"}],
                       routes=[dict(blue["routes"][0], devId="wan-red")], exports=blue["exports"])
        for vrfs in ([blue, red, other], [dict(blue, exports=blue["exports"] * 2), red],
                     [dict(blue, routes=blue["routes"] * 2), red]):
            with self.assertRaisesRegex(RuntimeError, "duplicate|ownership"):
                self.backend.apply(vrfs)
        self.assertFalse(self.vpp.calls)

    def test_export_self(self):
        vrfs = self.exported()
        vrfs[0]["exports"][0]["to"] = 1001
        with self.assertRaisesRegex(RuntimeError, "target"):
            self.backend.apply(vrfs)
        self.assertFalse(self.vpp.calls)

    def test_export_same_generation(self):
        payload = replace(3, self.exported())
        for attempt in range(3):
            if attempt == 2:
                self.vpp.routes.popitem()
            self.assertTrue(handler.apply_replace(payload, self.store, self.fresh())["ok"])
            self.assertEqual(len(self.vpp.routes), 2)

    def test_export_metric_overflow(self):
        vrfs = self.exported()
        vrfs[0]["routes"][0]["metric"] = 256
        with self.assertRaisesRegex(RuntimeError, "metric"):
            self.backend.apply(vrfs)
        self.assertFalse(self.vpp.calls)

    def test_export_pending_verification_retry(self):
        self.pending.write_text(json.dumps({"vrfs": self.exported()}))
        self.vpp.fail = "ip_route_dump"
        self.assertEqual(self.fresh().read_back(), [])
        self.assertTrue(self.pending.exists())
        self.assertFalse(self.path.exists())
        self.assertFalse(self.vpp.routes)
        self.vpp.fail = None
        self.assertEqual(len(self.fresh().read_back()), 2)
        self.assertFalse(self.pending.exists())

    def test_export_pending_restart(self):
        vrfs = self.exported()
        self.pending.write_text(json.dumps({"vrfs": vrfs}))
        self.assertEqual(len(self.fresh().read_back()), 2)
        self.assertEqual(len(self.vpp.routes), 2)
        self.assertEqual(json.loads(self.path.read_text())["vrfs"], vrfs)
        self.assertFalse(self.pending.exists())

    def test_export_rollback_after_install(self):
        blue, red = self.exported()
        self.backend.apply([domain(), red])
        call = self.vpp.call

        def fail_after_import(api, **kw):
            result = call(api, **kw)
            if api == "ip_route_add_del" and kw["is_add"] and kw["route"]["table_id"] == 2000:
                raise RuntimeError("lost import reply")
            return result

        with patch.object(self.vpp, "call", fail_after_import), self.assertRaisesRegex(
                RuntimeError, "lost import reply"):
            self.backend.apply([blue, red])
        self.assertEqual([t for t, _ in self.vpp.routes], [1001])
        self.assertEqual(self.fresh().read_back()[0], self.effective)
        self.assertFalse(self.pending.exists())

    def test_exports_fail_before_mutation(self):
        red = domain("red", 2000, members=[], routes=[])
        blue = domain(routes=[], exports=[{"prefix": "192.0.2.0/24", "to": 2000}])
        with self.assertRaisesRegex(RuntimeError, "source route"):
            self.backend.apply([red, blue])
        self.assertEqual(self.vpp.calls, [])
        self.assertFalse(self.pending.exists())

    def test_effective_table_ids(self):
        self.assertTrue(handler._effective_state_matches([self.effective], [domain()]))
        for change in (dict(linuxTableId=1001), dict(vppTableId=1002), dict(vppTableId=1001.0)):
            self.assertFalse(handler._effective_state_matches([{**self.effective, **change}], [domain()]))

    def test_live_drift(self):
        for change in (lambda: self.vpp.tables.clear(), lambda: self.vpp.bindings.clear(),
                       lambda: self.vpp.routes.clear()):
            self.backend.apply([domain()])
            change()
            self.assertEqual(self.backend.read_back(), [])
        self.backend.apply([domain()])
        self.vpp.fail = "ip_route_dump"
        self.assertEqual(self.backend.read_back(), [])

    def test_handler_round_trip(self):
        self.assertTrue(handler.apply_replace(replace(3), self.store, self.backend)["ok"])
        reply = handler.read_actual({"contract": 1, "generation": 4}, self.store, self.fresh())
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["actual"], {"contract": 1, "generation": 3, "vrfs": [self.effective]})

    def test_default_resolution(self):
        utils = Mock()
        utils.dev_id_to_vpp_if_name.return_value = "Gig7"
        utils.vpp_if_name_to_sw_if_index.return_value = 7
        backend = LinuxVppVrfBackend(self.vpp, self.ip)
        with patch.dict(sys.modules, {"fwutils": utils}):
            backend.apply([domain()])
            self.assertEqual(backend.read_back(), [self.effective])
            utils.get_linux_interfaces.assert_not_called()
            utils.vpp_if_name_to_sw_if_index.assert_called_with("Gig7")

    def test_lazy_api(self):
        api = load_api().FWVRF_API(store=self.store, versions_file="unused")
        g = Record(DATA_PATH=str(self.path))
        with patch.dict(sys.modules, {"fwglobals": Record(g=g)}):
            api.initialize()
            self.assertIsNone(api.backend)
            self.assertEqual(api.call({"message": "vrf.replace", "params": replace()})
                             ["message"]["errorCode"], "APPLY_FAILED")
            read = {"message": "vrf.read", "params": {"contract": 1, "generation": 2}}
            self.assertEqual(api.call(read)["message"]["errorCode"], "MISMATCH")
            g.router_api = Record(vpp_api=Record(vpp=self.vpp))
            self.assertTrue(api.call(read)["message"]["ok"])
            self.assertIs(api.backend, api._enforcement_backend())


if __name__ == "__main__":
    unittest.main()
