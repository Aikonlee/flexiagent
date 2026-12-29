"""Tests for the VRF segmentation contract."""

import copy
import os
import sys
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from vrf import advertisement, apply_replace, read_actual
from vrf.backend import NullBackend
from vrf.store import MemoryStore


def domain(name="blue", vrf_id=1001, **updates):
    value = {
        "name": name,
        "vrfId": vrf_id,
        "revision": 1,
        "members": [{"devId": "wan-blue"}],
        "routes": [{
            "destination": "192.0.2.0/24",
            "gateway": "192.0.2.1",
            "devId": "wan-blue",
            "metric": 10,
        }],
        "exports": [],
        "tunnels": [],
        "policies": [],
    }
    value.update(updates)
    return value


def replace(generation=1, vrfs=None, **updates):
    value = {
        "contract": 1,
        "generation": generation,
        "vrfs": [domain()] if vrfs is None else vrfs,
    }
    value.update(updates)
    return value


class RecordingBackend:
    def __init__(self):
        self.effective = []
        self.apply_error = False
        self.read_error = False
        self.mismatch = False
        self.reverse_readback = False
        self.reverse_nested_readback = False
        self.applies = 0

    def apply(self, vrfs):
        self.applies += 1
        if self.apply_error:
            raise RuntimeError("apply failed")
        self.effective = [
            {**copy.deepcopy(item), "linuxTableId": None, "vppTableId": item["vrfId"]}
            for item in vrfs
        ]

    def read_back(self):
        if self.read_error:
            raise RuntimeError("read failed")
        if self.mismatch:
            return []
        effective = copy.deepcopy(self.effective)
        if self.reverse_nested_readback:
            for item in effective:
                for key in ("members", "routes", "exports"):
                    item[key].reverse()
        return list(reversed(effective)) if self.reverse_readback else effective


class AdvertisementTests(unittest.TestCase):
    def test_build_tuple_shape_and_validation(self):
        self.assertEqual(advertisement("agent", "linux", "vpp"), {
            "vrf": {
                "contract": 1,
                "agentBuild": "agent",
                "linuxBuild": "linux",
                "vppBuild": "vpp",
            }
        })
        for field in range(3):
            values = ["agent", "linux", "vpp"]
            for invalid in ("", " agent", "agent ", None, 1):
                candidate = values[:]
                candidate[field] = invalid
                with self.subTest(field=field, value=invalid), self.assertRaises(ValueError):
                    advertisement(*candidate)


class ReplaceTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.backend = RecordingBackend()

    def call(self, params):
        return apply_replace(params, self.store, self.backend)

    def test_multi_vrf_normalization_apply_and_readback(self):
        red = domain("red", 1002, members=[{"devId": "wan-z"}, {"devId": "wan-a"}],
                     routes=[
                         {"destination": "198.51.100.0/24", "gateway": "198.51.100.1",
                          "devId": "wan-a", "metric": 2},
                         {"destination": "192.0.2.0/24", "gateway": "192.0.2.1",
                          "devId": "wan-z", "metric": 1},
                     ])
        blue = domain("blue", 1001, members=[{"devId": "wan-blue"}],
                      exports=[{"to": 1002, "prefix": "203.0.113.0/24"}])
        self.backend.reverse_readback = True
        self.backend.reverse_nested_readback = True
        result = self.call(replace(vrfs=[red, blue]))
        expected = [
            blue,
            {**red, "members": [{"devId": "wan-a"}, {"devId": "wan-z"}],
             "routes": [
                 {"destination": "192.0.2.0/24", "gateway": "192.0.2.1",
                  "devId": "wan-z", "metric": 1},
                 {"destination": "198.51.100.0/24", "gateway": "198.51.100.1",
                  "devId": "wan-a", "metric": 2},
             ]},
        ]
        self.assertTrue(result["ok"])
        self.assertEqual(self.store.load(), {"generation": 1, "vrfs": expected})
        self.assertEqual([item["vrfId"] for item in self.backend.read_back()], [1002, 1001])
        self.assertIsNone(self.backend.read_back()[1]["linuxTableId"])
        self.assertEqual(self.backend.read_back()[1]["vppTableId"], 1001)
        read = read_actual({"contract": 1, "generation": 8}, self.store, self.backend)
        self.assertEqual(read["actual"]["generation"], 1)
        self.assertEqual(read["actual"]["vrfs"], self.backend.read_back())

    def test_empty_higher_generation_removes_and_generation_fence(self):
        original = replace()
        self.assertTrue(self.call(original)["ok"])
        self.assertTrue(self.call(copy.deepcopy(original))["ok"])
        self.assertEqual(self.backend.applies, 1)
        self.assertEqual(self.call(replace(generation=1, vrfs=[]))["errorCode"], "INVALID_CONFIG")
        self.assertEqual(self.call(replace(generation=0))["errorCode"], "INVALID_CONFIG")
        self.assertEqual(self.call(replace(generation=2, vrfs=[]))["ok"], True)
        self.assertEqual(self.store.load(), {"generation": 2, "vrfs": []})
        self.assertEqual(self.backend.read_back(), [])

    def test_same_generation_replay_reapplies_after_lost_effective_state(self):
        self.assertTrue(self.call(replace())["ok"])
        self.backend.effective = []
        with patch.object(self.store, "save", wraps=self.store.save) as save:
            self.assertTrue(self.call(replace())["ok"])
            save.assert_called_once_with({"generation": 1, "vrfs": [domain()]})
        self.assertEqual(self.backend.applies, 2)
        self.assertEqual(self.backend.effective, [
            {**domain(), "linuxTableId": None, "vppTableId": 1001}
        ])

    def test_same_generation_replay_failures_do_not_save(self):
        self.assertTrue(self.call(replace())["ok"])
        previous = self.store.load()
        for flag, error, attempts in (
            ("read_error", "MISMATCH", 0),
            ("apply_error", "APPLY_FAILED", 1),
            ("mismatch", "MISMATCH", 1),
        ):
            with self.subTest(flag=flag), patch.object(self.backend, flag, True):
                self.backend.effective = []
                before = self.backend.applies
                with patch.object(self.store, "save") as save:
                    result = self.call(replace())
                    save.assert_not_called()
                self.assertFalse(result["ok"])
                self.assertEqual(result["errorCode"], error)
                self.assertEqual(self.backend.applies, before + attempts)
                self.assertEqual(self.store.load(), previous)

    def test_vlan_and_route_numeric_boundaries(self):
        first = domain("one", 1001,
                       members=[{"devId": "vlan-one", "parentDevId": "eth0", "vlanTag": "1"}],
                       routes=[{"destination": "192.0.2.0/24", "gateway": "192.0.2.1",
                                "devId": "vlan-one", "metric": 0}])
        last = domain("last", 1002,
                      members=[{"devId": "vlan-last", "parentDevId": "eth1", "vlanTag": "4094"}],
                      routes=[{"destination": "198.51.100.0/24", "gateway": "198.51.100.1",
                               "devId": "vlan-last", "metric": 65535}])
        self.assertTrue(self.call(replace(vrfs=[last, first]))["ok"])
        for metric in (-1, 65536):
            candidate = domain(routes=[{
                "destination": "192.0.2.0/24",
                "gateway": "192.0.2.1",
                "devId": "wan-blue",
                "metric": metric,
            }])
            self.assertEqual(self.call(replace(generation=2, vrfs=[candidate]))["errorCode"],
                             "INVALID_CONFIG")

    def test_validation_boundaries_do_not_apply_or_mutate(self):
        invalid = []
        invalid.extend([
            (replace(contract=2), "UNSUPPORTED"),
            (replace(contract=True), "UNSUPPORTED"),
            ({"contract": 1, "generation": 1}, "INVALID_CONFIG"),
            (replace(extra=True), "INVALID_CONFIG"),
            (replace(vrfs={}), "INVALID_CONFIG"),
            (replace(generation=True), "INVALID_CONFIG"),
            (replace(generation=0), "INVALID_CONFIG"),
            (replace(generation=9007199254740992), "INVALID_CONFIG"),
            (replace(vrfs=[domain("Blue")]), "INVALID_CONFIG"),
            (replace(vrfs=[domain("a" * 33)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain("blue"), domain("blue", 1002)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(vrf_id=999)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(vrf_id=65536)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(vrf_id=True)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(revision=0)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(revision=True)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(revision=9007199254740992)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(members=[{"devId": "x"}, {"devId": "x"}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain("blue", 1001), domain("red", 1002,
                members=[{"devId": "wan-blue"}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(members=[{"devId": "x", "parentDevId": "p"}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(members=[{"devId": ""}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(members=[{"devId": "x", "parentDevId": "", "vlanTag": "1"}])]),
             "INVALID_CONFIG"),
            (replace(vrfs=[domain(members=[{"devId": "x", "parentDevId": "p", "vlanTag": "0"}])]),
             "INVALID_CONFIG"),
            (replace(vrfs=[domain(members=[{"devId": "x", "parentDevId": "p", "vlanTag": "4095"}])]),
             "INVALID_CONFIG"),
            (replace(vrfs=[domain(members=[{"devId": "x", "parentDevId": "p", "vlanTag": 1}])]),
             "INVALID_CONFIG"),
            (replace(vrfs=[domain(members=[{"devId": "x", "parentDevId": "p", "vlanTag": "1",
                                            "extra": 1}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(routes=[{"destination": "192.0.2.0/24", "gateway": "192.0.2.1",
                                            "devId": "missing", "metric": 0}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(routes=[{"destination": "192.0.2.1/24", "gateway": "192.0.2.1",
                                            "devId": "wan-blue", "metric": 0}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(routes=[{"destination": "192.0.2.0/24", "gateway": "192.0.2.1/24",
                                            "devId": "wan-blue", "metric": 0}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(routes=[{"destination": "192.0.2.0/24", "gateway": "999.0.0.1",
                                            "devId": "wan-blue", "metric": 0}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(routes=[{"destination": "192.0.2.0/24", "gateway": "192.0.2.1",
                                            "devId": "wan-blue", "metric": True}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(routes=[
                {"destination": "192.0.2.0/24", "gateway": "192.0.2.1", "devId": "wan-blue", "metric": 0},
                {"destination": "192.0.2.0/24", "gateway": "192.0.2.2", "devId": "wan-blue", "metric": 1},
            ])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(routes=[{"destination": "192.0.2.0/24", "gateway": "192.0.2.1",
                                            "devId": "wan-blue", "metric": 0, "extra": 1}])]),
             "INVALID_CONFIG"),
            (replace(vrfs=[domain(exports=[{"to": 1001, "prefix": "192.0.2.0/24"}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(exports=[{"to": 9999, "prefix": "192.0.2.0/24"}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(exports=[{"to": True, "prefix": "192.0.2.0/24"}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(exports=[{"to": 1002, "prefix": "192.0.2.1/24"}]),
                           domain("red", 1002)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(exports=[{"to": 1002, "prefix": "192.0.2.0/24", "extra": 1}]),
                           domain("red", 1002)]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(tunnels=[{}])]), "INVALID_CONFIG"),
            (replace(vrfs=[domain(policies=[{}])]), "INVALID_CONFIG"),
        ])
        unknown_key_cases = [
            lambda value: value.update(extra=1),
            lambda value: value["vrfs"][0].update(extra=1),
            lambda value: value["vrfs"][0]["members"][0].update(extra=1),
            lambda value: value["vrfs"][0]["routes"][0].update(extra=1),
        ]
        for mutate in unknown_key_cases:
            candidate = replace()
            mutate(candidate)
            invalid.append((candidate, "INVALID_CONFIG"))
        for params, expected in invalid:
            with self.subTest(params=params):
                before = self.store.load()
                result = self.call(params)
                self.assertFalse(result["ok"])
                self.assertEqual(result["errorCode"], expected)
                self.assertEqual(self.store.load(), before)
        self.assertEqual(self.backend.applies, 0)

    def test_apply_and_readback_failures_leave_store_unpersisted(self):
        self.backend.apply_error = True
        self.assertEqual(self.call(replace())["errorCode"], "APPLY_FAILED")
        self.assertIsNone(self.store.load())
        self.backend.apply_error = False
        for mismatch in ("empty", "missing", "wrong"):
            self.backend.mismatch = mismatch == "empty"
            if mismatch == "missing":
                self.backend.read_back = lambda: [{**domain(), "linuxTableId": None}]
            elif mismatch == "wrong":
                self.backend.read_back = lambda: [
                    {**domain(), "linuxTableId": 1002, "vppTableId": 1001}
                ]
            self.assertEqual(self.call(replace())["errorCode"], "MISMATCH")
            self.assertIsNone(self.store.load())
            self.backend.read_back = RecordingBackend.read_back.__get__(self.backend)
        self.backend.read_error = True
        self.assertEqual(self.call(replace())["errorCode"], "MISMATCH")
        self.assertIsNone(self.store.load())

    def test_read_strictness_and_backend_reboot(self):
        self.store.save({"generation": 1, "vrfs": [domain()]})
        result = read_actual({"contract": 1, "generation": 4}, self.store, NullBackend())
        self.assertEqual(result["actual"], {"contract": 1, "generation": 1, "vrfs": []})
        for params in (
            {"contract": 2, "generation": 1},
            {"contract": True, "generation": 1},
            {"contract": 1, "generation": 0},
            {"contract": 1, "generation": True},
            {"contract": 1, "generation": 1, "extra": None},
            {"contract": 1},
        ):
            failure = read_actual(params, self.store, NullBackend())
            self.assertFalse(failure["ok"])
            self.assertEqual(failure["errorCode"], "UNSUPPORTED")
            self.assertIsNone(failure["actual"])
        read_no_state = read_actual({"contract": 1, "generation": 2}, MemoryStore(), NullBackend())
        self.assertEqual(read_no_state["actual"], {"contract": 1, "generation": 0, "vrfs": []})


class NullBackendTests(unittest.TestCase):
    def test_effective_shape_contains_table_ids(self):
        backend = NullBackend()
        backend.apply([domain()])
        self.assertEqual(backend.read_back(), [
            {**domain(), "linuxTableId": None, "vppTableId": 1001}
        ])


if __name__ == "__main__":
    unittest.main()
