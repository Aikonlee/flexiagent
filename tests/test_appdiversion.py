"""Tests for the application diversion contract."""

import copy
import os
import sys
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from appdiversion import advertisement, apply_replace, read_actual
from appdiversion.backend import NullBackend
from appdiversion.store import MemoryStore


def policy(policy_id="policy-a", **updates):
    value = {
        "id": policy_id,
        "revision": 1,
        "subject": {"kind": "app", "identifier": "com.example.app"},
        "match": {
            "protocol": "tcp",
            "ports": {"from": 80, "to": 8080},
            "destination": "192.0.2.0/24",
        },
        "egress": {"kind": "underlay"},
    }
    value.update(updates)
    return value


def replace(generation=1, policies=None, **updates):
    value = {
        "contract": 1,
        "generation": generation,
        "policies": [policy()] if policies is None else policies,
    }
    value.update(updates)
    return value


class RecordingBackend:
    def __init__(self):
        self.policies = []
        self.apply_error = False
        self.mismatch = False
        self.read_error = False
        self.applies = 0

    def apply(self, policies):
        self.applies += 1
        if self.apply_error:
            raise RuntimeError("backend failed")
        self.policies = copy.deepcopy(policies)

    def read_back(self):
        if self.read_error:
            raise RuntimeError("backend read failed")
        if self.mismatch:
            return []
        return self.policies


class AdvertisementTests(unittest.TestCase):
    def test_build_tuple_shape_and_validation(self):
        self.assertEqual(advertisement("agent", "linux", "vpp"), {
            "appDiversion": {
                "contract": 1,
                "agentBuild": "agent",
                "linuxBuild": "linux",
                "vppBuild": "vpp",
                "identityKinds": ["app"],
            }
        })
        for value in ("", " agent", "agent ", None, 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                advertisement(value, "linux", "vpp")
        for value in ("", " linux", "linux ", None, 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                advertisement("agent", value, "vpp")
        for value in ("", " vpp", "vpp ", None, 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                advertisement("agent", "linux", value)


class ReplaceTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.backend = RecordingBackend()

    def call(self, params):
        return apply_replace(params, self.store, self.backend)

    def test_apply_and_read_back_exact_normalized_policies(self):
        result = self.call(replace(policies=[policy("z"), policy("a")]))
        expected = [policy("a"), policy("z")]
        self.assertTrue(result["ok"])
        self.assertEqual(self.backend.policies, expected)
        self.assertEqual(self.store.load(), {"generation": 1, "policies": expected})
        self.assertEqual(read_actual({"contract": 1, "generation": 5}, self.store, self.backend)["actual"], {
            "contract": 1,
            "generation": 1,
            "policies": expected,
        })

    def test_higher_generation_empty_policy_set_removes_configuration(self):
        self.assertTrue(self.call(replace())["ok"])
        self.assertTrue(self.call(replace(generation=2, policies=[]))["ok"])
        self.assertEqual(self.store.load(), {"generation": 2, "policies": []})
        self.assertEqual(self.backend.read_back(), [])

    def test_generation_fence_and_identical_replay(self):
        first = replace()
        self.assertTrue(self.call(first)["ok"])
        self.assertTrue(self.call(copy.deepcopy(first))["ok"])
        self.assertEqual(self.backend.applies, 1)
        self.assertEqual(self.call(replace(generation=1, policies=[]))["errorCode"], "INVALID_CONFIG")
        self.assertEqual(self.call(replace(generation=0))["errorCode"], "INVALID_CONFIG")
        self.assertEqual(self.backend.applies, 1)
        self.assertEqual(self.store.load()["generation"], 1)

    def test_replay_restores_lost_state(self):
        self.assertTrue(self.call(replace())["ok"])
        self.backend.policies = []
        self.assertTrue(self.call(replace())["ok"])
        self.assertEqual(self.backend.applies, 2)
        self.assertEqual(self.backend.read_back(), [policy()])
        self.assertEqual(self.store.load(), {"generation": 1, "policies": [policy()]})

    def test_replay_corrects_drift(self):
        self.assertTrue(self.call(replace())["ok"])
        self.backend.policies = [policy("other")]
        self.assertTrue(self.call(replace())["ok"])
        self.assertEqual(self.backend.applies, 2)
        self.assertEqual(self.backend.read_back(), [policy()])

    def assert_replay_failure(self, code):
        previous = self.store.load()
        with patch.object(self.store, "save") as save:
            result = self.call(replace())
            self.assertFalse(result["ok"])
            self.assertEqual(result["errorCode"], code)
            save.assert_not_called()
        self.assertEqual(self.store.load(), previous)

    def test_replay_apply_failure_preserves_drift(self):
        self.assertTrue(self.call(replace())["ok"])
        self.backend.policies = [policy("other")]
        self.backend.apply_error = True
        self.assert_replay_failure("APPLY_FAILED")
        self.assertEqual(self.backend.applies, 2)
        self.assertEqual(self.backend.read_back(), [policy("other")])

    def test_replay_read_error_skips_apply(self):
        self.assertTrue(self.call(replace())["ok"])
        self.backend.read_error = True
        self.assert_replay_failure("MISMATCH")
        self.assertEqual(self.backend.applies, 1)

    def test_replay_mismatch_after_reapply(self):
        self.assertTrue(self.call(replace())["ok"])
        self.backend.policies = []
        self.backend.mismatch = True
        self.assert_replay_failure("MISMATCH")
        self.assertEqual(self.backend.applies, 2)
        self.assertEqual(self.backend.policies, [policy()])

    def test_validation_contract(self):
        invalid_inputs = []
        invalid_inputs.extend([
            replace(contract=2),
            replace(contract=True),
            {"generation": 1, "policies": []},
            replace(generation=True),
            replace(generation="1"),
            replace(generation=0),
            replace(generation=9007199254740992),
            replace(policies={}),
            replace(extra=True),
        ])
        for mutator in (
            lambda p: p.update(extra=True),
            lambda p: p["subject"].update(extra=True),
            lambda p: p["match"].update(extra=True),
            lambda p: p["match"]["ports"].update(extra=True),
            lambda p: p["egress"].update(extra=True),
        ):
            candidate = replace()
            mutator(candidate["policies"][0])
            invalid_inputs.append(candidate)

        candidate = replace()
        candidate["policies"][0]["subject"] = {"kind": "other", "identifier": "x"}
        invalid_inputs.append(candidate)
        for identifier in ("", " ", " x", "x ", "x\n", "x\x7f", "x\x85"):
            candidate = replace()
            candidate["policies"][0]["subject"]["identifier"] = identifier
            invalid_inputs.append(candidate)
        for field, value in (("id", ""), ("id", 1), ("revision", 0), ("revision", True)):
            candidate = replace()
            candidate["policies"][0][field] = value
            invalid_inputs.append(candidate)
        candidate = replace()
        candidate["policies"][0]["revision"] = 9007199254740992
        invalid_inputs.append(candidate)
        candidate = replace(policies=[policy("duplicate"), policy("duplicate")])
        invalid_inputs.append(candidate)

        for protocol in ("icmp", "", 1):
            candidate = replace()
            candidate["policies"][0]["match"]["protocol"] = protocol
            invalid_inputs.append(candidate)
        for value in ("192.0.2.1/24", "192.0.2.0/33", "2001:db8::/32", "192.0.2.0", None):
            candidate = replace()
            candidate["policies"][0]["match"]["destination"] = value
            invalid_inputs.append(candidate)
        for port_range in (
            {"from": 81, "to": 80},
            {"from": 0, "to": 80},
            {"from": 1, "to": 65536},
            {"from": True, "to": 80},
            {"from": 1, "to": "80"},
        ):
            candidate = replace()
            candidate["policies"][0]["match"]["ports"] = port_range
            invalid_inputs.append(candidate)
        candidate = replace()
        candidate["policies"][0]["match"].pop("destination")
        invalid_inputs.append(candidate)
        candidate = replace()
        candidate["policies"][0]["match"]["interfaceMark"] = 0
        invalid_inputs.append(candidate)
        candidate = replace()
        candidate["policies"][0]["match"]["interfaceMark"] = 4294967296
        invalid_inputs.append(candidate)
        candidate = replace()
        candidate["policies"][0]["match"]["interfaceMark"] = True
        invalid_inputs.append(candidate)

        for egress in (
            {"kind": "other"},
            {"kind": "underlay", "devId": "x"},
            {"kind": "interface"},
            {"kind": "interface", "devId": ""},
            {"kind": "interface", "devId": "x", "extra": 1},
            {"kind": "tunnel", "num": 0, "side": "A", "devId": "x"},
            {"kind": "tunnel", "num": True, "side": "A", "devId": "x"},
            {"kind": "tunnel", "num": 1, "side": "C", "devId": "x"},
            {"kind": "tunnel", "num": 1, "side": "A", "devId": ""},
            {"kind": "tunnel", "num": 1, "side": "A", "devId": "x", "extra": 1},
        ):
            candidate = replace()
            candidate["policies"][0]["egress"] = egress
            invalid_inputs.append(candidate)

        for candidate in invalid_inputs:
            with self.subTest(candidate=candidate):
                result = self.call(candidate)
                if candidate.get("contract") is not None and (
                    type(candidate.get("contract")) is not int or candidate.get("contract") != 1
                ):
                    expected_code = "UNSUPPORTED"
                elif "contract" not in candidate:
                    expected_code = "UNSUPPORTED"
                else:
                    expected_code = "INVALID_CONFIG"
                self.assertEqual(result["errorCode"], expected_code)
                self.assertIsNone(self.store.load())
        self.assertEqual(self.backend.applies, 0)

    def test_apply_failure_and_readback_mismatch_do_not_persist(self):
        self.backend.apply_error = True
        self.assertEqual(self.call(replace())["errorCode"], "APPLY_FAILED")
        self.assertIsNone(self.store.load())
        self.backend.apply_error = False
        self.backend.mismatch = True
        self.assertEqual(self.call(replace())["errorCode"], "MISMATCH")
        self.assertIsNone(self.store.load())


class ReadTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.backend = RecordingBackend()

    def test_read_empty_state_echo_stored_generation_and_strict_params(self):
        store = MemoryStore()
        backend = RecordingBackend()
        empty = read_actual({"contract": 1, "generation": 7}, store, backend)
        self.assertEqual(empty["generation"], 7)
        self.assertEqual(empty["actual"], {"contract": 1, "generation": 0, "policies": []})
        store.save({"generation": 3, "policies": [policy()]})
        backend.policies = [policy()]
        read = read_actual({"contract": 1, "generation": 9}, store, backend)
        self.assertEqual(read["generation"], 9)
        self.assertEqual(read["actual"]["generation"], 3)
        self.assertEqual(read["actual"]["policies"], [policy()])
        for params in (
            {"contract": 2, "generation": 1},
            {"contract": True, "generation": 1},
            {"contract": 1, "generation": 0},
            {"contract": 1, "generation": True},
            {"contract": 1, "generation": 1, "extra": None},
            {"contract": 1},
        ):
            with self.subTest(params=params):
                failure = read_actual(params, store, backend)
                self.assertFalse(failure["ok"])
                self.assertEqual(failure["errorCode"], "UNSUPPORTED")
                self.assertIsNone(failure["actual"])

    def test_read_uses_backend_effective_state_after_reboot(self):
        expected = [policy("a"), policy("z")]
        self.store.save({"generation": 1, "policies": expected})
        result = read_actual({"contract": 1, "generation": 5}, self.store, RecordingBackend())
        self.assertTrue(result["ok"])
        self.assertEqual(result["generation"], 5)
        self.assertEqual(result["actual"], {
            "contract": 1,
            "generation": 1,
            "policies": [],
        })

    def test_backend_read_exception_returns_mismatch(self):
        self.store.save({"generation": 1, "policies": [policy()]})
        self.backend.read_error = True
        result = read_actual({"contract": 1, "generation": 6}, self.store, self.backend)
        self.assertFalse(result["ok"])
        self.assertEqual(result["generation"], 6)
        self.assertEqual(result["errorCode"], "MISMATCH")
        self.assertIsNone(result["actual"])


class NullBackendTests(unittest.TestCase):
    def test_records_applied_policy_list(self):
        backend = NullBackend()
        backend.apply([])
        self.assertEqual(backend.read_back(), [])


if __name__ == "__main__":
    unittest.main()
