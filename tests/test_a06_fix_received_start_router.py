"""A06: fix_received_message / start-router aggregation with params:null.

Documented behaviour under test (see fwutils.fix_received_message):
  * start-router, params missing or null  -> {'message': 'start-router'} (params key absent)
  * start-router, params dict             -> unchanged contract (interfaces/routes aggregated)
  * start-router, params any other type   -> invalid: error logged, returns None
Executes the real function from fwutils.py via AST extraction.
"""
import copy
import re
import sys
import traceback
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, __import__("os").path.dirname(__file__))
import fw_ast_loader  # noqa: E402


class TestFixReceivedStartRouter(unittest.TestCase):
    def setUp(self):
        self.log = Mock()
        ns = {
            "copy": copy, "re": re, "traceback": traceback,
            "fwglobals": SimpleNamespace(log=self.log, g=SimpleNamespace(router_cfg=Mock())),
            "decompress_params": Mock(),
        }
        fw_ast_loader.load_functions("fwutils.py", ["fix_received_message"], ns)
        self.fix = ns["fix_received_message"]

    # ---- null / missing -------------------------------------------------
    def test_params_null_is_normalized_to_no_params(self):
        original = {"message": "start-router", "params": None}
        snapshot = copy.deepcopy(original)
        self.assertEqual(self.fix(original), {"message": "start-router"})
        self.assertEqual(original, snapshot)          # input not mutated
        self.log.error.assert_not_called()

    def test_params_missing_unchanged(self):
        self.assertEqual(self.fix({"message": "start-router"}), {"message": "start-router"})
        self.log.error.assert_not_called()

    def test_extra_top_level_keys_survive_null_normalization(self):
        out = self.fix({"message": "start-router", "params": None, "seq": 7})
        self.assertEqual(out, {"message": "start-router", "seq": 7})

    # ---- non-dict params: explicit rejection ---------------------------
    def test_non_dict_params_rejected_explicitly(self):
        for bad in (False, True, 0, 1, -1, 1.5, "", "interfaces", "x", [], [1], ["interfaces"], (1,)):
            with self.subTest(params=bad):
                self.log.reset_mock()
                self.assertIsNone(self.fix({"message": "start-router", "params": bad}))
                self.log.error.assert_called_once()
                self.assertIn("start-router", self.log.error.call_args[0][0])

    # ---- dict params preserved -----------------------------------------
    def test_empty_dict_preserved(self):
        self.assertEqual(self.fix({"message": "start-router", "params": {}}),
                         {"message": "start-router", "params": {}})

    def test_plain_dict_preserved_and_deep_copied(self):
        original = {"message": "start-router", "params": {"vxlan_port": 4789, "x": {"y": [1]}}}
        out = self.fix(original)
        self.assertEqual(out, original)
        self.assertIsNot(out["params"], original["params"])
        self.assertIsNot(out["params"]["x"], original["params"]["x"])

    def test_dict_with_interfaces_and_routes_aggregated(self):
        original = {"message": "start-router", "params": {
            "interfaces": [{"dev_id": "pci:1"}, {"dev_id": "pci:2"}],
            "routes": [{"addr": "1.1.1.0/24"}],
            "keep": 1}}
        snapshot = copy.deepcopy(original)
        self.assertEqual(self.fix(original), {"message": "aggregated", "params": {"requests": [
            {"message": "add-interface", "params": {"dev_id": "pci:1"}},
            {"message": "add-interface", "params": {"dev_id": "pci:2"}},
            {"message": "add-route", "params": {"addr": "1.1.1.0/24"}},
            {"message": "start-router", "params": {"keep": 1}}]}})
        self.assertEqual(original, snapshot)

    def test_dict_with_only_interfaces_gives_paramless_start_router(self):
        out = self.fix({"message": "start-router", "params": {"interfaces": [{"dev_id": "pci:1"}]}})
        self.assertEqual(out["params"]["requests"][-1], {"message": "start-router"})

    # ---- aggregation ----------------------------------------------------
    def test_aggregated_with_null_params_start_router_normalized(self):
        msg = {"message": "aggregated", "params": {"requests": [
            {"message": "add-interface", "params": {"dev_id": "pci:1"}},
            None,
            {"message": "start-router", "params": None}]}}
        self.assertEqual(self.fix(msg), {"message": "aggregated", "params": {"requests": [
            {"message": "add-interface", "params": {"dev_id": "pci:1"}},
            {"message": "start-router"}]}})
        self.log.error.assert_not_called()

    def test_aggregated_with_valid_start_router_dict_preserved(self):
        msg = {"message": "aggregated", "params": {"requests": [
            {"message": "start-router", "params": {"a": 1}}]}}
        self.assertEqual(self.fix(msg), msg)

    def test_aggregated_with_invalid_start_router_params_rejected(self):
        msg = {"message": "aggregated", "params": {"requests": [
            {"message": "start-router", "params": "bogus"}]}}
        self.assertIsNone(self.fix(msg))
        self.log.error.assert_called_once()

    def test_list_aggregation_with_null_start_router(self):
        out = self.fix([{"message": "start-router", "params": None},
                        {"message": "add-route", "params": {"addr": "a"}}])
        self.assertEqual(out["message"], "aggregated")
        self.assertEqual(out["params"]["requests"][0], {"message": "start-router"})

    def test_other_messages_unaffected_by_null_params(self):
        # only start-router is normalized; other messages keep prior behaviour
        self.assertEqual(self.fix({"message": "stop-router", "params": None}),
                         {"message": "stop-router", "params": None})
        out = self.fix({"message": "add-interface", "params": [{"dev_id": "a"}, {"dev_id": "b"}]})
        self.assertEqual(len(out["params"]["requests"]), 2)


if __name__ == "__main__":
    unittest.main()
