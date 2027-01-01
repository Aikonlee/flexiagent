import importlib.util
from pathlib import Path
import sys
from types import ModuleType
import unittest
from unittest.mock import Mock, patch


def load_module(name):
    source = Path(__file__).resolve().parents[1] / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestModifyInterfaceLabels(unittest.TestCase):
    wan = {"dev_id": "pci:0000:02:00.00", "gateway": "192.0.2.1", "addr": "192.0.2.2/24"}

    @classmethod
    def setUpClass(cls):
        names = """
            fwglobals fwlte fwpppoe fwutils fwwifi fw_nat_command_helpers
            fwqos fwtranslate_add_tunnel fw_os_utils fwobject
        """.split()
        stubs = {name: ModuleType(name) for name in names}
        stubs["fwobject"].FwObject = object
        stubs["fwglobals"].g = Mock()
        with patch.dict(sys.modules, stubs):
            cls.translator = load_module("fwtranslate_add_interface")
            cls.handler = load_module("fwcfg_request_handler").FwCfgRequestHandler

    def test_native_modify_selection(self):
        supported = self.translator.modify_interface_supported_params
        self.assertIsNone(supported["multilink"]["labels"])
        handler = Mock()
        handler.cfg_db.get_request_params.return_value = dict(self.wan, multilink={"labels": ["a"]})
        for change in ({}, {"addr": "192.0.2.3/24"}, {"gateway": "192.0.2.4"},
                       {"multilink": {"labels": ["b"], "other": True}}):
            with self.subTest(change=change):
                params = dict(self.wan, multilink={"labels": ["b"]})
                params.update(change)
                request = {"message": "modify-interface", "params": params}
                self.assertEqual(self.handler.compare_modify_params(handler, request, supported),
                                 not change)

    def assert_label_command(self, command, labels):
        self.assertEqual(command["func"], "vpp_update_labels")
        self.assertEqual(command["object"], "fwglobals.g.router_api.multilink")
        expected = {"remove": not labels, "dev_id": self.wan["dev_id"]}
        if labels:
            expected.update(labels=labels, next_hop=self.wan["gateway"])
        self.assertEqual(command["params"], expected)

    def check_update(self, old, new):
        previous = dict(self.wan, multilink={"labels": old}) if old else self.wan
        current = dict(self.wan, multilink={"labels": new})
        command, = self.translator.modify_interface(current, previous)
        self.assert_label_command(command["cmd"], new)
        self.assert_label_command(command["revert"], old)

    def test_add_first_label(self):
        self.check_update([], ["a"])

    def test_add_another_label(self):
        self.check_update(["a"], ["a", "b"])

    def test_remove_all_labels(self):
        self.check_update(["a"], [])

    def test_replace_labels(self):
        self.check_update(["a"], ["b"])

    def test_unchanged_labels(self):
        previous = dict(self.wan, multilink={"labels": ["a", "b"]})
        for labels in (["a", "b"], ["b", "a"]):
            current = dict(self.wan, multilink={"labels": labels})
            self.assertEqual(self.translator.modify_interface(current, previous), [])
