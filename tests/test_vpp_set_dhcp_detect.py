import importlib.util
from pathlib import Path
import sys
from types import ModuleType
import unittest
from unittest.mock import Mock, patch


def load_fwutils():
    stub_names = """
        psutil yaml fw_os_utils fwglobals fwlte fwnetplan fwpppoe fwqos
        fwfirewall fwtranslate_add_switch fwwifi fwsystem_checker_common dpdk-devbind
    """.split()
    stubs = {name: ModuleType(name) for name in stub_names}
    stubs["fwglobals"].log = Mock()
    imported_names = {
        "netaddr": "IPAddress IPNetwork",
        "fw_traffic_identification": "FwTrafficIdentifications",
        "fwapplications_api": "call_applications_hook",
        "fwapplications_cfg": "FwApplicationsCfg",
        "fwcfg_request_handler": "FwCfgMultiOpsWithRevert",
        "fwdhcp_server": "FwDhcpServer restore_config_safe",
        "fw_fqdn_resolver": "FwFqdnResolver",
        "fwfrr": "FwFrr",
        "fwikev2": "FwIKEv2",
        "fwjobs": "FwJobs",
        "fwmultilink": "FwMultilink",
        "fwpolicies": "FwPolicies",
        "fwrouter_cfg": "FwRouterCfg",
        "fwroutes": "FwLinuxRoutes",
        "fwsystem_cfg": "FwSystemCfg",
        "fwwan_monitor": "get_wan_failover_metric",
        "tools.common.fw_vpp_startupconf": "FwStartupConf",
    }
    for module_name, names in imported_names.items():
        module = ModuleType(module_name)
        for name in names.split():
            setattr(module, name, Mock())
        stubs[module_name] = module

    source = Path(__file__).resolve().parents[1] / "fwutils.py"
    spec = importlib.util.spec_from_file_location("fwutils", source)
    module = importlib.util.module_from_spec(spec)
    stubs["fwutils"] = module
    with patch.dict(sys.modules, stubs), patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(module)
    return module


class TestVppSetDhcpDetect(unittest.TestCase):
    dev_id = "pci:synthetic"
    add_command = "set interface ip address test-wan 169.254.2.2/32"

    @classmethod
    def setUpClass(cls):
        cls.fwutils = load_fwutils()

    def setUp(self):
        self.index = Mock(return_value=255)
        self.name = Mock(return_value="test-wan")
        self.cli = Mock(return_value="")
        self.enterContext(patch.multiple(
            self.fwutils,
            dev_id_to_vpp_sw_if_index=self.index,
            vpp_sw_if_index_to_name=self.name,
            _vppctl_read=self.cli,
        ))
        self.fwutils.fwglobals.log.reset_mock()

    def test_missing_index(self):
        self.index.return_value = None
        success, error = self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=False)
        self.assertFalse(success)
        self.assertIn(self.dev_id, error)
        self.name.assert_not_called()
        self.cli.assert_not_called()

    def test_out_of_range_index(self):
        for index in (-1, 0xffffffff, 254 * 254):
            with self.subTest(index=index):
                self.index.return_value = index
                self.assertEqual(
                    self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=False),
                    (False, "invalid VPP WAN interface index"),
                )
        self.name.assert_not_called()
        self.cli.assert_not_called()

    def test_malformed_index_types(self):
        for index in (True, False, "1", "", 1.0, b"1", [1], (1,), {}, object()):
            with self.subTest(index=index):
                self.index.return_value = index
                self.assertEqual(
                    self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=False),
                    (False, "invalid VPP WAN interface index"),
                )
        self.name.assert_not_called()
        self.cli.assert_not_called()

    def test_index_zero_add_and_remove(self):
        # VPP sw_if_index 0 (local0) is a valid unsigned index, not "missing".
        self.index.return_value = 0
        for remove, op in ((False, ""), (True, "del ")):
            with self.subTest(remove=remove):
                self.cli.reset_mock()
                self.assertEqual(
                    self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=remove),
                    (True, None),
                )
                self.name.assert_called_with(0)
                self.cli.assert_called_once_with(
                    "set interface ip address %stest-wan 169.254.1.1/32" % op,
                    wait=False,
                )

    def test_index_upper_bound(self):
        self.index.return_value = 254 * 254 - 1
        self.assertEqual(
            self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=False), (True, None)
        )
        self.cli.assert_called_once_with(
            "set interface ip address test-wan 169.254.254.254/32", wait=False
        )

    def test_missing_or_invalid_name(self):
        for name in (None, "", 123, b"test-wan", ["test-wan"]):
            with self.subTest(name=name):
                self.name.return_value = name
                success, error = self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=False)
                self.assertFalse(success)
                self.assertIn(self.dev_id, error)
        self.cli.assert_not_called()

    def test_whitespace_or_control_names(self):
        for name in (
            " ", "test wan", " test-wan", "test-wan ", "test\twan", "test-wan\n",
            "test\rwan", "test\x00wan", "test\x0bwan", "test\x0cwan",
            "test\x1bwan", "test\x7fwan", "test\x85wan", "test\u00a0wan",
            "test\u2028wan",
        ):
            for remove in (False, True):
                with self.subTest(name=name, remove=remove):
                    self.name.return_value = name
                    success, error = self.fwutils.vpp_set_dhcp_detect(
                        self.dev_id, remove=remove
                    )
                    self.assertFalse(success)
                    self.assertIn(self.dev_id, error)
        self.cli.assert_not_called()

    def test_non_alphanumeric_names_allowed(self):
        # Only tokenization-altering characters are rejected, not punctuation.
        for name in ("GigabitEthernet0/8/0", "tap_1.2-3", "loop0", "vxlan_tunnel:1"):
            with self.subTest(name=name):
                self.cli.reset_mock()
                self.name.return_value = name
                self.assertEqual(
                    self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=False),
                    (True, None),
                )
                self.cli.assert_called_once_with(
                    "set interface ip address %s 169.254.2.2/32" % name, wait=False
                )

    def test_cli_failures(self):
        for remove in (False, True):
            for output in (
                None, "unknown input", "unknown interface test-wan",
                "expected IP4/IP6 address/length", "ERROR", "Failed", "ret=-1",
                "Invalid address", "No Such interface",
            ):
                with self.subTest(output=output, remove=remove):
                    self.cli.return_value = output
                    success, error = self.fwutils.vpp_set_dhcp_detect(
                        self.dev_id, remove=remove
                    )
                    self.assertFalse(success)
                    self.assertIn(str(output), error)
                    self.assertIn("failed vppctl_cmd=", error)
                    self.fwutils.fwglobals.log.debug.assert_not_called()

    def test_empty_output_success_add_and_remove(self):
        for remove in (False, True):
            with self.subTest(remove=remove):
                self.cli.return_value = ""
                self.assertEqual(
                    self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=remove),
                    (True, None),
                )
        self.fwutils.fwglobals.log.debug.assert_not_called()

    def test_empty_output(self):
        self.assertEqual(
            self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=False), (True, None)
        )
        self.cli.assert_called_once_with(self.add_command, wait=False)
        self.fwutils.fwglobals.log.debug.assert_not_called()

    def test_unexpected_output(self):
        self.cli.return_value = "VPP diagnostic"
        self.assertEqual(
            self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=False), (True, None)
        )
        debug = self.fwutils.fwglobals.log.debug
        debug.assert_called_once()
        self.assertIn(self.cli.return_value, debug.call_args.args[0])

    def test_remove(self):
        self.assertEqual(
            self.fwutils.vpp_set_dhcp_detect(self.dev_id, remove=True), (True, None)
        )
        self.cli.assert_called_once_with(
            "set interface ip address del test-wan 169.254.2.2/32", wait=False
        )


if __name__ == "__main__":
    unittest.main()
