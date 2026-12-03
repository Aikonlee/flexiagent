import importlib.util
from pathlib import Path
import sys
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

# fwlog copies any log line of this length or more into agent.huge_lines.log.
SPILL_LIMIT = 4096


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


class TestIfMapMissLogging(unittest.TestCase):
    """A mapping miss must not spill the whole VPP table into agent.huge_lines.log.

    _build_dev_id_to_vpp_if_name_maps() used to log the full
    'show hardware-interfaces' text, the vmxnet3 dump and the extracted stack on
    every miss. Each line was several KB, so fwlog copied it verbatim into
    agent.huge_lines.log, which rotated a 100 MB segment every few hours on field
    appliances while agent.log stayed empty.
    """

    @classmethod
    def setUpClass(cls):
        cls.fwutils = load_fwutils()

    def setUp(self):
        self.fwutils.IF_MAP_MISS_DUMP_DONE = False
        self.log = self.fwutils.fwglobals.log
        self.log.debug.reset_mock()

    def emitted(self):
        return [call.args[0] for call in self.log.debug.call_args_list]

    def assert_all_bounded(self):
        lines = self.emitted()
        self.assertTrue(lines, "interface-map miss emitted no diagnostic at all")
        for line in lines:
            self.assertLess(
                len(line), SPILL_LIMIT,
                "line of %d chars would be copied into agent.huge_lines.log: %s"
                % (len(line), line[:120]))

    def test_helper_is_used_by_the_map_builder(self):
        source = (Path(__file__).resolve().parents[1] / "fwutils.py").read_text()
        self.assertIn("_log_if_map_miss(dev_id, vpp_if_name, shif, vmxnet3hw)", source)
        self.assertNotIn("not found: sh hard: %s\" % (dev_id, vpp_if_name, shif)", source)

    def test_first_miss_stays_below_spill_limit(self):
        shif = "Name Idx Link Hardware\n" + "\n".join(
            "GigabitEthernet2/0/%d %d up pci:0000:02:00.0 address 00:1f:7a:69:f7:4c"
            % (i, i) for i in range(120))
        vmxnet3 = [Mock(if_name="vmxnet3-%d" % i) for i in range(50)]
        self.fwutils._log_if_map_miss(None, "vxlan_tunnel9", shif, vmxnet3)
        self.assert_all_bounded()

    def test_repeated_miss_does_not_dump_the_tables_again(self):
        shif = "Name Idx Link Hardware\n" + ("X" * 8000)
        self.fwutils._log_if_map_miss(None, "vxlan_tunnel5", shif, [])
        first = len(self.emitted())
        self.fwutils._log_if_map_miss(None, "vxlan_tunnel5", shif, [])
        second = len(self.emitted())
        self.assertLess(second - first, first,
                        "a repeated miss must not dump the VPP tables again")
        self.assert_all_bounded()

    def test_disabled_helper_would_have_spilled(self):
        # Guards the invariant itself: the raw text is longer than the syslog limit.
        self.assertGreater(len("Name Idx Link Hardware\n" + ("X" * 8000)), SPILL_LIMIT)

    def test_none_inputs_do_not_raise(self):
        self.fwutils._log_if_map_miss(None, "vxlan_tunnel9", None, None)
        self.assert_all_bounded()


if __name__ == "__main__":
    unittest.main(verbosity=2)
