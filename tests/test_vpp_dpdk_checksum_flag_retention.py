"""Exercise DPDK regeneration with the agent's real startup.conf parser."""

import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from fw_ast_loader import load_functions
from tools.common.fw_vpp_startupconf import FwStartupConf


FLAG = "no-tx-checksum-offload"
PCI = "pci:0000:02:00.01"
USB = "usb:1-2:1.0"


class DpdkChecksumFlagRetentionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "startup.conf"
        namespace = load_functions(
            "fwutils.py",
            ["vpp_startup_conf_add_dpdk_config", "dev_id_to_short",
             "dev_id_parse", "dev_id_add_type", "generate_linux_interface_short_name"],
            {
                "FwStartupConf": FwStartupConf,
                "re": re,
                "fwqos": SimpleNamespace(has_qos_policy=lambda *_: False),
                "fwpppoe": SimpleNamespace(is_pppoe_interface=lambda **_: False),
                "is_loopback_interface": lambda **_: False,
                "dev_id_is_vmxnet3": lambda _: False,
                "dev_id_to_linux_if": lambda _: "eth_usb",
            },
        )
        self.regenerate = namespace["vpp_startup_conf_add_dpdk_config"]

    def rebuild(self, devices):
        self.assertEqual(self.regenerate(str(self.path), devices), (True, None))
        return FwStartupConf(self.path).get_root_element()["dpdk"]

    def test_global_flag_and_pci_device(self):
        self.path.write_text(f"unix {{ nodaemon }}\ndpdk {{\n  {FLAG}\n  dev 0000:03:00.0\n}}\n")
        self.assertEqual(self.rebuild([PCI]), [[FLAG, []], ["dev 0000:02:00.1", []]])
        self.assertEqual(FwStartupConf(self.path).get_root_element()["unix"], [["nodaemon", []]])

    def test_global_flag_and_usb_tap(self):
        self.path.write_text(f"dpdk {{ {FLAG} }}\n")
        self.assertEqual(self.rebuild([USB]), [
            [FLAG, []],
            ["vdev net_tap0,iface=tap_eth_usb", [["num-rx-queues 1 num-tx-queues 1", []]]],
        ])

    def test_empty_devices_retains_flag_before_early_return(self):
        self.path.write_text(f"dpdk {{ {FLAG} }}\n")
        self.assertEqual(self.rebuild([]), [[FLAG, []], ["no-pci", []]])

    def test_missing_dpdk_stanza_does_not_add_flag(self):
        self.path.write_text("unix { nodaemon }\n")
        self.assertEqual(self.rebuild([]), [["no-pci", []]])

    def test_existing_stanza_without_active_flag_keeps_current_policy(self):
        self.path.write_text(f"dpdk {{\n  # {FLAG}\n  no-multi-seg\n}}\n")
        self.assertEqual(self.rebuild([PCI]), [["dev 0000:02:00.1", []]])

    def test_nested_flags_are_not_promoted(self):
        self.path.write_text(
            f"dpdk {{\n  dev default {{ {FLAG} }}\n"
            f"  dev 0000:02:00.1 {{ no-multi-seg }}\n"
            f"  vdev net_tap9,iface=tap9 {{ {FLAG} }}\n}}\n"
        )
        self.assertEqual(self.rebuild([PCI]), [["dev 0000:02:00.1", []]])

    def test_invalid_checksum_directives_are_not_promoted(self):
        for directive in (f"{FLAG}-extra", f"{FLAG} on", f"{FLAG} {{}}",
                          f"{FLAG} {{ on }}"):
            with self.subTest(directive=directive):
                self.path.write_text(f"dpdk {{\n  {directive}\n}}\n")
                self.assertEqual(self.rebuild([]), [["no-pci", []]])

    def test_repeated_generation_is_idempotent(self):
        self.path.write_text(f"dpdk {{\n  {FLAG}\n  {FLAG}\n}}\n")
        first = self.rebuild([PCI, USB])
        self.assertEqual(first[FLAG], [])
        self.assertEqual(sum(key == FLAG for key, _ in first), 1)
        contents = self.path.read_text()
        self.assertEqual(self.rebuild([PCI, USB]), first)
        self.assertEqual(self.path.read_text(), contents)


if __name__ == "__main__":
    unittest.main()
