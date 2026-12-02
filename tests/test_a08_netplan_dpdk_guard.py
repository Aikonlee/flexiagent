"""A08: add_remove_netplan_interface must skip (not fail) for a recognized
DPDK-bound PCI interface that has no VPP tap and no kernel netdev, while
unknown devices must still error and the kernel-sysfs fallback is preserved.

Runs the real add_remove_netplan_interface from fwnetplan.py (AST extracted).
No network, no filesystem access outside stubs.
"""
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, __import__("os").path.dirname(__file__))
import fw_ast_loader  # noqa: E402


class Reached(Exception):
    """Raised by stub to prove execution got past the ifname resolution."""


class Base(unittest.TestCase):
    def build(self, tap=None, kernel=None, sw_if_index=None, vpp_tap=None,
              assigned=False, full="pci:0000:03:00.00", vpp_raises=False):
        log = Mock()
        fwutils = SimpleNamespace(
            is_vlan_interface=lambda dev_id=None: False,
            dev_id_to_tap=Mock(return_value=tap),
            dev_id_to_full=Mock(return_value=full),
            dev_id_parse=lambda d: tuple(d.split(":", 1)) if d and ":" in d else ("", ""),
            dev_id_to_vpp_sw_if_index=Mock(return_value=sw_if_index),
            vpp_sw_if_index_to_tap=Mock(return_value=vpp_tap),
            is_interface_assigned_to_vpp=Mock(return_value=assigned),
        )
        if vpp_raises:
            fwutils.dev_id_to_vpp_sw_if_index.side_effect = RuntimeError("vpp down")
        ns = {
            "fwutils": fwutils,
            "fwpppoe": SimpleNamespace(is_pppoe_interface=lambda dev_id=None: False),
            "fwglobals": SimpleNamespace(
                log=log,
                g=SimpleNamespace(NETPLAN_FILES={}, NETPLAN_FILE="/nonexistent/synthetic.yaml")),
            "get_wan_failover_metric": lambda metric, dev_id=None: metric,
            "_dev_id_to_linux_ifname": Mock(return_value=kernel),
            "_add_netplan_file": Mock(side_effect=Reached()),
            "copy": __import__("copy"), "yaml": None,
            "active_router_fn_extension": "run",
        }
        fw_ast_loader.load_functions("fwnetplan.py", ["add_remove_netplan_interface"], ns)
        self.ns, self.fwutils, self.log = ns, fwutils, log
        return ns["add_remove_netplan_interface"]

    def call(self, fn, dev_id="pci:0000:03:00.00", **kw):
        return fn(True, dev_id, "10.0.0.2/24", "10.0.0.1", 100, "no", "WAN", [], [], **kw)


class TestDpdkNoTapGuard(Base):
    def test_vpp_mapped_dpdk_no_tap_no_netdev_is_skipped(self):
        fn = self.build(sw_if_index=5)
        self.assertEqual(self.call(fn), (True, ""))
        self.ns["_add_netplan_file"].assert_not_called()   # no netplan write
        self.log.warning.assert_called()
        self.log.error.assert_not_called()

    def test_assigned_to_vpp_but_not_yet_mapped_is_skipped(self):
        fn = self.build(sw_if_index=None, assigned=True)
        self.assertEqual(self.call(fn), (True, ""))
        self.ns["_add_netplan_file"].assert_not_called()

    def test_unknown_pci_device_still_errors(self):
        fn = self.build(sw_if_index=None, assigned=False)
        ok, err = self.call(fn)
        self.assertFalse(ok)
        self.assertIn("was not found", err)
        self.assertIn("pci:0000:03:00.00", err)
        self.log.error.assert_called()

    def test_non_pci_unknown_device_still_errors_without_vpp_probe(self):
        fn = self.build(full="usb:1-1")
        ok, err = self.call(fn, dev_id="usb:1-1")
        self.assertFalse(ok)
        self.assertIn("was not found", err)
        self.fwutils.dev_id_to_vpp_sw_if_index.assert_not_called()
        self.fwutils.is_interface_assigned_to_vpp.assert_not_called()

    def test_unparseable_dev_id_still_errors(self):
        fn = self.build(full=None)
        ok, err = self.call(fn, dev_id="garbage")
        self.assertFalse(ok)
        self.assertIn("was not found", err)

    def test_probe_exception_is_unknown_device_error_not_crash(self):
        fn = self.build(vpp_raises=True)
        ok, err = self.call(fn)
        self.assertFalse(ok)
        self.assertIn("was not found", err)

    def test_mapped_device_with_vpp_tap_proceeds_with_that_tap(self):
        fn = self.build(sw_if_index=5, vpp_tap="vpp3")
        with self.assertRaises(Reached):       # got past ifname resolution
            self.call(fn)
        self.log.error.assert_not_called()


class TestExistingBehaviourPreserved(Base):
    def test_kernel_fallback_preserved_and_guard_not_consulted(self):
        fn = self.build(kernel="enp3s0", sw_if_index=5)
        with self.assertRaises(Reached):
            self.call(fn)
        self.fwutils.dev_id_to_vpp_sw_if_index.assert_not_called()

    def test_tap_preferred_over_everything(self):
        fn = self.build(tap="vpp1", kernel="enp3s0", sw_if_index=5)
        with self.assertRaises(Reached):
            self.call(fn)
        self.ns["_dev_id_to_linux_ifname"].assert_not_called()
        self.fwutils.dev_id_to_vpp_sw_if_index.assert_not_called()

    def test_explicit_if_name_bypasses_resolution(self):
        fn = self.build()
        with self.assertRaises(Reached):
            self.call(fn, if_name="given0")
        self.fwutils.dev_id_to_tap.assert_not_called()


if __name__ == "__main__":
    unittest.main()
