"""Offline regression tests without importing the agent's device dependencies."""
import ast
from contextlib import nullcontext
import re
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call

ROOT = Path(__file__).resolve().parents[2]


def load(path, *names, **bindings):
    tree = ast.parse((ROOT / path).read_text())
    tree.body = [node for node in tree.body if
                 (isinstance(node, ast.FunctionDef) and node.name in names) or
                 (isinstance(node, ast.Assign) and
                  getattr(node.targets[0], 'id', '') == 'DISTRO_CHECKER_MODULES')]
    exec(compile(tree, path, 'exec'), bindings)
    return SimpleNamespace(**bindings)


class OfflineTests(unittest.TestCase):
    def test_checker(self):
        distro = Mock()
        distro.name.return_value = 'Debian GNU/Linux'
        checker = load('tools/system_checker/fwsystem_checker.py',
                       'get_checker_module_name', distro=distro)
        for ident, like, expected in [('debian', '', 'ubuntu'), ('ubuntu', '', 'ubuntu'),
                                      ('derived', 'other debian', 'ubuntu'), ('os', '', None)]:
            distro.id.return_value, distro.like.return_value = ident, like
            self.assertEqual(checker.get_checker_module_name(), expected)
        self.assertTrue((ROOT / 'tools/system_checker/ubuntu.py').is_file())

    def test_dns(self):
        proc, globals_ = Mock(), Mock()
        utils = load('fwutils.py', 'get_linux_dns', re=re, subprocess=proc, fwglobals=globals_)
        status = b'Link 2 (eth0)\n Current DNS Server: 2001:db8::1\n'
        expected = {'eth0': {'Current DNS Server': '2001:db8::1'}}
        proc.check_output.side_effect = [status, FileNotFoundError(), status,
                                         FileNotFoundError(), FileNotFoundError()]
        self.assertEqual(utils.get_linux_dns(), expected)
        self.assertEqual(utils.get_linux_dns(), expected)
        self.assertEqual(utils.get_linux_dns(), {})
        modern = call(['resolvectl', 'status'])
        legacy = call(['systemd-resolve', '--status'])
        self.assertEqual(proc.check_output.call_args_list, [modern, modern, legacy, modern, legacy])
        globals_.log.error.assert_not_called()

    def test_taps(self):
        g = Mock()
        g.g.cache = SimpleNamespace(lock=nullcontext(), blacklist_interfaces={},
                                    linux_interfaces_by_name={}, vpp_if_name_to_dev_id={'eth0': 'pci:1'})
        utils = load('fwutils.py', 'get_interface_dev_id', '_is_vxlan_tunnel',
                     'vpp_if_name_to_dev_id', fwglobals=g, re=re,
                     is_interface_without_dev_id=lambda name: False,
                     build_interface_dev_id=lambda name: '', fw_os_utils=Mock(),
                     is_interface_assigned_to_vpp=lambda dev: True,
                     tap_to_vpp_if_name=lambda name: 'vxlan_tunnel5')
        for name in ('vxlan_tunnel5', None, 'vxlan_tunnel5'):
            self.assertEqual(utils.get_interface_dev_id('vpp4', name), '')
        self.assertIsNone(utils.vpp_if_name_to_dev_id('vxlan_tunnel5'))
        self.assertEqual(utils.get_interface_dev_id('vpp4', 'eth0'), 'pci:1')
        self.assertEqual(utils.get_interface_dev_id('vpp8', 'loop10'), '')
        g.log.error.assert_not_called()

    def test_map_miss_does_not_return_unrelated_hardware(self):
        g = Mock()
        g.g.cache = SimpleNamespace(dev_id_to_vpp_if_name={}, vpp_if_name_to_dev_id={})
        vmx = SimpleNamespace(if_name='vmx0', pci_addr=1)
        g.g.router_api.vpp_api.vpp.call.side_effect = [[], [vmx], []]
        utils = load('fwutils.py', '_build_dev_id_to_vpp_if_name_maps', fwglobals=g,
                     is_loopback_interface=lambda **kwargs: False,
                     _vppctl_read=lambda cmd: 'hardware dump' * 1000,
                     _get_group_delimiter=lambda *args: [], pci_bytes_to_str=str,
                     _log_if_map_miss=lambda *args, **kwargs: None,
                     fwpppoe=SimpleNamespace(build_dev_id_to_vpp_if_name_map=dict))
        self.assertIsNone(utils._build_dev_id_to_vpp_if_name_maps(None, 'missing'))
        self.assertEqual(g.g.cache.vpp_if_name_to_dev_id['vmx0'], 'pci:1')
        self.assertNotIn('hardware dump', str(g.log.debug.call_args_list))

    def test_nat44_ed_wan_setup_adds_no_output_feature(self):
        nat = load('fw_nat_command_helpers.py', 'get_nat_wan_setup_config')
        commands = nat.get_nat_wan_setup_config('pci:1')
        self.assertEqual(len(commands), 1)
        for action, remove in [('cmd', False), ('revert', True)]:
            cmd = commands[0][action]
            self.assertEqual(cmd['func'], 'vpp_wan_tap_inject_configure')
            self.assertEqual(cmd['module'], 'fwutils')
            self.assertEqual(cmd['params']['dev_id'], 'pci:1')
            self.assertIs(cmd['params']['remove'], remove)
            self.assertNotIn('api', cmd['params'])


if __name__ == '__main__':
    unittest.main()
