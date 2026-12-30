import re
import unittest
from unittest.mock import Mock, call

from tests.fw_ast_loader import load_functions


class CreateTunTapInVppTests(unittest.TestCase):
    def setUp(self):
        self.cli = Mock()
        self.cli.popen.return_value.read.return_value = ''
        self.cli.execute_one.return_value = 'tap0\n'
        self.log = Mock()
        self.create = load_functions('fwutils.py', [
            'create_tun_tap_in_vpp', '_vpp_cli_reported_failure',
        ], {
            'os': self.cli,
            're': re,
            'fwglobals': Mock(log=self.log),
            'vpp_cli_execute_one': self.cli.execute_one,
            'vpp_cli_execute': self.cli.execute,
        })['create_tun_tap_in_vpp']

    def test_tap_ignores_no_vppsb_and_sets_address(self):
        name = self.create('192.0.2.1/24', 'host0', is_tap=True, no_vppsb=True)
        self.assertEqual(name, 'tap0')
        self.cli.execute_one.assert_called_once_with('create tap host-if-name host0')
        self.assertNotIn('no-vppsb', self.cli.execute_one.call_args.args[0])
        self.cli.execute.assert_called_once_with([
            'set interface ip address tap0 192.0.2.1/24',
            'set interface state tap0 up',
        ])

    def assert_create_fails(self, output):
        self.cli.execute_one.return_value = output
        with self.assertRaises(Exception) as raised:
            self.create('NONE', 'host0', is_tap=True)
        self.cli.execute.assert_not_called()
        self.assertIn('create tap host-if-name host0', str(raised.exception))
        self.assertIn(str(output), str(raised.exception))

    def test_cli_error(self):
        self.assert_create_fails("create tap: unknown input `no-vppsb'\n")

    def test_error_ending_in_valid_name(self):
        self.assert_create_fails('create tap: failed to create tap0\n')

    def test_invalid_last_token(self):
        for output in ("create tap: unknown input `'\n", "VPP\n'", 'xtap0', 'tap1x', 'tap'):
            with self.subTest(output=output):
                self.assert_create_fails(output)

    def test_missing_output(self):
        for output in (None, '', '  \n'):
            with self.subTest(output=output):
                self.assert_create_fails(output)

    def test_banner(self):
        self.cli.execute_one.return_value = 'VPP 26.02\nWelcome\ntap1\n  '
        self.assertEqual(self.create('NONE', 'host0', is_tap=True), 'tap1')
        self.cli.execute.assert_called_once_with(['set interface state tap1 up'])

    def test_tun(self):
        self.cli.execute_one.return_value = 'tun0'
        self.assertEqual(self.create('NONE', 'host0', no_vppsb=True), 'tun0')
        self.cli.execute_one.assert_called_once_with('create tap host-if-name host0 tun')
        self.cli.execute.assert_called_once_with(['set interface state tun0 up'])

    def test_recreate_existing_tap(self):
        self.cli.popen.return_value.read.return_value = 'Interface: tap7 (ifindex 7)\n  name "host0"'
        self.assertEqual(self.create('NONE', 'host0', recreate_if_exists=True, is_tap=True), 'tap0')
        self.cli.assert_has_calls([
            call.system('sudo vppctl delete tap tap7'),
            call.execute_one('create tap host-if-name host0'),
            call.execute(['set interface state tap0 up']),
        ])

    def test_existing_tap_without_recreate(self):
        self.cli.popen.return_value.read.return_value = 'Interface: tap7 (ifindex 7)\n  name "host0"'
        with self.assertRaisesRegex(Exception, 'already exists'):
            self.create('NONE', 'host0', is_tap=True)
        self.cli.system.assert_not_called()
        self.cli.execute_one.assert_not_called()
        self.cli.execute.assert_not_called()
