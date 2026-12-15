"""Offline tests for STUN cache transitions."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch


def load_fwstun():
    spec = importlib.util.spec_from_file_location(
        'fwstun', Path(__file__).resolve().parents[2] / 'fwstun.py')
    module = importlib.util.module_from_spec(spec)
    dependencies = {name: Mock() for name in
                    ('fwglobals', 'fwtunnel_stats', 'fwutils', 'fwthread', 'stun', 'fwobject')}
    dependencies['fwobject'].FwObject = object
    with patch.dict(sys.modules, dependencies), patch.object(sys, 'path', sys.path.copy()):
        spec.loader.exec_module(module)
    return module


class TestStun(unittest.TestCase):
    def setUp(self):
        m = self.module = load_fwstun()
        m.time = Mock()
        m.time.time.return_value = 100
        m.fwglobals.g.router_threads.teardown = False
        m.fwglobals.g.router_cfg.get_interfaces.return_value = [{'useStun': True}]
        m.fwglobals.g.router_cfg.get_tunnels.return_value = [{'tunnel-id': 1, 'dev_id': 'a'}]
        m.fwtunnel_stats.tunnel_stats_get.return_value = {1: {'status': 'up'}}
        m.fwutils.get_all_interfaces.return_value = ({'a': {'addr': '192.0.2.2', 'gw': '192.0.2.1'}}, [])
        m.fwglobals.g.cache.stun_cache = {}
        m.fwglobals.g.cache.sym_nat_cache = {}
        m.fwglobals.g.cfg.debug = {'agent': {'features': {'stun': {'enabled': True}}}}
        s = self.stun = m.FwStun()
        s.log = Mock()
        s.vxlan_port = 4789
        s._log_address_cache = Mock()
        s._send_single_stun_request = Mock(return_value=('nat', '203.0.113.1', 1234, 2))
        self.entry = s.initialize_addr('a', '192.0.2.2', '192.0.2.1')

    def test_up_preserves_backoff_then_retries(self):
        s = self.stun
        s._handle_stun_none_response('a')
        s._handle_down_tunnels()
        s._send_stun_requests()
        s._send_single_stun_request.assert_not_called()
        self.module.time.time.return_value = 160
        s._send_stun_requests()
        s._send_single_stun_request.assert_called_once()
        self.assertTrue(self.entry['success'])

    def test_up_requires_both_fields(self):
        for ip, port in [('', 1234), ('203.0.113.1', '')]:
            self.entry.update(public_ip=ip, public_port=port, success=True)
            self.stun._handle_down_tunnels()
            self.assertFalse(self.entry['success'])

    def test_up_keeps_valid_mapping_and_cancels_only_its_probe(self):
        s = self.stun
        self.entry.update(public_ip='203.0.113.1', public_port=1234, send_time=130)
        s.sym_nat_cache.update(a={'probe_time': 125}, b={'probe_time': 135})
        s._handle_down_tunnels()
        self.assertTrue(self.entry['success'])
        self.assertEqual(self.entry['send_time'], 0)
        self.assertEqual(s.sym_nat_cache, {'a': {'probe_time': 0}, 'b': {'probe_time': 135}})

    def test_reset_and_refresh_keep_server_for_unchanged_wan(self):
        s = self.stun
        s._send_stun_requests()
        connected = self.module.fwtunnel_stats.get_if_addr_in_connected_tunnels
        connected.return_value = {'192.0.2.2'}
        s._reset_all()
        self.assertTrue(self.entry['success'])
        connected.return_value = set()
        s._reset_all()
        s._update_cache_from_OS()
        self.assertFalse(self.entry['success'])
        self.assertEqual(self.entry['public_ip'], '')
        s._send_stun_requests()
        s._send_single_stun_request.assert_called_with('192.0.2.2', 4789, 2)

    def test_changed_wan_discards_old_reply_and_allows_cache_growth(self):
        s = self.stun

        def change_wan(*args):
            s.add_addr('a', '192.0.2.3', '192.0.2.1')
            s.add_addr('b', '192.0.2.4', '192.0.2.1')
            return 'nat', '203.0.113.1', 1234, 2

        s._send_single_stun_request.side_effect = change_wan
        s._send_stun_requests()
        self.assertFalse(self.entry['success'])

    def test_socket_error_does_not_block_other_wan(self):
        s = self.stun
        s.add_addr('b', '192.0.2.3', '192.0.2.1')
        s._send_single_stun_request.side_effect = [OSError(), ('nat', '203.0.113.1', 1234, 2)]
        s._send_stun_requests()
        self.assertEqual(self.entry['send_time'], 160)
        self.assertTrue(s.stun_cache['b']['success'])

    def test_incomplete_reply_retries(self):
        self.stun._send_single_stun_request.return_value = ('nat', '', 1234, 2)
        self.stun._send_stun_requests()
        self.assertFalse(self.entry['success'])
        self.assertEqual(self.entry['send_time'], 160)

    def test_mixed_tunnels_keep_down_delay_and_probe(self):
        m = self.module
        m.fwglobals.g.router_cfg.get_tunnels.return_value.append(
            {'tunnel-id': 2, 'dev_id': 'a', 'src': '192.0.2.2'})
        m.fwtunnel_stats.tunnel_stats_get.return_value[2] = {'status': 'down'}
        m.fwutils.get_all_interfaces.return_value[1].append('192.0.2.2')
        self.stun._send_stun_requests()
        self.stun._handle_down_tunnels()
        self.assertFalse(self.entry['success'])
        self.assertEqual(self.entry['send_time'], 130)
        self.assertEqual(self.stun.sym_nat_cache['a']['probe_time'], 125)
