"""Check generated tunnel commands without starting the agent or VPP."""

import ast
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, patch
import sys

from netaddr import IPAddress, IPNetwork


def substitutions(value):
    if isinstance(value, dict):
        yield from value.get('substs', ())
        for item in value.values():
            yield from substitutions(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from substitutions(item)


def main():
    fwglobals = ModuleType('fwglobals')
    fwglobals.g = Mock()
    fwglobals.g.db = {'router_api': {'sa_id': 0, 'tunnel_bridges': {'vacant_ids': [5]}}}
    fwglobals.g.router_cfg.get_tunnel.return_value = None
    fwlte = ModuleType('fwlte')
    fwlte.is_lte_interface_by_dev_id = Mock(return_value=False)
    fwutils = ModuleType('fwutils')
    fwutils.get_vxlan_port = Mock(return_value=4789)
    fwutils.mac_str_to_bytes = lambda mac: bytes.fromhex(mac.replace(':', ''))
    fwutils.hex_str_to_bytes = bytes.fromhex

    # Load the pure address helpers and allocator without importing agent services.
    path = Path(__file__).with_name('fwutils.py')
    helpers = {'build_tunnel_remote_loopback_ip', 'build_tunnel_second_loopback_ip',
               'get_bridge_id', 'allocate_bridge_id'}
    tree = ast.parse(path.read_text())
    tree.body = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef) and node.name in helpers]
    fwutils.__dict__.update(fwglobals=fwglobals, IPAddress=IPAddress, IPNetwork=IPNetwork)
    exec(compile(tree, str(path), 'exec'), fwutils.__dict__)

    with patch.dict(sys.modules, fwglobals=fwglobals, fwutils=fwutils, fwlte=fwlte):
        from fwtranslate_add_tunnel import add_tunnel

    sa = {'spi': 1020, 'crypto-alg': 'aes-cbc-128', 'crypto-key': '00' * 16,
          'integr-alg': 'sha1-96', 'integr-key': '00' * 20}
    commands = add_tunnel({
        'tunnel-id': 7, 'encryption-mode': 'psk', 'dev_id': 'test-wan',
        'src': '192.0.2.1', 'dst': '192.0.2.2',
        'loopback-iface': {'addr': '10.100.0.16/31', 'mac': '02:00:27:fd:00:10', 'mtu': 1420},
        'ipsec': {'local-sa': sa, 'remote-sa': dict(sa, spi=2010)},
    })

    loop0, loop1 = 'loop0_sw_if_index_7', 'loop1_sw_if_index_7'
    gre, vxlan = 'gre_tunnel_sw_if_index_7', 'vxlan_tunnel_sw_if_index_7'
    forbidden = {'bridge_id_0', 'bridge_id_1', 'gre_tunnel_sw_if_index'}
    cache = {}
    bridges = {}
    enabled = {}
    vxlan_up = False
    for index, entry in enumerate(commands):
        cmd = entry['cmd']
        params = cmd['params']
        for subst in substitutions(cmd):
            key = subst.get('val_by_key', subst.get('arg_by_key'))
            assert key is None or key in cache, (cmd['descr'], key)
        if 'cache_ret_val' in cmd:
            attr, key = cmd['cache_ret_val']
            if cmd['func'] == 'allocate_bridge_id':
                fwutils.allocate_bridge_id(**params, result_cache={'result_attr': attr, 'cache': cache})
                assert key in cache
            else:
                cache[key] = index
            assert forbidden.isdisjoint(cache), cache
        api = params.get('api')
        args = params.get('args', {})
        keys = {s.get('add_param'): s.get('val_by_key') for s in args.get('substs', ())}
        if api == 'sw_interface_set_l2_bridge':
            bridges[keys['rx_sw_if_index']] = (keys['bd_id'], args['port_type'])
        elif api == 'l2_flags' and args['is_set']:
            interface = keys['sw_if_index']
            assert interface in bridges, interface
            enabled[interface] = args['feature_bitmap']
        elif api == 'sw_interface_set_flags' and keys.get('sw_if_index') == vxlan:
            vxlan_up = bool(args['flags'] & 1)

    assert bridges == {loop0: ('bridge_id_0_7', 1), gre: ('bridge_id_0_7', 0),
                       loop1: ('bridge_id_1_7', 1), vxlan: ('bridge_id_1_7', 0)}, bridges
    assert (cache['bridge_id_0_7'], cache['bridge_id_1_7']) == (5, 6)
    assert enabled == {gre: 0x0f, vxlan: 0x0f}, enabled
    assert vxlan_up
    print('PASS: PSK tunnel bridge membership, member L2 flags, VXLAN admin-up, and cache keys')


if __name__ == '__main__':
    main()
