#! /usr/bin/python3

################################################################################
# flexiWAN SD-WAN software - flexiEdge, flexiManage.
# For more information go to https://flexiwan.com
#
# Copyright (C) 2024  flexiWAN Ltd.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
# or FITNESS FOR A PARTICULAR PURPOSE.
# See the GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
################################################################################
import fwglobals
import fwutils

# {
#   "entity":"agent"
#   "message":"add-pppoe-config"
#   "params":{
#       "enabled":true,
#       "username":"flexi",
#       "password":"super-secret",
#       "mtu":"1492",
#       "mru":"1500",
#       "usepeerdns":false,
#       "metric":"100,
#       "nameservers":"8.8.8.8, 1.1.1.1",
#   }
# }
def add_pppoe_config(params):
    """Generate commands to add pppoe configuration.

    :param params:        Parameters from flexiManage.

    :returns: List of commands.
    """
    return pppoe_config_translation_command(params)

def modify_pppoe_config(new_params, old_params):
    return pppoe_config_translation_command(new_params, old_params)

def pppoe_config_translation_command(new_params, old_params=None):
    fwglobals.g.log.error(f'~~~~~pppoe_config_translation_command Enter -----')
    cmd_list = []

    dev_id  = new_params.get('dev_id')
    if_name = fwutils.dev_id_to_linux_if(dev_id)
    params = {
        'enabled': True,
        'if_name': if_name,
        'user': new_params.get('username'),
        'password': new_params.get('password'),
        'mtu': int(new_params.get('mtu')),
        'mru': int(new_params.get('mru')),
        'metric': int(new_params.get('metric')),
        'usepeerdns': bool(new_params.get('usepeerdns', True)),
        'nameservers': new_params.get('nameservers', [])
    }

    cmd = {}
    cmd['cmd'] = {}
    cmd['cmd']['object']  = "fwglobals.g.pppoe"
    cmd['cmd']['func']    = "add_interface"
    cmd['cmd']['params']  = params
    cmd['cmd']['descr']   = f"add pppoe interface {if_name}"
    cmd['cmd']['filter']  = "must"

    cmd['revert'] = {}
    cmd['revert']['object'] = "fwglobals.g.pppoe"
    cmd['revert']['func']   = "remove_interface"
    cmd['revert']['params'] = { 'if_name': if_name }
    cmd['revert']['descr']  = f"remove pppoe interface {if_name}"
    cmd['revert']['filter'] = "must"
    cmd_list.append(cmd)

    fwglobals.g.log.error(f'~~~~~pppoe_config_translation_command Exit -----')
    return cmd_list


def get_request_key(params):
    """Get add-pppoe-config key.

    :param params:        Parameters from flexiManage.

    :returns: request key for add-pppoe-config request.
    """
    key = 'add-pppoe-config' # only one request.
    return key
