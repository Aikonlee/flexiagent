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

# {
#   "entity": "agent",
#   "message": "add-link-monitor",
#   "params": {
#     "object": {
#       "devId": "pci:0000:00:08.00",
#       "tunnelId": null
#     },
#     "servers": [
#       "8.8.8.8",
#       "1.1.1.1"
#     ],
#     "timeout": 1000,
#     "attempts": 20,
#     "threshold": 12
#   }
# }
# OR (for tunnel):
# {
#   "entity": "agent",
#   "message": "add-link-monitor",
#   "params": {
#     "object": {
#       "devId": null,
#       "tunnelId": 23
#     },
#     "servers": [
#       "8.8.8.8",
#       "1.1.1.1"
#     ],
#     "timeout": 1000,
#     "attempts": 20,
#     "threshold": 12
#   }
# }
def add_link_monitor(params):
    """Generate commands to add Link Monitor configuration.

    :param params:        Parameters from flexiManage.

    :returns: List of commands.
    """
    return [] # no need execution, just to have in DB (:

def get_request_key(params):
    """Get add-link-monitor key.

    :param params:        Parameters from flexiManage.

    :returns: request key for add-link-monitor request.
    """
    key = 'add-link-monitor'
    identifier_object = params.get('object', {})
    dev_id = identifier_object.get('devId')
    tunnel_num = identifier_object.get('tunnelId')
    if dev_id:
        key += f'-{dev_id}'
    elif tunnel_num:
        key += f'-{tunnel_num}'
    return key
