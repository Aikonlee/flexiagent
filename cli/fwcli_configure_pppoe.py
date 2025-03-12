#! /usr/bin/python3

################################################################################
# flexiWAN SD-WAN software - flexiEdge, flexiManage.
# For more information go to https://flexiwan.com
#
# Copyright (C) 2022  flexiWAN Ltd.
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

from fwagent import decorator_rpc

def argparse(configure_subparsers):

    # Following are examples of the supported commands:
    # >> fwagent configure pppoe interfaces create --if_name eth0 --enabled True --user flexiwan1 \
    #                                              --password flexiwan1 --mtu 1492 --mru 1500 \
    #                                              --metric 100 --usepeerdns True

    configure_router_parser = configure_subparsers.add_parser('pppoe', help='Configure router')
    configure_router_subparsers = configure_router_parser.add_subparsers(dest='pppoe')

    interfaces_parser = configure_router_subparsers.add_parser('interfaces', help='Configure interfaces')
    router_interfaces_subparsers = interfaces_parser.add_subparsers(dest='interfaces')

    create_interfaces_cli = router_interfaces_subparsers.add_parser('create', help='Create PPPoE interface')
    create_interfaces_cli.add_argument('--if_name', dest='params.if_name', help="Linux interface name", metavar='eth0',required =False)
    create_interfaces_cli.add_argument('--dev_id', dest='params.dev_id', help="Device id", metavar='nnoww',required =False)
    create_interfaces_cli.add_argument('--user', dest='params.user', help="User login", metavar='flexiwan1',required =True)
    create_interfaces_cli.add_argument('--password', dest='params.password', help="Password", metavar='flexiwanpw',required =True)
    create_interfaces_cli.add_argument('--mtu', dest='params.mtu', help="MTU", metavar='1492',required =True)
    create_interfaces_cli.add_argument('--mru', dest='params.mru', help="MRU", metavar='1500',required =True)
    create_interfaces_cli.add_argument('--usepeerdns', dest='params.usepeerdns', help="usepeerdns", metavar='True',required =True)
    create_interfaces_cli.add_argument('--metric', dest='params.metric', help="Metric", metavar='100',required =True)
    create_interfaces_cli.add_argument('--enabled', dest='params.enabled', help="Enabled", metavar='True',required =True)
    create_interfaces_cli.add_argument('--nameserver1', dest='params.nameserver1', help="nameserver", metavar='8.8.8.8',required =False)
    create_interfaces_cli.add_argument('--nameserver2', dest='params.nameserver2', help="nameserver", metavar='8.8.4.4',required =False)

    remove_interfaces_cli = router_interfaces_subparsers.add_parser('delete', help='Remove PPPoE interface')
    remove_interfaces_cli.add_argument('--if_name', dest='params.if_name', help="Linux interface name", metavar='eth0',required =False)
    remove_interfaces_cli.add_argument('--dev_id', dest='params.dev_id', help="Device id", metavar='pci:0000:00:0a.00',required =False)

@decorator_rpc
def interfaces_create(if_name, dev_id, user, password, mtu, mru, usepeerdns, metric, enabled, nameserver1='', nameserver2=''):
    nameservers = []
    if nameserver1:
        nameservers.append(nameserver1)
    if nameserver2:
        nameservers.append(nameserver2)
    fwglobals.g.pppoe.add_interface(
        user=user, password=password, mtu=int(mtu), mru=int(mru),
        usepeerdns=usepeerdns=='True', metric=int(metric),
        enabled=enabled=='True', nameservers=nameservers,
        if_name=if_name, dev_id=dev_id)

@decorator_rpc
def interfaces_delete(if_name, dev_id):
    fwglobals.g.pppoe.remove_interface(if_name=if_name, dev_id=dev_id)
