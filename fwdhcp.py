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

import ipaddress
import json
import os
import shutil
import subprocess

from netaddr import IPNetwork

import fwglobals

from fwobject import FwObject

class FwDhcp(FwObject):
    """This is object that encapsulates configuration of DHCP Server.
    """
    def __init__(self):
        FwObject.__init__(self)
    
    def start(self):
        cmd = 'systemctl start kea-dhcp4-server'
        self.log.debug(cmd)
        subprocess.check_call(cmd, shell=True)

    def stop(self):
        cmd = 'systemctl stop kea-dhcp4-server'
        self.log.debug(cmd)
        subprocess.check_call(cmd, shell=True)

    def restart(self):
        cmd = 'systemctl restart kea-dhcp4-server'
        self.log.debug(cmd)
        subprocess.check_call(cmd, shell=True)

    def _read_config_file(self):
        config = {}
        with open(fwglobals.g.KEA_DHCP_CONFIG_FILE, 'r') as json_file:
            config = json.load(json_file)
        return config
    
    def _validate_config(self, config):
        with open(fwglobals.g.KEA_DHCP_CONFIG_FILE_TMP, 'w+') as f:
            json.dump(config, f, indent=2)

        try:
            subprocess.check_output(f'kea-dhcp4 -t {fwglobals.g.KEA_DHCP_CONFIG_FILE_TMP}',  stderr=subprocess.STDOUT, shell=True)
        except Exception as e:
            err = str(e.output.decode().strip())
            self.log.error(f"_validate_config(): {err}")
            raise Exception(err)
        
    def _write_config_file(self, config, validate=True):
        if validate:
            self._validate_config(config)

        with open(fwglobals.g.KEA_DHCP_CONFIG_FILE, 'w') as f:
            json.dump(config, f, indent=2)

    def backup_config(self):
        try:
            self.stop()

            if not os.path.exists(fwglobals.g.KEA_DHCP_CONFIG_FILE_BACKUP):
                shutil.copyfile(fwglobals.g.KEA_DHCP_CONFIG_FILE, fwglobals.g.KEA_DHCP_CONFIG_FILE_BACKUP)
                open(fwglobals.g.KEA_DHCP_CONFIG_FILE, 'w').close()
        except Exception as e:
            self.log.error("backup_config: %s" % str(e))

    def restore_config(self):
        try:
            if os.path.exists(fwglobals.g.KEA_DHCP_CONFIG_FILE_BACKUP):
                shutil.copyfile(fwglobals.g.KEA_DHCP_CONFIG_FILE_BACKUP, fwglobals.g.KEA_DHCP_CONFIG_FILE)
                os.remove(fwglobals.g.KEA_DHCP_CONFIG_FILE_BACKUP)

            self.restart()

        except Exception as e:
            self.log.error("restore_config: %s" % str(e))

    def initialize_config(self):
        config = {}
        config['Dhcp4'] = {
            'lease-database': {
                'type': 'memfile',
                'persist': True,
                'name': fwglobals.g.KEA_DHCP_LEASE_DB_FILE
            },
            'interfaces-config': {
                'interfaces': [ "*" ] # all
            },
            'subnet4': []
        }

        self._write_config_file(config)

    def _build_options(self, options, ifc_ip, dns):
        options_conf = []
        router_option = None
        
        for option in options:
            name = option['option']
            value = option['value']
            options_conf.append({ 'name': name, 'data': value })
            if name == 'routers':
                router_option = value

        # if user didn't provide a gateway, we put the interface ip
        if not router_option:
            options_conf.append({ 'name': 'routers', 'data': ifc_ip })
            router_option = ifc_ip

        if dns:
            options_conf.append({
                'name': 'domain-name-servers',
                'data': ", ".join(dns)
            })
        
        return options_conf, router_option

    def _build_reservations(self, static_assign):
        reservations_conf = []
        for static in static_assign:
            reservation_conf = {
                'hw-address': static.get('mac'),
                'hostname': static.get('host'),
                'ip-address': static.get('ipv4')
            }

            use_host_name_as_dhcp_option = static.get('useHostNameAsDhcpOption')
            if use_host_name_as_dhcp_option:
                reservation_conf['option-data'] = [{
                    'name': 'host-name',
                    'data': static.get('host')
                }]
            
            reservations_conf.append(reservation_conf)
        return reservations_conf

    def add(self, dev_id, range_start, range_end, dns, static_assign, options, max_lease_time, default_lease_time):
        """Modify /etc/kea/kea-dhcp4.conf configuration file.
        """
        interfaces = fwglobals.g.router_cfg.get_interfaces(dev_id=dev_id)
        if not interfaces:
            return (False, "add: %s was not found" % (dev_id))

        address = IPNetwork(interfaces[0]['addr'])
        ifc_ip = str(address.ip)
        network = str(address.network)
        prefixlen = str(address.prefixlen)

        options_conf, routers_option = self._build_options(options, ifc_ip, dns)
        reservations_conf            = self._build_reservations(static_assign)

        subnet_config = {
            'subnet': f'{network}/{prefixlen}',
            'pools': self._split_ip_range(range_start, range_end, routers_option.split(',')),
            'option-data': options_conf,
            'reservations': reservations_conf
        }

        if default_lease_time:
            subnet_config['valid-lifetime'] = default_lease_time
        if max_lease_time:
            subnet_config.update['max-valid-lifetime'] = max_lease_time

        # validate and write
        config = self._read_config_file()
        config['Dhcp4']['subnet4'].append(subnet_config)
        self._write_config_file(config)

        # Update persistent cache with DHCPD interface
        #
        router_api_db = fwglobals.g.db['router_api'] # SqlDict can't handle in-memory modifications, so we have to replace whole top level dict
        router_api_db['dhcpd']['interfaces'].update({dev_id: None})
        fwglobals.g.db['router_api'] = router_api_db

    def remove(self, dev_id):
        interfaces = fwglobals.g.router_cfg.get_interfaces(dev_id=dev_id)
        if not interfaces:
            return (False, "remove: %s was not found" % (dev_id))
        
        address = IPNetwork(interfaces[0]['addr'])
        ifc_ip = str(address.ip)
        network = str(address.network)
        prefixlen = str(address.prefixlen)

        config = dict(self._read_config_file())

        for subnet in list(config['Dhcp4']['subnet4']):
            if subnet['subnet'] == f'{network}/{prefixlen}':
                config['Dhcp4']['subnet4'].remove(subnet)
                break
        
        self._write_config_file(config)

        router_api_db = fwglobals.g.db['router_api'] # SqlDict can't handle in-memory modifications, so we have to replace whole top level dict
        if dev_id in router_api_db['dhcpd']['interfaces']:
            del router_api_db['dhcpd']['interfaces'][dev_id]
            fwglobals.g.db['router_api'] = router_api_db

    def _split_ip_range(self, range_start, range_end, exclude_ips):
        """Calculate and return string contains the DHCP "range" option.

        DHCP doesn't exclude the IPs configured as routers from the IP pool.
        It may offer clients the router ip itself.
        The function removes the router IPs from the range configured
        by the user by splitting the range into multiple ranges.

        :param range_start:     String of the first ip of the range (172.16.1.100)
        :param range_end:       String of the last ip of the range (172.16.1.200)
        :param exclude_ips:     List contains the IPs to exclude

        :returns: list of ranges

        """
        start_ip = ipaddress.ip_address(range_start)
        end_ip = ipaddress.ip_address(range_end)
        ranges = [[start_ip, end_ip]]

        # convert the excluded IPs to ip_address objects.
        # we also sort the list as the order is mandatory for below logic
        exclude_ips = sorted(list(map(lambda x: ipaddress.ip_address(x.strip()), exclude_ips)))

        for exclude_ip in exclude_ips:
            range_start_ip, range_end_ip = ranges[-1]

            if exclude_ip < range_start_ip or exclude_ip > range_end_ip:
                continue

            if exclude_ip == range_start_ip:
                ranges[-1][0] = (exclude_ip + 1)
                continue

            if exclude_ip == range_end_ip:
                ranges[-1][1] = (exclude_ip - 1)
                continue

            ranges[-1][1] = (exclude_ip - 1)
            ranges.append([exclude_ip + 1, range_end_ip])

        ranges = list(map(lambda range_arr: { 'pool': f'{range_arr[0]}-{range_arr[1]}' }, ranges))
        return ranges
