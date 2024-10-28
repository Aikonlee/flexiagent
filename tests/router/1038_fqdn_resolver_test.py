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

import os
import subprocess
import sys
import time

code_root = os.path.realpath(__file__).replace('\\','/').split('/tests/')[0]
test_root = code_root + '/tests/'
sys.path.append(code_root)
sys.path.append(test_root)
import fwtests

cli_path = __file__.replace('.py', '')
cli_file_initial_cfg            = os.path.join(cli_path, 'initial_cfg.cli')
cli_file_fqdn_routes_add = os.path.join(cli_path, 'fqdn_routes_add.cli')

def test():
    fake_domain = 'fakedomainfakedomain.com' # "fakedomain.com" already exists (:
    fake_ip = '9.9.9.9'
    fake_ip_2 = '10.10.10.10'

    with fwtests.TestFwagent() as agent:
        try:
            # take a copy of the /etc/hosts file
            os.system('cp /etc/hosts /etc/hosts.orig')

            (ok, err_str) = agent.cli(f'-f {cli_file_initial_cfg}', daemon=True)
            assert ok, err_str

            # Take copy of the routing table before the FQDN route
            start_routing_table = subprocess.check_output('ip r', shell=True).decode()

            # Install the route with the fake domain
            (ok, err_str) = agent.cli(f'-f {cli_file_fqdn_routes_add}')
            assert ok, err_str

            # Since the fake domain should not be resolved. Wait a bit and ensure no route was added
            time.sleep(5)
            unresolved_routing_table = subprocess.check_output('ip r', shell=True).decode()
            assert unresolved_routing_table == start_routing_table, 'Routing table is not the same'

            # Add fake ip to the fake domain and ensure that route is installed for this fake ip within 5 seconds
            os.system(f'echo "{fake_ip} {fake_domain}" >> /etc/hosts')
            time.sleep(5)
            resolved_routing_table = subprocess.check_output('ip r', shell=True).decode()
            assert fake_ip in resolved_routing_table, f'{fake_ip} is not exist in the routing table'

            # Change the fake ip in the hosts file and ensure that route is removed for this fake ip within 5 seconds
            os.system("sed -i '$d' /etc/hosts")
            os.system(f'echo "{fake_ip_2} {fake_domain}" >> /etc/hosts')
            time.sleep(5)
            updated_routing_table = subprocess.check_output('ip r', shell=True).decode()
            assert fake_ip not in updated_routing_table, f'{fake_ip} is still exists in the routing table'
            assert fake_ip_2 in updated_routing_table, f'{fake_ip_2} is not exist in the routing table'

            # Remove the fake IP and keep the domain unresolved, and ensure that route is removed
            os.system("sed -i '$d' /etc/hosts")
            time.sleep(5)
            unresolved_routing_table = subprocess.check_output('ip r', shell=True).decode()
            assert unresolved_routing_table == start_routing_table, 'unresolved route still exists in the routing table'
        finally:
            # restore the original /etc/hosts file
            os.system('cp /etc/hosts.orig /etc/hosts')
            os.system('rm /etc/hosts.orig')

if __name__ == '__main__':
    test()
