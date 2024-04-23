################################################################################
# flexiWAN SD-WAN software - flexiEdge, flexiManage.
# For more information go to https://flexiwan.com
#
# Copyright (C) 2019  flexiWAN Ltd.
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

import glob
import os
import shutil
import sys
import time

code_root = os.path.realpath(__file__).replace('\\','/').split('/tests/')[0]
test_root = code_root + '/tests/'
test_name = os.path.realpath(__file__)
sys.path.append(code_root)
sys.path.append(test_root)
import fwglobals
import fwtests
import fwutils

def test_netplan_recovery():
    fwglobals.initialize()

    with fwtests.TestFwagent() as agent:

        cwd             = __file__.replace('.py', '')
        debug_conf_file = os.path.abspath(cwd + '/debug_conf.yaml')
        agent.run_as_daemon(standalone=False, debug_conf_file=debug_conf_file)

        # Load debug configuration into current instance too to have debugger interface
        fwglobals.g.load_debug_configuration_from_file(debug_conf_file)

        found = fwutils.call_func_with_retrials(agent.grep_log, ["connected to flexiManage"])
        assert found, "looks like agent was not connected to flexiManage"

        # Collect current yaml-s to be used for restore on exception
        #
        yamls = {}
        for filepath in glob.glob("/etc/netplan/*.yaml"):
            yamls.update({filepath: f"{filepath}.fwtest"})

        # Generate bad yaml that should test the netplan recovery feature
        #
        config = (r"network:\n"
                  r"  renderer: networkd\n"
                  r"  ethernets:\n")
        for _, dev in fwutils.get_kernel_interfaces().items():
            if dev in fwglobals.g.cfg.debug.get('network',{}).get('debugger_interface',{}).get('ethernets',{}):
                continue    # skip debugging interfaces found in debug_conf.yaml
            config += (fr"    {dev}:\n"
                        r"      dhcp4: false\n")
        spoiled_yaml = '/etc/netplan/fwtest.spoiled.yaml'

        # Start test - spoil yamls and ensure the agent is recovered
        try:
            agent.set_log_start_marker()
            fwglobals.log.debug(f"{test_name}: netplan recovery: start")

            os.system(f'printf "{config}" > {spoiled_yaml}')
            for orig_yaml, temp_yaml in yamls.items():
                shutil.move(orig_yaml, temp_yaml)
            fwutils.netplan_apply(f"{test_name}: netplan recovery: started")

            connection_timeout = 120   # Limit on waiting WebSocket/TCP stack to detect no network and close connection

            found = fwutils.call_func_with_retrials(agent.grep_log, ["retry connection in"], retrials=connection_timeout)
            assert found, "looks like connected to flexiManage was not broken as a result of spoiling netplan"

            exists = fwutils.call_func_with_retrials(os.path.exists, [fwglobals.g.NETPLAN_RECOVERY_FILE_ACTIVE], retrials=connection_timeout)
            assert exists, f"the recovery netplan was not activated: {fwglobals.g.NETPLAN_RECOVERY_FILE_ACTIVE} not found"

            exists = glob.glob(f"{spoiled_yaml}{fwglobals.g.NETPLAN_RECOVERY_BAD_FILE_EXT}")
            assert exists, f"the bad netplan file {spoiled_yaml} was not marked with '{fwglobals.g.NETPLAN_RECOVERY_BAD_FILE_EXT}'"

            found = fwutils.call_func_with_retrials(agent.grep_log, ["connected to flexiManage"], retrials=connection_timeout)
            assert found, "looks like agent was not connected to flexiManage after netplan recovery"

        except Exception as e:
            raise e
        finally:
            fwglobals.log.debug(f"{test_name}: netplan recovery: finalize")
            fwutils.os_remove(fwglobals.g.NETPLAN_RECOVERY_FILE_ACTIVE)
            fwutils.os_remove(f'/etc/netplan/*{fwglobals.g.NETPLAN_RECOVERY_BAD_FILE_EXT}')
            fwutils.os_remove(spoiled_yaml)
            for orig_yaml, temp_yaml in yamls.items():
                if os.path.exists(temp_yaml):
                    shutil.move(temp_yaml, orig_yaml)
            fwutils.netplan_apply(f"{test_name}: netplan recovery: finished")


if __name__ == '__main__':
    test_netplan_recovery()
