#! /usr/bin/python3

################################################################################
# flexiWAN SD-WAN software - flexiEdge, flexiManage.
# For more information go to https://flexiwan.com
#
# Copyright (C) 2025  flexiWAN Ltd.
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
import sys
import json
from os.path import exists
import requests
from requests.models import PreparedRequest
import urllib.request
import tempfile

current_dir = os.path.dirname(os.path.realpath(__file__))
applications_dir = os.path.join(current_dir, "../")
agent_dir = os.path.join(applications_dir, "../")
sys.path.append(current_dir)
sys.path.append(applications_dir)
sys.path.append(agent_dir)

from applications.fwapplication_interface import FwApplicationInterface
import fw_os_utils

class Application(FwApplicationInterface):

    def __init__(self):
        super(Application, self).__init__()
        self.server = 'http://admin:admin@localhost:9000'
        self.db_file = '/etc/ntopng/ntopng_db.json'
        self.api_to_url = {
            'get_active_interfaces': '/lua/rest/v2/get/ntopng/interfaces.lua',
            'get_active_flows': '/lua/rest/v2/get/flow/active.lua'
        }

    def install(self, params):
        """Install NTOP-NG on host.

        :param params - ntop ng parameters

        :returns: (True, None) tuple on success, (False, <error string>) on failure.
        """
        try:
            installed = os.popen("dpkg -l | grep -E '^ii' | grep ntopng").read()
            dir_is_empty = exists('/etc/ntopng') and len(os.listdir('/etc/ntopng')) == 0
            if installed and not dir_is_empty:
                self.log.info(f'NTOP-NG already installed, skipping')
                return

            # Install ntop repository
            tmpfile = os.path.join(tempfile.gettempdir(), 'apt-ntop-stable.deb')
            distro = os.popen('lsb_release -rs').read().strip()
            url = f'https://packages.ntop.org/apt-stable/{distro}/all/apt-ntop-stable.deb'
            urllib.request.urlretrieve(url, tmpfile)

            commands = [
                'apt-get update && apt-get install -y software-properties-common',
                'add-apt-repository universe',
                f'apt install {tmpfile}',
            ]
            fw_os_utils.run_linux_commands(commands)

            # Installing ntop packages
            commands = [
                'apt-get clean all',
                'apt-get update',
                'apt-get install -y pfring-dkms nprobe ntopng n2disk cento',
            ]
            fw_os_utils.run_linux_commands(commands)
            self.stop()

            self.log.info(f'NTOP-NG application installed successfully')

        except Exception as e:
            self.log.error(f"install(): {str(e)}")
            # call uninstall function to revert the installation
            self.uninstall()
            raise e

    def configure(self, params):
        """Configure NTOPNG server on host.

        :param params: params - ntopng parameters

        :returns: (True, None) tuple on success, (False, <error string>) on failure.
        """
        try:
            self.log.info(f"NTOP-NG application configurations")

            # TBD: Create databases of interfaces

            # TBD: Modify ntopng.conf to listen to interfaces

            commands = [
            ]

            fw_os_utils.run_linux_commands(commands)
            self.start(restart=True)

        except Exception as e:
            self.log.error(f"configure({params}): {str(e)}")
            raise e

    def uninstall(self, files_only=False):
        """Remove NTOPNG from host.

        :returns: (True, None) tuple on success, (False, <error string>) on failure.
        """
        try:
            self.stop()

            commands = [
            ]
            if not files_only:
                commands.append('apt-get remove -y openvpn')

            fw_os_utils.run_linux_commands(commands)

        except Exception as e:
            self.log.error(f"uninstall(): {str(e)}")
            raise e

    def on_router_is_started(self):
        # This hook should start the NTOPNG immediately after the VPP started.
        # If the NTOPN is already running for some reason,
        # we restart it to make sure settings are applied correctly
        return self.start(restart=True)

    def on_router_is_stopped(self):
        return self.stop()

    def on_router_is_stopping(self):
        return self.stop()

    def start(self, restart=False):
        # don't start if vpp is down
        router_is_running = fw_os_utils.vpp_does_run()
        if not router_is_running:
            return

        if self.is_app_running():
            if not restart:
                return
            self.log.info(f'start({restart}): restarting NTOP-NG')
            self.stop()

        # TBD: Add tap interfaces to vpp

        os.system(f'sudo systemctl start ntopng')
        self.log.info(f'NTOP-NG is being started')

    def stop(self):
        self.log.info(f'Stopping NTOPNG')
        if self.is_app_running():
            os.system(f'sudo systemctl stop ntopng')

            #TBD: Remove tap interfaces from vpp

            self.log.info(f'NTOP-NG is stopped')

    def on_watchdog(self):
        app_is_running = self.is_app_running()
        router_is_running = fw_os_utils.vpp_does_run()
        if not app_is_running and router_is_running:
            self.start()

    def _ntopng_pid(self):
        return fw_os_utils.pid_of('ntopng')

    def is_app_running(self):
        return True if self._ntopng_pid() else False

    def get_log_filename(self):
        return '/var/log/ntopng.log'

    def get_interfaces(self, type='lan', vpp_interfaces=False, linux_interfaces=False):
         return []

    def get_statistics(self):
        response = {
        }

    def get_fwdump_files(self):
        return [
            '/var/log/ntopng.log',
        ]

    def get_networks(self, for_bgp=False, for_ospf=False):
        networks = []
        return networks

    def exec_server_request(self, query, url, method, headers=[], body=None):
        req = PreparedRequest()
        # TBD: Get port from configuration
        url = self.server + url
        req.prepare_url(url, query)
        # TBD: Set headers
        if (method=='GET'):      resp = requests.get(req.url)
        elif (method=='POST'):   resp = requests.post(req.url, json=body)
        elif (method=='PUT'):    resp = requests.put(req.url, json=body)
        elif (method=='DELETE'): resp = requests.delete(req.url,json=body)

        if resp.status_code != 200: return (None, 'Bad response')
        if resp.headers['Content-Type'] != 'application/json': return (None, 'Wrong response type')

        parsed = json.loads(resp.text)
        return (parsed['rsp'], None)

    def get_application_info(self, **params):
        '''
        {
            "params": {
                "identifier": "com.flexiwan.monitorntop",
                "applicationApi": "get_active_flows",
                "applicationQueries": { ... }
                "applicationParams": { ... }
            }
        }
        '''
        self.log.info(f'get_application_info called with {params}')
        url = self.api_to_url.get(params['applicationApi'])
        if not url: return {'ok':0, 'message':'API not found'}
        res, err = self.exec_server_request(
            url=url,
            query=params.get('applicationQueries',{}),
            method='GET',
            headers=[],
            body=None
        )

        # TBD: Check error
        return {'identity':'com.flexiwan.monitorntop',
                'ok':1, 'message':res}
