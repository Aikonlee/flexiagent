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
import socket
import uuid

import fwglobals
import fwthread
import fwutils

from fwobject import FwObject

class FwFqdnResolver(FwObject):
    def __init__(self):
        FwObject.__init__(self)
        self.db = fwglobals.g.db
        self.db_prefix = 'fqdn_resolver'
        self.thread_monitor_fqdn = None
        self.disable_resolution = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, tb):
        # The three arguments to `__exit__` describe the exception
        # caused the `with` statement execution to fail. If the `with`
        # statement finishes without an exception being raised, these
        # arguments will be `None`.
        return

    def initialize(self):
        if self.thread_monitor_fqdn is None or self.thread_monitor_fqdn.is_alive() is False:
            self.thread_monitor_fqdn = fwthread.FwRouterThread(self.monitor_thread_func, 'FQDN Resolver', self.log)
            self.thread_monitor_fqdn.start()
        super().initialize()

    def finalize(self):
        if self.thread_monitor_fqdn:
            self.thread_monitor_fqdn.join()
            self.thread_monitor_fqdn = None
        super().finalize()

    def clean(self):
        self.db.delete(self.db_prefix)

    def set(self, fqdn, func_module=None, func_name=None, func_params=None, result_cache=None):
        db_key = f'{self.db_prefix}/{fqdn}'
        current_fqdn = self.db.fetch(db_key)
        if not current_fqdn:
            current_fqdn = { 'ips': [], 'callbacks': { } }

        callback_id = None
        if func_module and func_name:
            callback_id = str(uuid.uuid4())
            current_fqdn['callbacks'][callback_id] = {
                'func_module': func_module,
                'func_name'  : func_name,
                'func_params': func_params

            }

        self.db.put(db_key, current_fqdn)

        # Store 'callback_id' in cache if provided by caller.
        #
        if result_cache and result_cache['result_attr'] == 'callback_id' and callback_id:
            result_cache['cache']['callback_id'] = callback_id

    def get(self, fqdn):
        db_key = f'{self.db_prefix}/{fqdn}'
        current_fqdn = self.db.fetch(db_key)
        if not current_fqdn:
            return []
        return current_fqdn.get('ips', [])

    def unset(self, fqdn, callback_id=None, keep_resolution=False):
        try:
            self.disable_resolution = True

            db_key = f'{self.db_prefix}/{fqdn}'
            current_fqdn = self.db.fetch(db_key)
            if not current_fqdn:
                return

            # Trigger the remove callback by setting empty IP list
            if not keep_resolution:
                self._handle_fqdn_change(fqdn, current_fqdn, [])

            if callback_id:
                if callback_id in current_fqdn['callbacks']:
                    del current_fqdn['callbacks'][callback_id]
                    self.db.put(db_key, current_fqdn)
                else:
                    self.log.error(f'The provided callback_id ({callback_id}) was not found')
                    raise Exception('The provided callback_id was not found')
        finally:
            self.disable_resolution = False

    def _exec_dns_lookup(self, fqdn):
        try:
            _, _, ip_addr_list = socket.gethostbyname_ex(fqdn)
            return ip_addr_list
        except socket.gaierror:
            return []
        except Exception as e:
            self.log.error(f'failed to execute DNS Lookup for {fqdn}: {e}')
            return []

    def monitor_thread_func(self, ticks):
        if fwglobals.g.router_api.state_is_starting_stopping() or self.disable_resolution:
            return

        if ticks % 3 != 0:
            return

        fqdns = dict(self.db.fetch(self.db_prefix, {}))
        for fqdn, data in fqdns.items():
            current_ip_addresses = data.get('ips')
            callbacks            = data.get('callbacks')

            if not callbacks:
                continue

            ip_addresses = self._exec_dns_lookup(fqdn)
            # compare two lists regardless of order, hence use "set"
            if set(current_ip_addresses) == set(ip_addresses):
                continue

            self._handle_fqdn_change(fqdn, data, ip_addresses)

    def _handle_fqdn_change(self, fqdn, data, ip_addresses):
        current_ip_addresses = data.get('ips')

        self.log.debug(f'Change detected in the resolved IPs for {fqdn}: {current_ip_addresses} -> {ip_addresses}')

        data['ips'] = ip_addresses
        self.db.put(f'{self.db_prefix}/{fqdn}', data)

        callbacks = data.get('callbacks', {})
        for callback in callbacks.values():
            func_module = callback.get('func_module')
            func_name   = callback.get('func_name')
            func_params = callback.get('func_params', {})

            final_params = {
                    'prev_ip_addresses': current_ip_addresses,
                    'ip_addresses': ip_addresses,
                    **func_params
                }

            try:
                fwutils.call_function_by_names(func_module, func_name, **final_params)
            except Exception as e:
                self.log.error(f'failed to call callback({func_module}, {func_name}, {func_params}): {e}')
