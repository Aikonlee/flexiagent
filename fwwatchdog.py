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

import json
import os
import re
import threading
import time
import traceback
import sys

from urllib import parse as uparse

import fwglobals
import fwrecover_connection
import fwutils

from fwobject import FwObject

class FwWatchdogDeadlock(FwObject):

    def watch(self, seconds):
        if seconds % fwglobals.g.DEADLOCK_PROBE_INTERVAL:
            return

        # If Message Handler thread handles received request,
        # which means there is undergoing router configuration, other threads might be blocked.
        # In this case, there is no need to monitor rest thread, check the configuration thread only.
        # Reset all the rest of threads to ensure no false detection.
        #
        thd = fwglobals.g.message_handler.thread_handle_messages
        if thd:
            curr_frame = traceback.format_stack(sys._current_frames().get(thd.ident))
            if [s for s in curr_frame if re.search(r'self\._handle_received_request',s)]:
                snapshot = fwglobals.g.cache.snapshots['threads']
                counter  = snapshot.get(thd.name,{}).get('deadlock_probes', 0)
                if counter < fwglobals.g.DEADLOCK_THRESHOLD_PROBES:

                    prev_frame = snapshot.get(thd.name, {}).get('frame')
                    counter = 0 if curr_frame != prev_frame else counter + 1

                    fwglobals.g.cache.snapshots['threads'] = {}
                    fwglobals.g.cache.snapshots['threads'].update({
                        thd.name: {
                            'frame':            curr_frame,
                            'deadlock_probes':  counter
                            }
                        })
                    return

        # Now check all threads.
        #
        deadlock_detected = False
        for thd in threading.enumerate():

            if not thd.name.startswith('FwThread'):
                continue

            snapshot   = fwglobals.g.cache.snapshots['threads']
            curr_frame = traceback.format_stack(sys._current_frames().get(thd.ident))
            if not curr_frame:
                continue
            prev_frame = snapshot.get(thd.name, {}).get('frame')
            if curr_frame != prev_frame:
                snapshot.update({thd.name: {'frame': curr_frame, 'deadlock_probes': 0}})
            elif re.search(r'ssl|time.sleep', curr_frame[-1]):
                # ignore waiting on sockets, timers and queues
                snapshot[thd.name]['deadlock_probes'] = 0
            else:
                snapshot[thd.name]['deadlock_probes'] += 1

            if snapshot[thd.name]['deadlock_probes'] > fwglobals.g.DEADLOCK_THRESHOLD_PROBES:
                self.log.excep(f"suspect for deadlock: {thd.name}: {snapshot[thd.name]['frame']}")
                deadlock_detected = True

        if deadlock_detected:
            snapshot_str = json.dumps(fwglobals.g.cache.snapshots['threads'], indent=2, sort_keys=True, default=lambda x: x.__dict__)
            self.log.error(snapshot_str)
            self.log.excep("deadlock detected -> exit()")
            os._exit(os.EX_TEMPFAIL)   # os._exit() terminates the process, so systemd should restart the daemon again


class FwWatchdogConnection(FwObject):

    def __init__(self):
        FwObject.__init__(self)
        self.recovery             = fwrecover_connection.FwRecoverConnection()
        self.reconnect_failures   = fwglobals.g.db.fetch('watchdog/connection/reconnect_failures', default_val=0)
        self.router_cfg_signature = None
        self.router_cfg_changed   = None

    def watch(self):
        signature = fwutils.get_device_config_signature()
        if signature != self.router_cfg_signature:
            self.router_cfg_signature = signature
            self.router_cfg_changed   = time.time()

    def update_connection_status(self, connected):

        if not connected and fwglobals.g.router_api.state_is_starting_stopping():
            return

        self.reconnect_failures = 0 if connected else self.reconnect_failures + 1
        fwglobals.g.db.put('watchdog/connection/reconnect_failures', self.reconnect_failures)

        if self.recovery.is_idle():
            if self.reconnect_failures >= 2:  # Ignore the first failure - give it one more chance
                # Check internet. If it is OK, recovery will not help, flexiManage is down probably.
                parsed_url = uparse.urlparse(fwglobals.g.cfg.MANAGEMENT_URL)
                location   = parsed_url.netloc.split(':')[0]  # get rid of port if exists
                if fwutils.check_internet(fwglobals.g.cfg.WAN_MONITOR_SERVERS, location):
                    self.log.debug("network looks OK, check routes and flexiManage availability")
                    return
                self.recovery.start()
        else:
            self.recovery.update_connection_status(connected)


class FwWatchdog():
    """This class is dispatcher for all kind watchdogs in agent.
    It runs 1 sec loop and invokes routines of specialized watchdogs.
    """
    def __init__(self):
        self.thread_watchdog = None
        self.watchdogs = [
            FwWatchdogDeadlock(),
            FwWatchdogConnection(),
        ]
        self.connection_watchdog = self.watchdogs[1]

    def start(self):
        if not self.thread_watchdog:
            self.thread_watchdog = threading.Thread(target=self._watchdog, name='FwWatchdog')
            self.thread_watchdog.start()

    def stop(self):
        if self.thread_watchdog:
            self.thread_watchdog.join()
            self.thread_watchdog = None

    def update_connection_status(self, connected):
        if self.thread_watchdog:   # ensure the watchdog was started
            self.connection_watchdog.update_connection_status(connected)

    def _watchdog(self):
        seconds = 0
        while fwglobals.g.router_threads.teardown:
            for wd in self.watchdogs:
                try:
                    wd.watch(seconds)
                except Exception as e:
                    fwglobals.g.log.error(f"{wd} failed: {e} ({traceback.format_exc()})")
            seconds += 1
            time.sleep(1)   # Check self.active every second to detect Ctrl-C ASAP
