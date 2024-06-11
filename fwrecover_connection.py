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

import enum
import json
import os
import time

import fwglobals
import fwnetplan
import fwutils

from fwobject import FwObject


class FwRecoveryState(enum.Enum):
    IDLE        = 1
    IN_PROGRESS = 2
    FAILED      = 3
    DISABLED    = 4

class _RecoverAbstract(FwObject):
    def __init__(self, recover):
        FwObject.__init__(self)
        self.state              = FwRecoveryState.IDLE
        self.reconnect_failures = 0
        self.recover            = recover
        self._restore()

    def __str__(self):
        return self.name

    def start(self):
        self.reconnect_failures = 0
        self._change_state(FwRecoveryState.IN_PROGRESS)
        self._store()

    def stop(self, recovered):
        state = FwRecoveryState.IDLE if recovered else FwRecoveryState.FAILED
        self._change_state(state)
        self._store()

    def handle_reconnect_failed(self):
        self.reconnect_failures += 1
        if self.reconnect_failures == 2:  # give two trials to connect after the recovery was initiated
            self._change_state(FwRecoveryState.FAILED)
        self._store()

    def _change_state(self, state):
        self.log.debug(f'{self.state} -> {state}')
        self.state = state

    def _store(self):
        '''Serializes this recovery onto disk'''
        # We don't serialize whole self, as this function is called by FwRecoverConnection::store() ,
        # and self, has reference to FwRecoverConnection object, so
        # json.dumps(self, cls=fwutils.FwJsonEncoderFwObject) will encounter circular dependency.
        #
        #serialized = json.dumps(self, cls=fwutils.FwJsonEncoderFwObject)
        self_reduced = {'state':self.state, 'reconnect_failures': self.reconnect_failures}
        serialized = json.dumps(self_reduced, cls=fwutils.FwJsonEncoderFwObject)
        fwglobals.g.db.put(f'recovery/connection/{self}', serialized)

    def _restore(self):
        '''Deserializes this recovery from disk'''
        serialized = fwglobals.g.db.fetch(f'recovery/connection/{self}')
        if serialized:
            fwutils.deserialize(self, serialized)

class _RecoverRouterConfiguration(_RecoverAbstract):
    def start(self):
        if not self.recover.router_cfg_changed:
            self.log.debug("router configuration was not changed since watchdog start")
            return

        elapsed = time.time() - self.recover.router_cfg_changed
        window  = fwglobals.g.cfg.WATCHDOG_ROUTER_CFG_WINDOW
        if elapsed > window:
            self.log.debug(f"router configuration was not changed in last {window} seconds")
            return # probably configuration change is not related to disconnection

        if not fwglobals.g.router_api.state_is_started():
            self.log.debug("VPP does not run")
            return

        # In contradiction to other types of recovery cases, there is no need
        # to check internet reachability, as there are good chances user screwed up
        # vRouter configuration - by improper policies, bad static routes, etc.
        # And if user don't want us to stop VPP, so the bad configuration will persist,
        # other types of recovery will not help. To prevent agent to run other types of
        # recovery we mark this recovery as 'disabled' and we will check this flag
        # while picking up next recovery type.
        #
        if fwglobals.g.cfg.WATCHDOG_ROUTER_CFG_WINDOW == 0:   # '0' means 'disabled by user'
            self._change_state(FwRecoveryState.DISABLED)
            return

        _RecoverAbstract.start(self)
        fwglobals.g.router_api.stop_router("connection recovery")


class _RecoverNetplan(_RecoverAbstract):
    '''Replaces the current netplan yaml-s with the recovery netplan yaml.
    The latest is created every time the connection succeeded, and it includes
    the minimal possible interface configuration to provide access to internet.
    '''
    def start(self):
        if not os.path.exists(fwglobals.g.NETPLAN_RECOVERY_FILE_STANDBY):
            self.log.debug(f"recovery yaml was found: {fwglobals.g.NETPLAN_RECOVERY_FILE_STANDBY}")
            return
        if fwglobals.g.router_api.state_is_started():
            self.log.debug("VPP runs, can't recover")
            return
        if fwutils.check_internet():  # if internet is reachable, there is nothing to recover
            self.log.debug("network is OK, flexiManage either down or not reachable due to routes")
            return

        _RecoverAbstract.start(self)

        if fwglobals.g.cfg.debug['agent']['features']['autosense']['enabled']:
            fwutils.exec("fwautosense -q --disable", logger=self.log)

        fwnetplan.activate_recovery_netplan()

class _RecoverAutosense(_RecoverAbstract):
    '''Resets the autosense feature to the factory settings. That effectively
    means the DHCP negotiation will be started on all available interfaces.
    '''
    def start(self):
        if fwglobals.g.router_api.state_is_started():
            self.log.debug("VPP runs, can't recover")
            return
        if fwutils.check_internet():  # if internet is reachable, there is nothing to recover
            self.log.debug("network is OK, flexiManage either down or not reachable due to routes")
            return
        _RecoverAbstract.start(self)
        fwutils.exec("fwautosense -q --factory", logger=self.log)

class _RecoverReboot(_RecoverAbstract):
    '''Reboots the device, hoping that will fix the connection problem.
    '''
    def start(self):
        if fwutils.check_internet():  # if internet is reachable, there is nothing to recover
            self.log.debug("network is OK, flexiManage either down or not reachable due to routes")
            return
        _RecoverAbstract.start(self)
        fwutils.exec("reboot now")


class FwRecoverConnection(FwObject):
    '''Encapsulates and manages various types of recovery that run when connection of agent
    to flexiManage is disconnected. For example, if netplan was broken at some stage,
    tries to use recovery netplan yaml.
    When all types of recovery were tried and all of them failed to recover the connection,
    the FwRecoverConnection moves to the FAILED state. Otherwise - to the IDLE state.
    Can be restarted by calling 'start()' method. Calling 'start()' moves the object
    to the IN_PROGRESS state.
    '''
    def __init__(self):
        FwObject.__init__(self)
        self.state           = FwRecoveryState.IDLE
        autosense_enabled    = fwglobals.g.cfg.debug['agent']['features']['autosense']['enabled']
        self.recoveries      = [
            _RecoverRouterConfiguration(self),
            _RecoverNetplan(self),
            _RecoverAutosense(self),
            _RecoverReboot(self),
        ] \
        if autosense_enabled else \
        [
            _RecoverRouterConfiguration(self),
            _RecoverNetplan(self),
        ]
        self.active_recovery    = self._restore_active_recovery()
        self.router_cfg_changed = None

    def _change_state(self, state):
        self.log.debug(f'{self.state} -> {state}')
        self.state = state
        self._store_active_recovery()

    def _store_active_recovery(self):
        '''Serializes and stores the active recovery on disk'''
        fwglobals.g.db.put( 'recovery/connection/state', str(self.state.name))
        if self.active_recovery:
            fwglobals.g.db.put( 'recovery/connection/active_recovery', str(self.active_recovery))
        else:
            fwglobals.g.db.delete( 'recovery/connection/active_recovery')

    def _restore_active_recovery(self):
        '''Restores and deserializes the active recovery from disk'''
        state_str  = fwglobals.g.db.fetch('recovery/connection/state')
        self.state = FwRecoveryState[state_str] if state_str else FwRecoveryState.IDLE
        recovery_str = fwglobals.g.db.fetch( 'recovery/connection/active_recovery')
        if recovery_str:
            for r in self.recoveries:
                if str(r) == recovery_str:
                    return r
            self.log.excep(f'failed to restore recovery by name={recovery_str}')
        return None

    def is_idle(self):
        return (self.state == FwRecoveryState.IDLE)

    def start(self):
        self.log.debug("start recovery")
        if self.active_recovery:
            self.active_recovery.stop(recovered=False)
            self.active_recovery = None
        for recovery in self.recoveries:
            recovery.start()
            if recovery.state == FwRecoveryState.IN_PROGRESS:
                self.active_recovery = recovery
                break
            if recovery.state == FwRecoveryState.DISABLED and \
               isinstance(recovery, _RecoverRouterConfiguration):
                # Take a special care of the case, where Recovery of bad Router Configuration
                # would run (and would stop VPP in order to try to recover),
                # but it was disabled by user. In this case we should stop trials to recover
                # connection by any type of recovery, as any type of recovery assumes change
                # of vRouter configuration. And if vRouter configuration is changed, it will become
                # out of sync with configuration stored on flexiManage. This is forbidden state.
                # flexiManage will try to fix it using 'sync-device' request, thus cancelling
                # the recovery effect. To avoid flapping of connectivity due to configuration sync,
                # stop the whole recovery process.
                #
                self.log.debug(f"disabling recovery was encountered: {recovery} -> stop recovering")
                break
            else:
                self.log.debug(f"skip {recovery}")

        new_state = FwRecoveryState.IN_PROGRESS if self.active_recovery else FwRecoveryState.FAILED
        self._change_state(new_state)

    def update_connection_status(self, connected):
        if self.active_recovery:  # don't flood log
            self.log.debug(f"connected={connected}, active_recovery={self.active_recovery}")

        if connected:
            if self.active_recovery:
                self.active_recovery.stop(recovered=True)
                self.active_recovery = None
            fwnetplan.generate_recovery_netplan()
            self._change_state(FwRecoveryState.IDLE)
            return

        # Feed the current recovery case with the 'reconnection failed' status,
        # check its state and if it finished (not IN_PROGRESS), move to the next recovery case.
        # The loop below skips recovery cases that are not able even to start recovery
        # due to some conditions that are specific to the case. These recovery
        # cases should be in non-IN_PROGRESS state right after start().
        #
        self.active_recovery.handle_reconnect_failed()
        while self.active_recovery.state != FwRecoveryState.IN_PROGRESS:
            if self.active_recovery == self.recoveries[-1]:
                self.active_recovery = None
                self._change_state(FwRecoveryState.FAILED)
                return
            next_idx = self.recoveries.index(self.active_recovery) + 1
            self.active_recovery = self.recoveries[next_idx]
            self._change_state(FwRecoveryState.IN_PROGRESS)  # Call this before start()! It dumps data onto disk
            self.active_recovery.start()
