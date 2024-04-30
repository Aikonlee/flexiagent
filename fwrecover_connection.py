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
import time

import fwglobals
import fwnetplan
import fwutils

from fwobject import FwObject


class FwRecoveryState(enum.Enum):
    IDLE        = 1
    IN_PROGRESS = 2
    FAILED      = 3

class _RecoverAbstract(FwObject):
    def __init__(self, recover):
        FwObject.__init__(self)
        self.state              = FwRecoveryState.IDLE
        self.reconnect_failures = 0
        self.recover            = recover
        self._restore() # initialize params even if they are restored to shut-up the pylint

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
        serialized = json.dumps(self, cls=fwutils.FwJsonEncoderFwObject)
        fwglobals.g.db.put(f'recovery/connection/{self}', serialized)

    def _restore(self):
        '''Deserializes this recovery from disk'''
        serialized = fwglobals.g.db.fetch(f'recovery/connection/{self}')
        if serialized:
            fwutils.deserialize(self, serialized)

class _RecoverRouterConfiguration(_RecoverAbstract):
    def start(self):
        if not self.recover.router_cfg_changed:
            return

        elapsed = time.time() - self.recover.router_cfg_changed
        if elapsed > fwglobals.g.cfg.WATCHDOG_CFG_CHANGE_WINDOW:
            return # probably configuration change is not related to disconnection

        if not fwglobals.g.router_api.state_is_started():
            self.log.debug("VPP does not run")
            return

        _RecoverAbstract.start(self)
        fwglobals.g.router_api.stop_router("connection recovery")


class _RecoverNetplan(_RecoverAbstract):
    '''Replaces the current netplan yaml-s with the recovery netplan yaml.
    The latest is created every time the connection succeeded, and it includes
    the minimal possible interface configuration to provide access to internet.
    '''
    def start(self):
        if fwglobals.g.router_api.state_is_started():
            self.log.debug("VPP runs, can't recover")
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
        _RecoverAbstract.start(self)
        fwutils.exec("fwautosense -q --factory", logger=self.log)

class _RecoverReboot(_RecoverAbstract):
    '''Reboots the device, hoping that will fix the connection problem.
    '''
    def start(self):
        _RecoverAbstract.start(self)
        fwutils.exec("reboot now")


class FwRecoverConnection(FwObject):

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
        self.log.debug(f"start recovery")
        if self.active_recovery:
            self.active_recovery.stop(recovered=False)
            self.active_recovery = None
        for recovery in self.recoveries:
            recovery.start()
            if recovery.state == FwRecoveryState.IN_PROGRESS:
                self.active_recovery = recovery
                break
            self.log.debug(f"skip {recovery}")
        new_state = FwRecoveryState.IN_PROGRESS if self.active_recovery else FwRecoveryState.FAILED
        self._change_state(new_state)

    def update_connection_status(self, connected):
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
