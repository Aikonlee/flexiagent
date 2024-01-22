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

import os
import syslog

import fwutils

from fwobject import FwObject

class FwAutosense(FwObject):
    """This object provides API-s for managing the FlexiWAN interface auto-sensing feature.
    The auto-sensing feature detects WAN/LAN interfaces and runs DHCP clients on WAN interfaces and
    DHCP servers on LAN interfaces, thus enabling user to connect computer to any port
    of the fresh flexiEdge device and to access flexiEdge UI for further configuration, if needed.
    """
    def __init__(self):
        """Constructor method
        """
        FwObject.__init__(self)
        self.enabled = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        # The three arguments to `__exit__` describe the exception
        # caused the `with` statement execution to fail. If the `with`
        # statement finishes without an exception being raised, these
        # arguments will be `None`.
        self.finalize()

    def initialize(self, enabled=True):
        super().initialize()

        (success, out) = fwutils.exec("fwautosense -q --status")
        if not success:
            self.log.excep(f"failed to query autosense status -> disable autosensing ({out})")
            self.enabled = False
            return

        if "disabled" in out and enabled:
            self.enable()
        elif "enabled" in out and not enabled:
            self.disable()
        self.enabled = enabled

    def finalize(self):
        super().finalize()

    def enable(self, devices=None):
        if not self.enabled:
            return  (True, '')  # NO-OP if whole feature is disabled
        devices_str = "all" if not devices else ','.join(devices)
        (success, err) = fwutils.exec(f"fwautosense -q --enable {devices_str}")
        if not success:
            self.log.error(f"failed to enable: {devices_str}: {err}")
        else:
            self.log.info(f"enabled: {devices_str}")
        return (success, err)

    def disable(self, devices=None):
        if not self.enabled:
            return  (True, '')  # NO-OP if whole feature is disabled
        devices_str = "all" if not devices else ','.join(devices)
        (success, err) = fwutils.exec(f"fwautosense -q --disable {devices_str}")
        if not success:
            self.log.error(f"failed to disable: {devices_str}: {err}")
        else:
            self.log.info(f"disabled: {devices_str}")
        return (success, err)

    def reset(self):
        self.log.info("reset")
        (success, out) = fwutils.exec("fwautosense -q --factory")
        if not success:
            self.log.excep(f"failed to reset autosense: {out}")
