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

import os
import sys
agent_root_dir = os.path.join(os.path.dirname(os.path.realpath(__file__)) , '..')
sys.path.append(agent_root_dir)

import fwglobals  # DON'T REMOVE THIS UNUSED IMPORT, IT SOLVES CIRCULAR DEPENDENCIES fwglobals.py<->fwutils.py

from fwjobs import FwJobs
from build.config import config

def argparse(subparser):

    # Following are examples of the supported commands:
    # >> fwtool jobs update --job_id 12345 --request 'upgrade-device-sw' \
    #                                  --command 'Device upgrade pre-check' \
    #                                  --job_error 'Failed to extract installed version'
    update_jobs = subparser.add_parser('update', help='Update job')
    update_jobs.add_argument('--job_id',    dest='params.job_id',   required=True,  help="Job id", metavar='12345')
    update_jobs.add_argument('--request',   dest='params.request',  required=True,  help="Job request", metavar="'upgrade-device-sw'")
    update_jobs.add_argument('--command',   dest='params.command',  required=True,  help="Failed job command", metavar="'Device upgrade pre-check'")
    update_jobs.add_argument('--job_error', dest='params.job_error',required=True,  help="Job error", metavar="'Failed to extract installed version'")

def update(job_id, request, command, job_error):
    with FwJobs(f'{config.folders.data}/.jobs.sqlite') as jobs:
        jobs.update_record(job_id, {'request': request, 'command': command, 'error': job_error})