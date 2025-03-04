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


# This script units various tools under one hood.
# It is implements CLI that does not accesses running instance of fwagent.
# If you need to access running agent, use "fwagent configure ..." CLI".

import argparse
import glob
import importlib
import os
import sys

if __name__ == '__main__':

    # Find and load tools (fwtool_*.py) in the current directory
    #
    imported_modules = {}

    cwd            = os.path.dirname(os.path.realpath(__file__))
    agent_root_dir = os.path.join(cwd , '../..')
    sys.path.append(cwd)
    sys.path.append(agent_root_dir)

    tool_files = glob.glob(os.path.join(cwd, "fwtool_[a-zA-Z0-9]*.py"))
    for full_name in tool_files:
        file_name   = os.path.basename(full_name)
        module_name = file_name[:-3]    # remove '.py' from filename
        tool_name   = file_name[7:-3]   # remove 'fwtool_' and '.py' from filename
        try:
            module = importlib.import_module(module_name)
            imported_modules[tool_name] = module
        except ImportError as e:
            print(f"Error importing {module_name}: {e}")

    # Create parser and add to it subparsers defined in tools
    #
    parser     = argparse.ArgumentParser(description='FlexiEdge tool utility')
    subparsers = parser.add_subparsers(dest="tool", help="Available tools")
    subparsers.required = True
    for tool_name, module in imported_modules.items():
        if hasattr(module, 'argparse'):
            tool_parser     = subparsers.add_parser(tool_name)
            tool_subparsers = tool_parser.add_subparsers(dest='function', help='{tool_name} commands')
            module.argparse(tool_subparsers)
    args = parser.parse_args()

    # Collect parameters of the tool function.
    # To do the trick, the tool should use "dest='params.X'" format for parser arguments.
    # e.g.:
    #    update_jobs.add_argument('--job_id', dest='params.job_id')
    #
    tool_params = {}
    for key in args.__dict__:
        if key.startswith('params.'):
            tool_params[key.split('.')[-1]] = args.__dict__[key]

    # Once we have all arguments, take function name, which is supposed to be
    # the second argument, e.g. "update" in the command:
    #   >> fwtool jobs update --job_id 12345 --request 'upgrade-device-sw'
    # and invoke it, while feeding it with the parsed arguments.
    #
    if args.tool and args.function:
        module = imported_modules[args.tool]
        if hasattr(module, args.function):
            func = getattr(module, args.function)
            func(**tool_params)
        else:
            print(f"Error: '{args.function}' not found in {args.tool}")
    elif not args.tool:
        parser.print_help()