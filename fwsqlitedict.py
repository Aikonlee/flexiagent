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

import pickle
import sqlite3

from sqlitedict import SqliteDict

from fwobject import FwObject


def _decode(obj):
    """Deserialize objects retrieved from SQLite."""
    return pickle.loads(bytes(obj), encoding="latin1")


def _encode(obj):
    """Serialize objects to binary format."""
    return sqlite3.Binary(pickle.dumps(obj, protocol=2))


class FwSqliteDict(FwObject, SqliteDict):
    """This is base DB class implementation, based on SqliteDict."""

    def __init__(self, db_file):
        """Constructor method

        :param db_file:      SQLite database file name.
        """
        SqliteDict.__init__(self, filename=db_file, flag='c', autocommit=True, encode=_encode, decode=_decode)
        FwObject.__init__(self)

    def initialize(self):
        super().initialize()  # supper() assumes the "FwObject, SqliteDict" order of inheritance!

    def finalize(self):
        """Close DB

        :returns: None.
        """
        self.close()
        super().finalize()

    def clean(self):
        """Clean DB

        :returns: None.
        """
        for req_key in self:
            del self[req_key]

    def fetch(self, path, default_val=None):
        steps = path.split('/')
        val   = self
        for step in steps:
            if not step in val:
                return default_val
            val = val[step]
        return val

    def put(self, path, val):

        steps = path.split('/')
        if len(steps) == 1:
            self[steps[0]] = val
            return

        # As SqlDict can't handle in-memory modifications, we have to replace whole top level dict.
        # So we fetch the root tree, modify it and then sent back. If it does not exists, create it.
        #
        db = self.get(steps[0], {})

        # Go from the root to the leaf while building internal nodes if needed
        #
        sub_dict = db
        for step in steps[1:-1]:
            if not step in sub_dict:
                sub_dict.update({step: {}})
            sub_dict = sub_dict[step]
        sub_dict.update({steps[-1]: val})

        self[steps[0]] = db  # replace the top level dict


    def delete(self, path):

        steps = path.split('/')
        if len(steps) == 1:
            self[steps[0]] = {}
            return

        # As SqlDict can't handle in-memory modifications, we have to replace whole top level dict.
        # So we fetch the root tree, modify it and then sent back. If it does not exists, create it.
        #
        db = self.get(steps[0], {})

        sub_dict = db
        for step in steps[1:-1]:
            if not step in sub_dict:
                return
            sub_dict = sub_dict[step]
        sub_dict.pop(steps[-1], None)    # 'None' prevents exception if key does not exist

        self[steps[0]] = db  # replace the top level dict


    def list_insert(self, path, elem, at_head=True):
        l = self.fetch(path, [])
        idx = 0 if at_head else len(l)
        l.insert(idx, elem)
        self.put(path, l)

    def list_pop(self, path):
        l = self.fetch(path)
        if not l:
            return None
        elem = l.pop()
        self.put(path, l)
        return elem

