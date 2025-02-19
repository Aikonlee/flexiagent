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

import threading
import json
import time
import operator
import fwglobals
import fwutils

class FwNatSessionsCache:
    """Class to hold NAT sessions data and metadata"""
    def __init__(self):
        self.sessions = None
        self.indexes = None
        self.last_update_time = None
        self.lock = threading.Lock()

class FwNatSessionsManager:
    def __init__(self, cache_timeout=120):
        """
        Initialize the NAT sessions manager

        Args:
            cache_timeout: Time in seconds after which cache should be invalidated
        """
        self.cache = FwNatSessionsCache()
        self.cache_timeout = cache_timeout
        self._cleanup_timer = None
        self.order = [
            "sw_if_index",
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "protocol",
            "translated_source_ip",
            "translated_source_port",
            'translated_destination_ip',
            'translated_destination_port',
            "nat_type",
            "packets",
            "interface_type",
        ]

    def _load_data(self):
        """Load NAT sessions data from file and prepare indexes"""
        data = fwglobals.g.router_api.vpp_api.vpp.call('nat44_user_session_dump')

        # Prepare indexes for filtering
        indexes = { key: {} for key in self.order }
        dev_id_cache = fwglobals.g.db.get('router_api', {}).get('sw_if_index_to_dev_id', {})
        dev_id_type_cache = { ifc['dev_id']: ifc['type'] for ifc in fwglobals.g.router_cfg.get_interfaces() }
        proto_name_by_bpp_num = {v: k for k, v in fwutils.proto_map.items()}

        final_data = []
        for idx, entry in enumerate(data):
            dev_id = dev_id_cache.get(entry.sw_if_index) # lan nat can provide 4294967295 (0xffffffff), so return None
            nat_entry = {
                'source_ip': entry.inside_ip_address.compressed, # consider change to  entry.inside_ip_address._ip
                'source_port': entry.inside_port,
                'translated_source_ip': entry.outside_ip_address.compressed,
                'translated_source_port': entry.outside_port,
                'destination_ip': entry.ext_host_address.compressed,
                'destination_port': entry.ext_host_port,
                'translated_destination_ip': entry.ext_host_nat_address.compressed if entry.ext_host_nat_port else None,
                'translated_destination_port': entry.ext_host_nat_port,
                'sw_if_index': dev_id,
                'protocol': proto_name_by_bpp_num[entry.protocol],
                'packets': entry.total_pkts,
                # Static Session = (entry.flags & 0x1 == True)
                # LAN NAT 1to1 = (entry.flags & 0x200 == True)
                'nat_type': 'static' if (entry.flags & 0x1 == True) or (entry.flags & 0x200 == True) else 'dynamic',
                'interface_type': dev_id_type_cache.get(dev_id),
            }

            for key, value in nat_entry.items():
                if value not in indexes[key]:
                    indexes[key][value] = set()
                indexes[key][value].add(idx)
            final_data.append(nat_entry)

        self.cache.sessions = final_data
        self.cache.indexes = indexes
        self.cache.last_update_time = time.time()

    def _schedule_cleanup(self):
        """Schedule a cleanup of the cache after timeout"""
        def _clear_memory_data():
            with self.cache.lock:
                self.cache.sessions = None
                self.cache.indexes = None
                self.cache.last_update_time = None
                self._cleanup_timer = None

        if self._cleanup_timer:
            self._cleanup_timer.cancel()

        self._cleanup_timer = threading.Timer(self.cache_timeout, _clear_memory_data)
        self._cleanup_timer.start()

    def _is_cache_valid(self):
        """Check if the cached data is still valid"""
        return (
            self.cache.last_update_time is not None and
            time.time() - self.cache.last_update_time <= self.cache_timeout
        )

    def convert_to_int_if_numeric(self, value):
        try:
            return int(value)
        except:
            return value

    def get_sessions(self, pagination=None, depth=None, filters=None, sort=None, refresh=False):
        """
        Get NAT sessions filtered by the provided criteria

        Args:
            **kwargs: Filter criteria as key-value pairs

        Returns:
            List of matching NAT session entries
        """
        def _handle_return(_entries):
            total = len(_entries)

            if sort: # sort must be before pagination!
                sort_by_field = sort.get('field')
                sort_by_order = sort.get('order')
                if sort_by_field and sort_by_order:
                    _entries = sorted(_entries, key=lambda x: x[sort_by_field], reverse=(sort_by_order.lower() == "descending"))

            if pagination:
                offset, limit = pagination['offset'], pagination['limit']
                _entries = _entries[offset:(offset + limit)]

            if depth:
                keys_to_keep = self.order[:depth]

                # Create a dictionary to store sums of packets for each unique combination
                aggregated = {}
                for obj in _entries:
                    # Create a key tuple from the values we want to keep
                    key = tuple(obj[k] for k in keys_to_keep)
                    # Add packets to our running sum for this key
                    aggregated[key] = aggregated.get(key, 0) + obj['packets']

                # Convert back to list of dictionaries, now including the summed packets
                _entries = [
                    {**dict(zip(keys_to_keep, key)), 'packets': total_packets}
                    for key, total_packets in aggregated.items()
                ]

            return { 'total': total, 'entries': _entries, 'last_update_time': self.cache.last_update_time }

        with self.cache.lock:
            if not self.cache.sessions or not self._is_cache_valid() or refresh:
                self._load_data()
                self._schedule_cleanup()

            if not filters:
                return _handle_return(self.cache.sessions.copy())

            selected_indexes = None
            for key, value in filters.items():
                value = self.convert_to_int_if_numeric(value)
                if key not in self.cache.indexes:
                    continue

                if value not in self.cache.indexes[key]:
                    self.cache.indexes[key][value] = set()

                if selected_indexes is None:
                    selected_indexes = self.cache.indexes[key][value].copy()
                else:
                    selected_indexes.intersection_update(self.cache.indexes[key][value])

            if not selected_indexes:
                return _handle_return([])

            getter = operator.itemgetter(*selected_indexes)
            selected_data = getter(self.cache.sessions)
            entries = [selected_data] if isinstance(selected_data, dict) else list(selected_data)
            return _handle_return(entries)
