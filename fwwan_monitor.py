#! /usr/bin/python3

################################################################################
# flexiWAN SD-WAN software - flexiEdge, flexiManage.
# For more information go to https://flexiwan.com
#
# Copyright (C) 2019  flexiWAN Ltd.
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

import re

import fwglobals
import fwnetplan
import fwpppoe
import fwroutes
import fwthread
import fwutils

from fwobject import FwObject

class FwWanMonitorRoute(fwroutes.FwRoute):
    def __init__(self, route, servers, probe_timeout, attempts, threshold):
        fwroutes.FwRoute.__init__(self, route.prefix, route.via, route.dev, route.proto, route.metric, dev_id=route.dev_id)
        self.probes         = {}        # Ping results per server
        self.ok             = True      # If True there is connectivity to internet
        self.stats          = {'ifname': '', 'rtt': 0, 'drop_rate':0, 'connected': False}    # Connectivity stats results
        self.stale          = 0         # Counter of thread iterations where route was not found in OS
        self.servers        = None
        self.current_server = 0
        # self.probe_timeout  = probe_timeout
        # self.attempts       = attempts
        # self.threshold      = threshold

        self.identifier_type= None
        self.identifier = self._initialize_identifier()

        self.probe_timeout  = None
        self.attempts    = None
        self.threshold      = None

        self.hysteresis_delay = 30
        self.approx_factor = 16
        self.hysteresis_loss = 1

        self.set_monitoring_config(servers, probe_timeout, attempts, threshold)

    def _initialize_identifier(self):
        if self.dev_id:
            self.identifier_type = 'interface'
            return self.dev_id

        tunnels = fwglobals.g.router_cfg.get_tunnels(remote_loopback_ip=self.via)
        if not tunnels:
            self.log.error(f"cannot find dev_id or tunnel number on {str(self)}")
            raise Exception('Failed to monitor route')

        self.identifier_type = 'tunnel'
        return tunnels[0].get('tunnel-id')

    def set_monitoring_config(self, servers, probe_timeout, attempts, threshold):
        self.probe_timeout = probe_timeout

        reset_probes = False

        if attempts != self.attempts:
            self.attempts = attempts
            reset_probes = True

        if threshold != self.threshold:
            self.threshold = threshold
            reset_probes = True

        if servers != self.servers:
            self.servers = servers
            reset_probes = True

        if reset_probes:
            self.probes = {}
            # Be optimistic and assume connectivity to all servers are OK
            for server in servers:
                self.probes[server] = {
                    'probes': [True] * self.attempts,
                    'ok': True
                }

    def get_server(self):
        if len(self.servers) <= 0:
            return None
        self.current_server = (self.current_server + 1) % len(self.servers)
        return self.servers[self.current_server]

    def is_connected(self):
        # Deduce connectivity status for route based on statuses of all servers:
        # At least one responding server is enough to report positive connectivity.
        #
        connected = False
        for server in self.probes.values():
            if server['ok']:
                connected = True
                break
        return connected

    def update_connectivity(self, server, is_ok):
        self.probes[server]['probes'].append(is_ok)
        del self.probes[server]['probes'][0]  # Keep WINDOWS SIZE

        # Deduce connectivity status to specific server.
        # We use following hysteresis:
        # if connected, THRESHOLD failures is needed to deduce "no connectivity";
        # if not connected, THRESHOLD successes is needed to deduce "connectivity is back"
        #
        successes = self.probes[server]['probes'].count(True)
        failures  = self.attempts - successes

        if self.probes[server]['ok'] and failures >= self.threshold:
            self.probes[server]['ok'] = False
        elif not self.probes[server]['ok'] and successes >= self.threshold:
            self.probes[server]['ok'] = True

        return self.is_connected()

    def update_rtt_stats(self, server, new_rtt):
        ifname = self.stats.get('ifname')
        if not ifname:
            ifname = fwutils.tap_to_vpp_if_name(self.dev)
            if not ifname:
                self.log.debug(f"WAN Monitor: Cannot get VPP interface name for {self.dev}")
                return
            self.stats['ifname'] = ifname

        old_rtt = self.stats.get('rtt', 0.0)
        if old_rtt > 0:
            rtt = old_rtt + (new_rtt - old_rtt) / self.approx_factor
        else:
            rtt = new_rtt

        failures  = self.attempts - self.probes[server]['probes'].count(True)

        old_drop_rate = self.stats.get('drop_rate', 0)
        new_drop_rate = 100.0 * float(failures) / float(self.attempts)
        drop_rate = round(float(old_drop_rate + new_drop_rate) / 2, 2)
        # if "old_drop_rate" > 0.0 and "new_drop_rate"  == 0.0,
        # the average will never be 0.0 and it is always 0.01.
        # Hence, if average is lower than 1, we consider it as 0.0
        #
        drop_rate = drop_rate if drop_rate > 1 else 0.0

        self.stats['drop_rate'] = drop_rate
        self.stats['rtt'] = rtt

        update = False
        if abs(round(drop_rate) - round(old_drop_rate)) >= self.hysteresis_loss:
            update = True
        elif abs(round(rtt) - round(old_rtt)) >= self.hysteresis_delay:
            update = True

        if update:
            vppctl_cmd = 'fwabf quality %s loss %s delay %s jitter %s' % (ifname, round(drop_rate), round(rtt), 0)
            fwutils.vpp_cli_execute([vppctl_cmd])

class FwWanMonitor(FwObject):
    """This object monitors internet connectivity over default WAN interface,
    and if bad connectivity is detected, it updates routing table to use
    other WAN interface with lowest metric. Than the 'bad' interface is monitored
    to detect the connectivity restore. When it is detected, the routing table
    is updated back with original default route rule.
        To monitor internet connectivity we just ping 1.1.1.1 and 8.8.8.8.
        To get 'bad' default route out of service we increase it's metric to
    be (2.000.000.000 + original metric), so it is still can be used for pings.
    The 2.000.000.000 threshold is derived as a 1/2 of the max u32 value,
    supported by Linux for metrics.
    """
    def __init__(self):
        """Constructor.

        """
        self.standalone = not fwglobals.g.cfg.debug['agent']['features']['wan_monitor']['enabled']
        if self.standalone:
            return

        FwObject.__init__(self)

        # Make few shortcuts to get more readable code
        #
        self.WATERMARK       = fwglobals.g.WAN_FAILOVER_METRIC_WATERMARK

        self.routes = fwglobals.g.cache.wan_monitor['enabled_routes']
        self.disabled_routes = fwglobals.g.cache.wan_monitor['disabled_routes']
        self.route_rule_re   = re.compile(r"(\w+) via ([0-9.]+) dev (\w+)(.*)") #  'default via 20.20.20.22 dev enp0s9 proto dhcp metric 100'
        self.thread_wan_monitor = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        # The three arguments to `__exit__` describe the exception
        # caused the `with` statement execution to fail. If the `with`
        # statement finishes without an exception being raised, these
        # arguments will be `None`.
        self.finalize()

    def initialize(self):
        if self.standalone:
            return
        self.thread_wan_monitor = fwthread.FwRouterThread(target=self.wan_monitor_thread_func, name="WAN Monitor", log=self.log)
        self.thread_wan_monitor.start()
        super().initialize()

    def finalize(self):
        """Destructor method
        """
        if self.standalone:
            return
        if self.thread_wan_monitor:
            self.thread_wan_monitor.join()
            self.thread_wan_monitor = None
        super().finalize()

    def get_stats(self):
        res = {}
        for route in self.routes:
            identifier = self.routes[route].identifier
            stats = self.routes[route].stats
            res[identifier] = stats
        return res

    def wan_monitor_thread_func(self, ticks):
        routes = self._get_routes()
        for r in routes:
            if r.stale:  # the route does not present in OS currently
                continue
            modem = fwglobals.g.modems.get(r.dev_id, raise_exception_on_not_found=False)
            if modem and modem.is_resetting():
                continue
            self._check_connectivity(r)

    def _get_routes(self) -> 'list[FwWanMonitorRoute]':
        '''Fetches routes from Linux and parses them into FwWanRoute objects.
        '''
        os_routes  = {}

        routes_linux = fwroutes.FwLinuxRoutes(prefix='0.0.0.0/0')
        self._fix_routes(routes_linux)

        for key, route in routes_linux.items():

            # Skip Null interface routes
            if route.dev_id == fwroutes.FRR_NULL_INTERFACE:
                continue

            interfaces = None
            servers, probe_timeout, attempts, threshold = None, None, None, None

            # Tunnels use loopback interfaces that has no physical device, so dev_id should be None.
            # Filter out routes on tunnel interfaces unless user choose to monitors them
            #
            if not route.dev_id:
                if not route.proto == 'static':
                    continue

                # tunnel_num = 
                static_routes = fwglobals.g.router_cfg.get_routes(addr='0.0.0.0/0', via=route.via)
                if not static_routes:
                    continue

                for static_route in static_routes:
                    route_link_monitor = static_route.get('linkMonitor')
                    route_metric       = static_route.get('metric')

                    if not route_link_monitor:
                        continue

                    if route_metric and route_metric != str(route.metric):
                        continue

                    servers       = route_link_monitor.get('servers', fwglobals.g.cfg.WAN_MONITOR_SERVERS)
                    probe_timeout = route_link_monitor.get('timeout', fwglobals.g.cfg.WAN_MONITOR_PROBE_TIMEOUT)
                    attempts      = route_link_monitor.get('attempts', fwglobals.g.WAN_FAILOVER_WND_SIZE)
                    threshold     = route_link_monitor.get('threshold', fwglobals.g.WAN_FAILOVER_THRESHOLD)

                # if there is no user config for this route, do not monitor it
                if not servers:
                    continue
            else:
                interfaces = fwglobals.g.router_cfg.get_interfaces(dev_id=route.dev_id)
                if interfaces:
                    conf = interfaces[0].get('linkMonitor', {})
                    servers       = conf.get('servers', fwglobals.g.cfg.WAN_MONITOR_SERVERS)
                    probe_timeout = conf.get('timeout', fwglobals.g.cfg.WAN_MONITOR_PROBE_TIMEOUT)
                    attempts      = conf.get('attempts', fwglobals.g.WAN_FAILOVER_WND_SIZE)
                    threshold     = conf.get('threshold', fwglobals.g.WAN_FAILOVER_THRESHOLD)

            # if not servers:
            #     servers = fwglobals.g.cfg.WAN_MONITOR_SERVERS
            # if not probe_timeout:
            #     probe_timeout = fwglobals.g.cfg.WAN_MONITOR_PROBE_TIMEOUT
            # if not attempts:
            #     attempts = fwglobals.g.WAN_FAILOVER_WND_SIZE
            # if not threshold:
            #     threshold = fwglobals.g.WAN_FAILOVER_THRESHOLD

            # route = FwWanMonitorRoute(route, servers, probe_timeout, attempts, threshold)
            # servers         = fwglobals.g.cfg.WAN_MONITOR_SERVERS
            # probe_timeout   = fwglobals.g.cfg.WAN_MONITOR_PROBE_TIMEOUT
            # window_size     = fwglobals.g.WAN_FAILOVER_WND_SIZE
            # threshold       = fwglobals.g.WAN_FAILOVER_THRESHOLD

            # interfaces = fwglobals.g.router_cfg.get_interfaces(dev_id=route.dev_id)
            # if interfaces:
            #     servers = interfaces[0].get('monitorInternetServers', servers)
            #     probe_timeout = interfaces[0].get('monitorInternetProbeTimeout', probe_timeout)
            #     window_size = interfaces[0].get('monitorInternetPingsCount', window_size)
            #     threshold = interfaces[0].get('monitorInternetThreshold', threshold)

            monitor_route: FwWanMonitorRoute = self.routes.get(route.dev_id)
            if monitor_route:
                # ensure existing route has the most updated configuration
                monitor_route.set_monitoring_config(servers, probe_timeout, attempts, threshold)
            else:
                monitor_route = FwWanMonitorRoute(route, servers, probe_timeout, attempts, threshold)

            # Filter out routes on interfaces where flexiManage disabled monitoring.
            # Note the 'monitorInternet' flag might not exist (in case of device
            # upgrade). In that case we enable the monitoring.
            #
            if interfaces and (interfaces[0].get('monitorInternet', True) == False):
                if not monitor_route.identifier in self.disabled_routes:
                    self.log.debug("disabled on %s(%s)" % (monitor_route.dev, monitor_route.identifier))
                    self.disabled_routes[monitor_route.identifier] = route
                continue
            # If monitoring was enabled again, log this.
            if interfaces and monitor_route.identifier in self.disabled_routes:
                self.log.debug("enabled on %s(%s)" % (monitor_route.dev, monitor_route.identifier))
                del self.disabled_routes[monitor_route.identifier]

            # Filter out unassigned interfaces, if fwagent_conf.yaml orders that.
            #
            if not interfaces and not fwglobals.g.cfg.WAN_MONITOR_UNASSIGNED_INTERFACES:
                if not monitor_route.identifier  in self.disabled_routes:
                    self.log.debug(f"disabled on unassigned {monitor_route.dev}({monitor_route.identifier})")
                    self.disabled_routes[monitor_route.identifier] = monitor_route
                continue
            # If interface was assigned again, log this.
            if not interfaces and monitor_route.identifier in self.disabled_routes:
                self.log.debug(f"enabled on unassigned {monitor_route.dev}({monitor_route.identifier})")
                del self.disabled_routes[monitor_route.identifier]

            if not monitor_route.identifier in self.routes:
                self.log.debug(f"Start WAN Monitoring on '{str(route)}'")

            # Finally store the route into cache.
            #
            self.routes[monitor_route.identifier] = monitor_route

            # Record keys of routes fetched from OS.
            # We will use them a bit later to remove stale routes from cache.
            #
            os_routes[monitor_route.identifier] = None

        # Remove stale routes from cache
        #
        stale_keys = list(set(self.routes.keys()) - set(os_routes.keys()))
        for key in stale_keys:
            self.routes[key].stale += 1
            if self.routes[key].stale < 4:
                # The route might disappear from OS temporary due to 'netplan apply'
                # run by fwagent for any reason. That happens because netplan has
                # flaw in design: it reruns DHCP negotiation on interfaces even
                # if they were not changed since previous 'netplan apply'.
                # During this renegotiation routes through these interfaces are
                # removed from OS.
                continue
            self.log.debug(f"Stop WAN Monitoring on '{str(self.routes[key])}'")
            del self.routes[key]

        return list(self.routes.values())

    def _fix_routes(self, routes):
        '''In DHCP case, when VPP does not run, the WAN failover mechanism might
        end up with duplicated entries in kernel:

                default via 192.168.1.1 dev enp0s3 proto dhcp src 192.168.1.171 metric 100
                default via 10.72.100.1 dev enp0s9 proto dhcp src 10.72.100.179 metric 300
                default via 10.72.100.1 dev enp0s9 proto dhcp metric 2000000300
                10.72.100.0/24 dev enp0s9 proto kernel scope link src 10.72.100.179
                10.72.100.1 dev enp0s9 proto dhcp scope link src 10.72.100.179 metric 300

        Note two "default via 10.72.100.1 dev enp0s9" rules.
        This might happen because FwWanMonitor does not update netplan files,
        when VPP does not run. It just updates kernel table on-the-fly by call
        to the bash command "ip route add/del/replace ...". So if FwWanMonitor
        detects no internet connectivity and replace rule with X metric with rule
        with 2,000,000,000 + X metric, and then networkd / netplan is restarted
        or the DHCP lease renewed, Linux will restore the original rule with
        metric X. And nobody will remove the FwWanMonitor rule
        with 2,000,000,000 + X metric.
            Therefore we have to check that condition and to fix it manually.
        The algorithm just removes the duplicated entry with X metric,
        if the entry with 2,000,000,000 + X metric exists. When internet
        connectivity is restored, the FwWanMonitor will replace
        the 2,000,000,000 + X entry with X.

        :param routes: the fwroutes.FwLinuxRoutes object that includes kernel
                       routing table. The _fix_routes() function removes
                       duplicated routes from both this object and from kernel.
        '''
        routes_by_dev = {}
        routes_to_remove = {}

        # Go over routes and find duplications
        #
        for route in routes.values():
            existing_route = routes_by_dev.get(route.dev)
            if not existing_route:
                routes_by_dev[route.dev] = route
            else:
                # Duplication was found.
                # Spot the route with X metric and store it aside to be removed
                # later from kernel.
                #
                if existing_route.metric < self.WATERMARK and route.metric >= self.WATERMARK:
                    routes_to_remove[existing_route.key] = existing_route
                    self.log.debug(f"_fix_routes: going to remove duplicate '{str(existing_route)}' of '{str(route)}'")
                elif existing_route.metric >= self.WATERMARK and route.metric < self.WATERMARK:
                    self.log.debug(f"_fix_routes: going to remove duplicate '{str(route)}' of '{str(existing_route)}'")
                    routes_to_remove[route.key] = route

        # Remove duplications from the 'routes' object and from kernel
        #
        for key, route in routes_to_remove.items():
            route.uninstall()
            del routes[key]


    def _check_connectivity(self, monitor_route: FwWanMonitorRoute):
        server_address = monitor_route.get_server()
        cmd = f"fping {server_address} -C 1 -q -R -I {monitor_route.dev} -t {monitor_route.probe_timeout} 2>&1"
        (ok, output) = fwutils.exec(cmd)

        new_rtt = 0.0
        rows = output.strip().splitlines()
        if rows:
            rtts = []
            for row in rows:
                host_rtt = [x.strip() for x in row.strip().split(':')]
                try:
                    float_rtt = float(host_rtt[1])
                except ValueError:
                    float_rtt = 0.0
                rtts.append(float_rtt)
            new_rtt = sum(rtts) / len(rtts) if len(rtts) > 0 else 0

        ok = (new_rtt > 0)
        is_connected = monitor_route.update_connectivity(server_address, ok)

        # Now go and update metric of route, if connectivity was changed
        #
        new_metric = None
        if monitor_route.metric < self.WATERMARK and not is_connected:
            new_metric = monitor_route.metric + self.WATERMARK
            self.log.debug(f"WAN Monitor: Link down Metric Update - From: {monitor_route.metric} To: {new_metric}" )
        elif monitor_route.metric >= self.WATERMARK and is_connected:
            new_metric = monitor_route.metric - self.WATERMARK
            self.log.debug(f"WAN Monitor: Link up Metric Update - From: {monitor_route.metric} To: {new_metric}")

        if new_metric is not None:
            state = 'lost' if new_metric >= self.WATERMARK else 'restored'
            self.log.debug(f"connectivity {state} on {monitor_route.dev}")
            self._update_metric(monitor_route, new_metric)

        # update statistics for QBR on DIA links if VPP is started and interface is assigned
        if not fwglobals.g.router_api.state_is_started() or not fwutils.is_interface_assigned_to_vpp(monitor_route.dev_id):
            return

        monitor_route.update_rtt_stats(server_address, new_rtt)

    def is_connected(self, identifier):
        route: FwWanMonitorRoute = self.routes.get(identifier)
        if not route:
            return False

        return route.is_connected()

    def _update_metric(self, route, new_metric):
        '''Update route in Linux and in vpp with new metric that reflects lost
        or restore of connectivity.

        :param route:   the route to be updated with new metric
        :param new_metric:  the new metric
        '''
        old_metric = route.metric
        self.log.debug(f"'{str(route)}' update metric: {old_metric} -> {new_metric}")

        # Firstly update the route status, so if get_wan_failover_metric() is called
        # from the other thread it will reflect the actual status.
        #
        prev_ok  = route.ok
        route.ok = new_metric < self.WATERMARK

        # Go and update Linux.
        # Note we do that directly by 'ip route del' command
        # and not relay on 'netplan apply', as in last case VPPSB does not handle
        # properly kernel NETLINK messages and does not update VPP FIB.
        #
        success = route.update(new_metric)
        if not success:
            route.ok = prev_ok
            self.log.error(f"failed to modify metric in OS for {route.dev}: {route.metric} -> {new_metric}")
            return

        fwutils.clear_linux_interfaces_cache()

        # If vpp runs and interface is under vpp control, i.e. assigned,
        # go and adjust vpp configuration to the newer metric.
        # Note the route does not have dev_id for virtual interfaces that are
        # created in vpp/vvpsb by tap-inject for tapcli-X interfaces used for
        # LTE/WiFi devices. These interfaces are assigned too.
        #
        db_if = fwglobals.g.router_cfg.get_interfaces(dev_id=route.dev_id) if route.dev_id else []
        assigned = (not route.dev_id) or (db_if)
        is_pppoe = fwpppoe.is_pppoe_interface(dev_id=route.dev_id)
        if fwglobals.g.router_api.state_is_started() and assigned and not is_pppoe:

            # Update netplan yaml-s in order to:
            # 1. Ensure that if 'netplan apply' is called due to some reason
            #    like received 'modify-interface' for other interface the new
            #    metric will be not overrode.
            # 2. Keep interface rule in routing table in sync with metric in default route:
            #       default via 192.168.43.1 dev vpp1 proto dhcp src 192.168.43.99 metric 600
            #       192.168.43.1 dev vpp1 proto dhcp scope link src 192.168.43.99 metric 600
            #
            # Note, we don't save metric into netplan, if the route was installed
            # by user using the 'add-route' request (we call such routes static routes).
            # This is to simplify code, as in this case there is no need to synchronize
            # static route database with WAN monitor / netplan database.
            # Implement that on demand :)
            #
            static_route = fwglobals.g.router_cfg.get_routes(addr=route.prefix, via=route.via, dev_id=route.dev_id)
            if not static_route:
                try:
                    name = fwutils.dev_id_to_tap(route.dev_id) # as vpp runs we fetch ip from taps
                    if not name:
                        name = route.dev

                    ip   = fwutils.get_interface_address(name, log=False)
                    proto = route.proto
                    dhcp = 'yes' if proto == 'dhcp' else 'no'
                    via = route.via

                    ifc = db_if[0] if db_if else {}
                    mtu = ifc.get('mtu')
                    dns_servers  = ifc.get('dnsServers', [])
                    # If for any reason, static IP interface comes without static dns servers, we set the default automatically
                    if dhcp == 'no' and len(dns_servers) == 0:
                        dns_servers = fwglobals.g.DEFAULT_DNS_SERVERS
                    dns_domains  = ifc.get('dnsDomains', None)

                    (success, err_str) = fwnetplan.add_remove_netplan_interface(\
                                        True, route.dev_id, ip, via, new_metric, dhcp,
                                        'WAN', dns_servers, dns_domains,
                                        mtu, if_name=route.dev)

                    if not success:
                        route.ok = prev_ok
                        self.log.error(f"failed to update metric in netplan: {err_str}")
                        return
                except Exception as e:
                    self.log.error(f"_update_metric failed: {str(e)}")

        self.log.debug(f"'{str(route)}' update metric: {old_metric} -> {new_metric} - done")

def get_wan_failover_metric(identifier, metric):
    '''Fetches the metric of the default route on the device with specified dev_id.
    The metric might be the real one configured by user on flexiManage
    if internet is reachable via this device, or it can be the watermarked metric
    (the configured by user + WATERMARK) if internet is not reachable.

    :param identifier:  Identifier of the wan monitoring. Can be dev_id or tunnel number
    :param metric    :  the original metric configured by user
    '''
    route = fwglobals.g.cache.wan_monitor['enabled_routes'].get(identifier)
    if not route or route.ok or metric >= fwglobals.g.WAN_FAILOVER_METRIC_WATERMARK:
        return metric
    return (metric + fwglobals.g.WAN_FAILOVER_METRIC_WATERMARK)
