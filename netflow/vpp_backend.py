"""VPP flowprobe backend for IPFIX export."""

import logging
import re
import socket


_LOGGER = logging.getLogger(__name__)

AF_IPV4 = 0
FLOWPROBE_WHICH_IP4 = 0
FLOWPROBE_DIRECTION_BOTH = 2
FLOWPROBE_RECORD_L3_L4 = 6


def _address(ip, *, allow_zero=False):
    """Encode unicast IPv4 for VPP, allowing zero only for exporter shutdown."""
    if not isinstance(ip, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", ip):
        raise ValueError("invalid IPv4 address")
    octets = ip.split(".")
    if any(str(int(octet)) != octet or int(octet) > 255 for octet in octets):
        raise ValueError("invalid IPv4 address")
    first_octet = int(octets[0])
    if first_octet >= 224 or (first_octet == 0 and not (allow_zero and ip == "0.0.0.0")):
        raise ValueError("invalid IPv4 address")
    try:
        packed = socket.inet_pton(socket.AF_INET, ip)
    except OSError as exc:
        raise ValueError("invalid IPv4 address") from exc
    return {"af": AF_IPV4, "un": {"ip4": packed}}


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


class VppFlowprobeBackend:
    """Configure VPP's flowprobe exporter through an injected VPP client."""

    def __init__(
        self,
        client,
        src_address,
        sw_if_index,
        template_interval=30,
        path_mtu=1450,
        vrf_id=0,
        udp_checksum=True,
        active_timer=15,
        passive_timer=60,
        record_flags=FLOWPROBE_RECORD_L3_L4,
    ):
        if client is None or not callable(getattr(client, "call", None)):
            raise ValueError("client must provide a callable call method")
        src_addr = _address(src_address)
        if not _is_int(sw_if_index) or sw_if_index <= 0:
            raise ValueError("sw_if_index must be a positive integer")
        if not _is_int(template_interval) or not 1 <= template_interval <= 600:
            raise ValueError("template_interval must be an integer from 1 to 600")
        if not _is_int(path_mtu) or not 68 <= path_mtu <= 1450:
            raise ValueError("path_mtu must be an integer from 68 to 1450")
        if not _is_int(vrf_id) or vrf_id < 0:
            raise ValueError("vrf_id must be a non-negative integer")
        if not _is_int(active_timer) or not 1 <= active_timer <= 86400:
            raise ValueError("active_timer must be an integer from 1 to 86400")
        if not _is_int(passive_timer) or not 1 <= passive_timer <= 86400:
            raise ValueError("passive_timer must be an integer from 1 to 86400")
        if passive_timer > 0 and active_timer > passive_timer:
            raise ValueError("active_timer must not exceed passive_timer")
        if not _is_int(record_flags) or not 1 <= record_flags <= 7:
            raise ValueError("record_flags must be an integer from 1 to 7")
        if not isinstance(udp_checksum, bool):
            raise ValueError("udp_checksum must be a bool")

        self._client = client
        self._src_address = src_address
        self._src_addr = src_addr
        self._sw_if_index = sw_if_index
        self._template_interval = template_interval
        self._path_mtu = path_mtu
        self._vrf_id = vrf_id
        self._udp_checksum = udp_checksum
        self._active_timer = active_timer
        self._passive_timer = passive_timer
        self._record_flags = record_flags
        self._configured = False
        self._collector = None

    def _exporter_kwargs(self, address, port):
        return {
            "collector_address": address,
            "collector_port": port,
            "src_address": self._src_addr,
            "vrf_id": self._vrf_id,
            "path_mtu": self._path_mtu,
            "template_interval": self._template_interval,
            "udp_checksum": self._udp_checksum,
        }

    def _disabled_exporter_kwargs(self, port):
        # VPP disables exporter 0 when its collector address is zero.
        zero = _address("0.0.0.0", allow_zero=True)
        return dict(self._exporter_kwargs(zero, port), src_address=zero)

    def _call(self, name, **kwargs):
        reply = self._client.call(name, **kwargs)
        if isinstance(reply, dict):
            retval = reply.get("retval")
        else:
            retval = getattr(reply, "retval", None)
        if retval is None or retval != 0:
            return False, f"retval {retval}"
        return True, None

    def _rollback_call(self, name, **kwargs):
        try:
            ok, reason = self._call(name, **kwargs)
            if not ok:
                _LOGGER.warning("VPP rollback %s failed: %s", name, reason)
        except Exception as exc:
            _LOGGER.warning("VPP rollback %s failed: %s", name, type(exc).__name__)

    def start(self, collector_ip, collector_port, version):
        if version != 10:
            raise ValueError("VPP flowprobe exports IPFIX (version 10) only")
        collector_address = _address(collector_ip)
        if not _is_int(collector_port) or not 1 <= collector_port <= 65535:
            raise ValueError("collector_port must be an integer from 1 to 65535")
        if self._configured:
            self.stop()

        exporter_kwargs = self._exporter_kwargs(collector_address, collector_port)
        interface_kwargs = {
            "which": FLOWPROBE_WHICH_IP4,
            "direction": FLOWPROBE_DIRECTION_BOTH,
            "sw_if_index": self._sw_if_index,
        }
        exporter_configured = False
        interface_attempted = False
        name = "set_ipfix_exporter"
        try:
            ok, reason = self._call(name, **exporter_kwargs)
            if not ok:
                raise RuntimeError(f"{name}: {reason}")
            exporter_configured = True

            name = "flowprobe_set_params"
            ok, reason = self._call(
                name,
                record_flags=self._record_flags,
                active_timer=self._active_timer,
                passive_timer=self._passive_timer,
            )
            if not ok:
                raise RuntimeError(f"{name}: {reason}")

            name = "flowprobe_interface_add_del"
            interface_attempted = True
            ok, reason = self._call(name, is_add=True, **interface_kwargs)
            if not ok:
                raise RuntimeError(f"{name}: {reason}")
        except Exception as exc:
            if interface_attempted:
                self._rollback_call(
                    "flowprobe_interface_add_del",
                    is_add=False,
                    **interface_kwargs,
                )
            if exporter_configured:
                self._rollback_call(
                    "set_ipfix_exporter",
                    **self._disabled_exporter_kwargs(collector_port),
                )
            self._configured = False
            self._collector = None
            if isinstance(exc, RuntimeError) and str(exc).startswith("VPP flowprobe start failed:"):
                raise
            reason = str(exc)
            raise RuntimeError(f"VPP flowprobe start failed: {reason}") from exc

        self._configured = True
        self._collector = (collector_ip, collector_port)

    def stop(self):
        if not self._configured:
            return
        _, collector_port = self._collector
        try:
            ok, reason = self._call(
                "flowprobe_interface_add_del",
                is_add=False,
                which=FLOWPROBE_WHICH_IP4,
                direction=FLOWPROBE_DIRECTION_BOTH,
                sw_if_index=self._sw_if_index,
            )
            if not ok:
                _LOGGER.warning("VPP flowprobe_interface_add_del failed: %s", reason)
        except Exception as exc:
            _LOGGER.warning(
                "VPP flowprobe_interface_add_del failed: %s", type(exc).__name__
            )
        try:
            ok, reason = self._call(
                "set_ipfix_exporter",
                **self._disabled_exporter_kwargs(collector_port),
            )
            if not ok:
                _LOGGER.warning("VPP set_ipfix_exporter failed: %s", reason)
        except Exception as exc:
            _LOGGER.warning(
                "VPP set_ipfix_exporter failed: %s", type(exc).__name__
            )
        self._configured = False
        self._collector = None

    def configured(self):
        return self._configured

    def collector(self):
        return self._collector
