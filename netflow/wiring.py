"""VPP flowprobe wiring; a resolved WAN endpoint remains fixed until restart."""

import logging

_LOGGER = logging.getLogger(__name__)


def resolve_wan_endpoint():
    """Return the first usable assigned WAN (IPv4, VPP interface index), or None."""
    try:
        import fwglobals
        import fwutils

        from netflow.vpp_backend import _address

        interfaces = fwglobals.g.router_cfg.get_interfaces(type="wan")
        for params in interfaces:
            dev_id = params.get("dev_id")
            if not dev_id:
                continue
            ip = (params.get("addr") or "").split("/")[0].strip()
            if not ip:
                linux_interfaces = fwutils.get_linux_interfaces(cached=False)
                for key, linux_interface in linux_interfaces.items():
                    if key == dev_id or linux_interface.get("devId") == dev_id:
                        ip = (
                            linux_interface.get("IPv4") or ""
                        ).split("/")[0].strip()
                        if ip:
                            break
            if not ip:
                continue
            try:
                _address(ip)
            except (TypeError, ValueError):
                continue
            vpp_name = fwutils.dev_id_to_vpp_if_name(dev_id)
            if not vpp_name:
                continue
            sw_if_index = fwutils.vpp_if_name_to_sw_if_index(vpp_name)
            if type(sw_if_index) is not int or sw_if_index <= 0:
                continue
            return ip, sw_if_index
        return None
    except Exception as error:
        _LOGGER.debug("WAN endpoint resolution failed: %s", type(error).__name__)
        return None


def build_vpp_exporter(client, src_address, sw_if_index, exporter_cls=None):
    """Build a lease exporter backed by VPP flowprobe."""
    if exporter_cls is None:
        from netflow.exporter import LeaseExporter

        exporter_cls = LeaseExporter
    from netflow.vpp_backend import VppFlowprobeBackend

    return exporter_cls(
        backend=VppFlowprobeBackend(client, src_address, sw_if_index)
    )
