"""Request-pipeline API for NetFlow contract tasks."""

from datetime import datetime, timezone

from fwobject import FwObject
from netflow import handler
from netflow import wiring
from netflow.exporter import LeaseExporter, NullBackend
from netflow.store import MemoryStore, NetflowSqliteStore, UnavailableStore


class FWNETFLOW_API(FwObject):
    def __init__(
        self,
        store=None,
        exporter=None,
        versions_file=None,
        endpoint_resolver=None,
        vpp_client_provider=None,
    ):
        FwObject.__init__(self)
        self.store = store
        self.exporter = exporter if exporter is not None else LeaseExporter(backend=NullBackend())
        self.versions_file = versions_file
        self._endpoint_resolver = endpoint_resolver
        self._vpp_client_provider = vpp_client_provider
        self._vpp_ready = False
        self._exporter_injected = exporter is not None

    def initialize(self):
        import fwglobals

        try:
            if self.store is None:
                self.store = NetflowSqliteStore(fwglobals.g.DATA_PATH + ".netflow.sqlite")
            if self.versions_file is None:
                self.versions_file = fwglobals.g.VERSIONS_FILE
        except Exception as error:
            self.log.error(f"NetFlow store initialization failed: {error}")
            self.store = UnavailableStore()
            if self.versions_file is None:
                self.versions_file = getattr(fwglobals.g, "VERSIONS_FILE", None)
        FwObject.initialize(self)

    def finalize(self):
        try:
            self.exporter.stop()
        except Exception:
            self.log.debug("NetFlow exporter stop failed during finalize")
        if self.store is not None and hasattr(self.store, "close"):
            try:
                self.store.close()
            except Exception:
                self.log.debug("NetFlow store close failed during finalize")
        FwObject.finalize(self)

    def call(self, request):
        req = request["message"]
        params = request.get("params") or {}
        dispatch = {
            "netflow.configure": self._configure,
            "netflow.read": self._read,
        }
        if req not in dispatch:
            raise Exception(f'FWNETFLOW_API: "{req}" request is not supported')
        transport_reply = dispatch[req](params)
        contract_reply = transport_reply["message"]
        if contract_reply.get("ok") is False:
            self.log.warning(
                f"NetFlow request {req} revision {contract_reply.get('revision')} "
                f"failed: {contract_reply.get('errorCode')}"
            )
        return transport_reply

    def _active_store(self):
        if self.store is None:
            self.store = MemoryStore()
        return self.store

    def _ensure_vpp_backend(self):
        if self._vpp_ready or self._exporter_injected:
            return True

        try:
            if self._vpp_client_provider:
                client = self._vpp_client_provider()
            else:
                import fwglobals

                client = fwglobals.g.router_api.vpp_api.vpp
        except Exception as error:
            self.log.warning(
                f"NetFlow VPP client unavailable: {type(error).__name__}"
            )
            return False

        resolver = self._endpoint_resolver or wiring.resolve_wan_endpoint
        try:
            endpoint = resolver()
        except Exception as error:
            self.log.warning(
                f"NetFlow WAN endpoint unavailable: {type(error).__name__}"
            )
            return False
        if not endpoint:
            self.log.warning("NetFlow WAN endpoint unavailable")
            return False

        src_address, sw_if_index = endpoint
        try:
            self.exporter = wiring.build_vpp_exporter(
                client, src_address, sw_if_index
            )
        except Exception as error:
            self.log.warning(
                f"NetFlow VPP backend unavailable: {type(error).__name__}"
            )
            return False
        self._vpp_ready = True
        return True

    def _configure(self, params):
        if (
            isinstance(params, dict)
            and params.get("enabled") is True
            and not self._ensure_vpp_backend()
        ):
            revision = params.get("revision")
            return {
                "ok": 1,
                "message": {
                    "contract": 1,
                    "revision": revision if type(revision) is int else 0,
                    "ok": False,
                    "errorCode": "APPLY_FAILED",
                    "actual": None,
                },
            }
        now = datetime.now(timezone.utc)
        reply = handler.apply_configure(params, self._active_store(), self.exporter, now)
        return {"ok": 1, "message": reply}

    def _read(self, params):
        contract = params.get("contract")
        revision = params.get("revision")
        if contract != 1 or type(revision) is not int or revision <= 0:
            return {
                "ok": 1,
                "message": {
                    "contract": 1,
                    "revision": revision if type(revision) is int else 0,
                    "ok": False,
                    "errorCode": "UNSUPPORTED",
                    "actual": None,
                },
            }
        now = datetime.now(timezone.utc)
        reply = handler.read_actual(self._active_store(), self.exporter, now)
        reply["revision"] = revision
        return {"ok": 1, "message": reply}

    def advertisement(self):
        try:
            import yaml

            with open(self.versions_file, "r", encoding="utf-8") as versions_stream:
                versions = yaml.safe_load(versions_stream)
            components = versions["components"]
            agent_build = components["agent"]["version"]
            vpp_build = components["vpp"]["version"]
            return handler.advertisement(agent_build, vpp_build, versions=(10,))
        except Exception as error:
            self.log.debug(f"NetFlow advertisement unavailable: {error}")
            return None
