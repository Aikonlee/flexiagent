"""Request-pipeline API for NetFlow contract tasks."""

from datetime import datetime, timezone

from fwobject import FwObject
from netflow import handler
from netflow.exporter import LeaseExporter, NullBackend
from netflow.store import MemoryStore, NetflowSqliteStore, UnavailableStore


class FWNETFLOW_API(FwObject):
    def __init__(self, store=None, exporter=None, versions_file=None):
        FwObject.__init__(self)
        self.store = store
        self.exporter = exporter if exporter is not None else LeaseExporter(backend=NullBackend())
        self.versions_file = versions_file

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

    def _configure(self, params):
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
            return handler.advertisement(agent_build, vpp_build)
        except Exception as error:
            self.log.debug(f"NetFlow advertisement unavailable: {error}")
            return None
