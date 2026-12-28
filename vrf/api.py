"""Request-pipeline API for VRF segmentation contract tasks."""

from fwobject import FwObject
from vrf import handler
from vrf.backend import LinuxVppVrfBackend, NullBackend
from vrf.store import MemoryStore, UnavailableStore, VrfSqliteStore


class FWVRF_API(FwObject):
    def __init__(self, store=None, backend=None, versions_file=None):
        FwObject.__init__(self)
        self.store = store
        self.backend = backend
        self.versions_file = versions_file

    # Defer dependency lookup until inside the handler's error boundary.
    def _enforcement_backend(self):
        if self.backend is None:
            import fwglobals

            self.backend = LinuxVppVrfBackend(
                fwglobals.g.router_api.vpp_api.vpp,
                state_path=fwglobals.g.DATA_PATH + ".vrf-enforcement.json",
            )
        return self.backend

    def apply(self, vrfs):
        self._enforcement_backend().apply(vrfs)

    def read_back(self):
        return self._enforcement_backend().read_back()

    def initialize(self):
        import fwglobals

        try:
            if self.store is None:
                self.store = VrfSqliteStore(fwglobals.g.DATA_PATH + ".vrf.sqlite")
            if self.versions_file is None:
                self.versions_file = fwglobals.g.VERSIONS_FILE
        except Exception as error:
            self.log.error(f"VRF store initialization failed: {error}")
            self.store = UnavailableStore()
            if self.versions_file is None:
                self.versions_file = getattr(fwglobals.g, "VERSIONS_FILE", None)
        FwObject.initialize(self)

    def finalize(self):
        if self.store is not None and hasattr(self.store, "close"):
            try:
                self.store.close()
            except Exception:
                self.log.debug("VRF store close failed during finalize")
        FwObject.finalize(self)

    def call(self, request):
        req = request["message"]
        params = request.get("params") or {}
        dispatch = {
            "vrf.replace": lambda: handler.apply_replace(
                params, self._active_store(), self
            ),
            "vrf.read": lambda: handler.read_actual(
                params, self._active_store(), self
            ),
        }
        if req not in dispatch:
            raise Exception(f'FWVRF_API: "{req}" request is not supported')
        contract_reply = dispatch[req]()
        if contract_reply.get("ok") is False:
            self.log.warning(
                "VRF failure: "
                f"contract {contract_reply.get('contract')} "
                f"generation {contract_reply.get('generation')} "
                f"errorCode {contract_reply.get('errorCode')}"
            )
        return {"ok": 1, "message": contract_reply}

    def _active_store(self):
        if self.store is None:
            self.store = MemoryStore()
        return self.store

    def advertisement(self):
        try:
            import yaml

            with open(self.versions_file, "r", encoding="utf-8") as versions_stream:
                versions = yaml.safe_load(versions_stream)
            components = versions["components"]
            agent_build = components["agent"]["version"]
            vpp_build = components["vpp"]["version"]
            linux_component = components.get("linux")
            linux_build = None
            if isinstance(linux_component, dict):
                candidate = linux_component.get("version")
                if isinstance(candidate, str) and candidate:
                    linux_build = candidate
            if linux_build is None:
                import fwutils

                version, codename = fwutils.get_linux_distro()
                if (
                    isinstance(version, str)
                    and version
                    and isinstance(codename, str)
                    and codename
                ):
                    linux_build = f"{version}-{codename}"
            if linux_build is None:
                return None
            return handler.advertisement(agent_build, linux_build, vpp_build)
        except Exception as error:
            self.log.debug(f"VRF advertisement unavailable: {error}")
            return None
