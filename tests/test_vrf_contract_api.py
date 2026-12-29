"""Tests for the VRF segmentation request API and agent wiring."""

import ast
import importlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class FakeFwObject:
    def __init__(self):
        self.initialized = False
        self.log = Mock()

    def initialize(self):
        self.initialized = True

    def finalize(self):
        self.initialized = False


def load_api():
    fwobject = ModuleType("fwobject")
    fwobject.FwObject = FakeFwObject
    with patch.dict(sys.modules, {"fwobject": fwobject}):
        sys.modules.pop("vrf.api", None)
        return importlib.import_module("vrf.api")


class FakeDb(dict):
    def __init__(self, path, table_name=None):
        super().__init__()
        self.path = path
        self.table_name = table_name
        self.commits = 0

    def commit(self):
        self.commits += 1


class TestVrfApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api_module = load_api()

    def setUp(self):
        self.store = self.api_module.MemoryStore()
        self.backend = self.api_module.NullBackend()
        self.api = self.api_module.FWVRF_API(store=self.store, backend=self.backend)

    @staticmethod
    def domain():
        return {
            "name": "blue",
            "vrfId": 1001,
            "revision": 1,
            "members": [{"devId": "wan-blue"}],
            "routes": [],
            "exports": [],
            "tunnels": [],
            "policies": [],
        }

    def request(self, name, params):
        return self.api.call({"message": name, "params": params})

    def params(self):
        return {"contract": 1, "generation": 1, "vrfs": [self.domain()]}

    def test_transport_replace_read_and_unknown_request(self):
        result = self.request("vrf.replace", self.params())
        self.assertEqual(result["ok"], 1)
        self.assertEqual(result["message"]["ok"], True)
        self.assertIsNone(result["message"]["actual"])
        read = self.request("vrf.read", {"contract": 1, "generation": 4})
        self.assertEqual(read["ok"], 1)
        self.assertEqual(read["message"]["actual"], {
            "contract": 1,
            "generation": 1,
            "vrfs": [{**self.domain(), "linuxTableId": None, "vppTableId": 1001}],
        })
        with self.assertRaisesRegex(Exception, "FWVRF_API.*unknown"):
            self.request("unknown", {})

    def test_advertisement_versions_and_linux_distro_fallback(self):
        with TemporaryDirectory() as directory:
            versions_file = Path(directory) / "versions.yaml"
            linux_yaml, fallback_yaml = "linux-component", "linux-fallback"
            versions_file.write_text(linux_yaml, encoding="utf-8")
            api = self.api_module.FWVRF_API(store=self.store, versions_file=str(versions_file))
            yaml = ModuleType("yaml")

            def safe_load(stream):
                source = stream.read()
                if source == linux_yaml:
                    return {"components": {
                        "agent": {"version": "agent-1"},
                        "linux": {"version": "linux-1"},
                        "vpp": {"version": "vpp-1"},
                    }}
                if source == fallback_yaml:
                    return {"components": {
                        "agent": {"version": "agent-1"},
                        "linux": {"version": ""},
                        "vpp": {"version": "vpp-1"},
                    }}
                raise ValueError("malformed versions")

            yaml.safe_load = safe_load
            with patch.dict(sys.modules, {"yaml": yaml}):
                self.assertEqual(api.advertisement(), {
                    "vrf": {
                        "contract": 1,
                        "agentBuild": "agent-1",
                        "linuxBuild": "linux-1",
                        "vppBuild": "vpp-1",
                    }
                })
            versions_file.write_text(fallback_yaml, encoding="utf-8")
            fwutils = ModuleType("fwutils")
            fwutils.get_linux_distro = lambda: ("13", "trixie")
            with patch.dict(sys.modules, {"yaml": yaml, "fwutils": fwutils}):
                self.assertEqual(api.advertisement()["vrf"]["linuxBuild"], "13-trixie")
                fwutils.get_linux_distro = lambda: ("", "trixie")
                self.assertIsNone(api.advertisement())

    def test_malformed_yaml_returns_none(self):
        with TemporaryDirectory() as directory:
            versions_file = Path(directory) / "versions.yaml"
            versions_file.write_text("invalid", encoding="utf-8")
            api = self.api_module.FWVRF_API(store=self.store, versions_file=str(versions_file))
            yaml = ModuleType("yaml")
            yaml.safe_load = lambda stream: (_ for _ in ()).throw(ValueError("malformed"))
            with patch.dict(sys.modules, {"yaml": yaml}):
                self.assertIsNone(api.advertisement())

    def test_sqlite_store_round_trip_and_initialization_failure(self):
        store = self.api_module.VrfSqliteStore("state.sqlite", db_cls=FakeDb)
        self.assertIsNone(store.load())
        state = {"generation": 2, "vrfs": [self.domain()]}
        store.save(state)
        self.assertEqual(store.load(), state)
        self.assertEqual(store._db.table_name, "vrf")
        self.assertEqual(store._db.commits, 1)

        fwglobals = ModuleType("fwglobals")
        fwglobals.g = SimpleNamespace(DATA_PATH="/tmp/agent", VERSIONS_FILE="versions.yml")
        with patch.dict(sys.modules, {"fwglobals": fwglobals}), patch.object(
            self.api_module, "VrfSqliteStore", side_effect=RuntimeError("db unavailable")
        ):
            api = self.api_module.FWVRF_API()
            api.initialize()
            self.assertIsInstance(api.store, self.api_module.UnavailableStore)
            self.assertTrue(api.initialized)
            api.finalize()
            self.assertFalse(api.initialized)

    def test_failure_warning_does_not_log_request_payload(self):
        secret = "private-device-identifier"
        params = self.params()
        params["vrfs"][0]["members"][0]["devId"] = secret
        params["vrfs"][0]["routes"] = [{
            "destination": "192.0.2.1/24",
            "gateway": "192.0.2.1",
            "devId": secret,
            "metric": 1,
        }]
        result = self.request("vrf.replace", params)
        self.assertEqual(result["message"]["errorCode"], "INVALID_CONFIG")
        warning = " ".join(str(call) for call in self.api.log.warning.call_args_list)
        self.assertIn("INVALID_CONFIG", warning)
        self.assertNotIn(secret, warning)

    def test_static_agent_wiring_and_single_level_advertisement(self):
        fwglobals_text = (ROOT / "fwglobals.py").read_text(encoding="utf-8")
        fwstats_text = (ROOT / "fwstats.py").read_text(encoding="utf-8")
        ast.parse(fwglobals_text)
        ast.parse(fwstats_text)
        self.assertIn("from vrf.api import FWVRF_API", fwglobals_text)
        self.assertIn("'vrf.replace':", fwglobals_text)
        self.assertIn("'vrf.read':", fwglobals_text)
        self.assertIn("self.vrf_api          = FWVRF_API()", fwglobals_text)
        self.assertIn("def _call_vrf_api(self, request):", fwglobals_text)
        self.assertIn("vrf = fwglobals.g.vrf_api.advertisement()", fwstats_text)
        self.assertIn('isinstance(vrf.get("vrf"), dict)', fwstats_text)
        self.assertIn("info['vrf'] = vrf[\"vrf\"]", fwstats_text)
        self.assertNotIn("info['vrf'] = vrf\n", fwstats_text)


if __name__ == "__main__":
    unittest.main()
