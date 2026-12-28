"""Tests for the application diversion request API and agent wiring."""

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
        sys.modules.pop("appdiversion.api", None)
        return importlib.import_module("appdiversion.api")


class FakeDb(dict):
    def __init__(self, path, table_name=None):
        super().__init__()
        self.path = path
        self.table_name = table_name
        self.commits = 0

    def commit(self):
        self.commits += 1


class TestAppdiversionApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api_module = load_api()

    def setUp(self):
        self.store = self.api_module.MemoryStore()
        self.backend = self.api_module.NullBackend()
        self.api = self.api_module.FWAPPDIVERSION_API(
            store=self.store, backend=self.backend
        )

    @staticmethod
    def policy():
        return {
            "id": "safe-id",
            "revision": 1,
            "subject": {"kind": "app", "identifier": "com.example.safe"},
            "match": {
                "protocol": "udp",
                "ports": {"from": 53, "to": 53},
                "source": "198.51.100.0/24",
            },
            "egress": {"kind": "interface", "devId": "WAN-1"},
        }

    def request(self, name, params):
        return self.api.call({"message": name, "params": params})

    def replace_params(self, generation=1):
        return {"contract": 1, "generation": generation, "policies": [self.policy()]}

    def test_transport_replace_read_and_unknown_request(self):
        result = self.request("app-diversion.replace", self.replace_params())
        self.assertEqual(result["ok"], 1)
        self.assertEqual(result["message"]["ok"], True)
        self.assertEqual(result["message"]["actual"], None)
        read = self.request("app-diversion.read", {"contract": 1, "generation": 4})
        self.assertEqual(read["ok"], 1)
        self.assertEqual(read["message"]["actual"], {
            "contract": 1,
            "generation": 1,
            "policies": [self.policy()],
        })
        with self.assertRaisesRegex(Exception, "FWAPPDIVERSION_API.*unknown"):
            self.request("unknown", {})

    def test_read_reports_reboot_mismatch_and_backend_read_failure(self):
        replace = self.request("app-diversion.replace", self.replace_params())
        self.assertTrue(replace["message"]["ok"])

        reboot_backend = self.api_module.NullBackend()
        reboot_api = self.api_module.FWAPPDIVERSION_API(
            store=self.store, backend=reboot_backend
        )
        read = reboot_api.call({
            "message": "app-diversion.read",
            "params": {"contract": 1, "generation": 4},
        })
        self.assertTrue(read["message"]["ok"])
        self.assertEqual(read["message"]["actual"], {
            "contract": 1,
            "generation": 1,
            "policies": [],
        })

        reboot_backend.read_back = Mock(side_effect=RuntimeError("read failed"))
        failed = reboot_api.call({
            "message": "app-diversion.read",
            "params": {"contract": 1, "generation": 5},
        })
        self.assertFalse(failed["message"]["ok"])
        self.assertEqual(failed["message"]["generation"], 5)
        self.assertEqual(failed["message"]["errorCode"], "MISMATCH")
        self.assertIsNone(failed["message"]["actual"])

    def test_advertisement_yaml_linux_component_and_fallback(self):
        with TemporaryDirectory() as directory:
            versions_file = Path(directory) / "versions.yaml"
            linux_yaml = "linux-component"
            fallback_yaml = "linux-fallback"
            versions_file.write_text(linux_yaml, encoding="utf-8")
            api = self.api_module.FWAPPDIVERSION_API(
                store=self.store, versions_file=str(versions_file)
            )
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
                raise ValueError("invalid test YAML")

            yaml.safe_load = safe_load
            with patch.dict(sys.modules, {"yaml": yaml}):
                self.assertEqual(api.advertisement()["appDiversion"], {
                    "contract": 1,
                    "agentBuild": "agent-1",
                    "linuxBuild": "linux-1",
                    "vppBuild": "vpp-1",
                    "identityKinds": ["app"],
                })
            versions_file.write_text(fallback_yaml, encoding="utf-8")
            fwutils = ModuleType("fwutils")
            fwutils.get_linux_distro = lambda: ("13", "trixie")
            with patch.dict(sys.modules, {"yaml": yaml, "fwutils": fwutils}):
                self.assertEqual(api.advertisement()["appDiversion"]["linuxBuild"], "13-trixie")
            fwutils.get_linux_distro = lambda: ("", "trixie")
            with patch.dict(sys.modules, {"yaml": yaml, "fwutils": fwutils}):
                self.assertIsNone(api.advertisement())

    def test_advertisement_malformed_yaml_returns_none(self):
        with TemporaryDirectory() as directory:
            versions_file = Path(directory) / "versions.yaml"
            versions_file.write_text("invalid", encoding="utf-8")
            api = self.api_module.FWAPPDIVERSION_API(
                store=self.store, versions_file=str(versions_file)
            )
            yaml = ModuleType("yaml")
            yaml.safe_load = lambda stream: (_ for _ in ()).throw(ValueError("malformed"))
            with patch.dict(sys.modules, {"yaml": yaml}):
                self.assertIsNone(api.advertisement())

    def test_sqlite_store_round_trip_and_initialization_failure(self):
        store = self.api_module.AppDiversionSqliteStore("state.sqlite", db_cls=FakeDb)
        self.assertIsNone(store.load())
        state = {"generation": 2, "policies": [self.policy()]}
        store.save(state)
        self.assertEqual(store.load(), state)
        self.assertEqual(store._db.table_name, "appdiversion")
        self.assertEqual(store._db.commits, 1)

        fwglobals = ModuleType("fwglobals")
        fwglobals.g = SimpleNamespace(DATA_PATH="/tmp/agent", VERSIONS_FILE="versions.yml")
        with patch.dict(sys.modules, {"fwglobals": fwglobals}), patch.object(
            self.api_module, "AppDiversionSqliteStore", side_effect=RuntimeError("db unavailable")
        ):
            api = self.api_module.FWAPPDIVERSION_API()
            api.initialize()
            self.assertIsInstance(api.store, self.api_module.UnavailableStore)
            self.assertTrue(api.initialized)
            api.finalize()
            self.assertFalse(api.initialized)

    def test_failure_warning_does_not_log_request_payload(self):
        sensitive = "private-subject-identifier"
        params = self.replace_params()
        params["policies"][0]["subject"]["identifier"] = sensitive
        params["policies"][0]["match"]["destination"] = "192.0.2.1/24"
        result = self.request("app-diversion.replace", params)
        self.assertEqual(result["message"]["errorCode"], "INVALID_CONFIG")
        warning = " ".join(str(call) for call in self.api.log.warning.call_args_list)
        self.assertIn("INVALID_CONFIG", warning)
        self.assertNotIn(sensitive, warning)

    def test_static_agent_wiring_and_single_level_advertisement(self):
        fwglobals_text = (ROOT / "fwglobals.py").read_text(encoding="utf-8")
        fwstats_text = (ROOT / "fwstats.py").read_text(encoding="utf-8")
        ast.parse(fwglobals_text)
        ast.parse(fwstats_text)
        self.assertIn("from appdiversion.api import FWAPPDIVERSION_API", fwglobals_text)
        self.assertIn("'app-diversion.replace':", fwglobals_text)
        self.assertIn("'app-diversion.read':", fwglobals_text)
        self.assertIn("self.appdiversion_api = FWAPPDIVERSION_API()", fwglobals_text)
        self.assertIn("def _call_appdiversion_api(self, request):", fwglobals_text)
        self.assertIn("appdiversion = fwglobals.g.appdiversion_api.advertisement()", fwstats_text)
        self.assertIn('isinstance(appdiversion.get("appDiversion"), dict)', fwstats_text)
        self.assertIn("info['appDiversion'] = appdiversion[\"appDiversion\"]", fwstats_text)
        self.assertNotIn("info['appDiversion'] = appdiversion\n", fwstats_text)


if __name__ == "__main__":
    unittest.main()
