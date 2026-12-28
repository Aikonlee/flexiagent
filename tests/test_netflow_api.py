import ast
from datetime import datetime, timedelta, timezone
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
    fwglobals = ModuleType("fwglobals")
    fwglobals.g_initialized = False
    fwglobals.log = Mock()
    fwglobals.g = SimpleNamespace(DATA_PATH="/tmp/flexiagent", VERSIONS_FILE=None)
    with patch.dict(sys.modules, {"fwobject": fwobject, "fwglobals": fwglobals}):
        sys.modules.pop("netflow.api", None)
        return importlib.import_module("netflow.api")


class FakeDb(dict):
    def __init__(self, path, table_name=None):
        super().__init__()
        self.path = path
        self.table_name = table_name
        self.commits = 0

    def commit(self):
        self.commits += 1


class TestNetflowApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api_module = load_api()

    def setUp(self):
        self.store = self.api_module.MemoryStore()
        self.exporter = self.api_module.LeaseExporter(watchdog_interval=0.01)
        self.api = self.api_module.FWNETFLOW_API(store=self.store, exporter=self.exporter)

    def tearDown(self):
        self.exporter.stop()

    @staticmethod
    def configure(revision=1, **overrides):
        now = datetime.now(timezone.utc)
        payload = {
            "contract": 1,
            "revision": revision,
            "enabled": True,
            "collectorIp": "192.0.2.10",
            "collectorPort": 2055,
            "version": 9,
            "leaseUntil": (now + timedelta(seconds=30)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }
        payload.update(overrides)
        return payload

    def configure_request(self, payload):
        return self.api.call({"message": "netflow.configure", "params": payload})

    def test_configure_then_read_active_exporter(self):
        result = self.configure_request(self.configure())
        self.assertEqual(result["ok"], 1)
        self.assertTrue(result["message"]["ok"])
        read = self.api.call({
            "message": "netflow.read",
            "params": {"contract": 1, "revision": 1},
        })
        self.assertEqual(read["ok"], 1)
        self.assertTrue(read["message"]["ok"])
        self.assertEqual(read["message"]["actual"]["revision"], 1)
        self.assertTrue(read["message"]["actual"]["enabled"])

    def test_uninitialized_api_reuses_memory_store(self):
        api = self.api_module.FWNETFLOW_API(exporter=self.exporter)
        configured = api.call({
            "message": "netflow.configure",
            "params": self.configure(),
        })
        self.assertTrue(configured["message"]["ok"])
        read = api.call({
            "message": "netflow.read",
            "params": {"contract": 1, "revision": 1},
        })
        self.assertEqual(read["message"]["actual"]["revision"], 1)

    def test_configure_contract_failures_are_transport_successes(self):
        self.configure_request(self.configure())
        cases = (
            (self.configure(revision=0), "INVALID_CONFIG"),
            (self.configure(revision=1, collectorIp="192.0.2.11"), "INVALID_CONFIG"),
            (self.configure(revision=2, leaseUntil="2000-01-01T00:00:00.000Z"), "INVALID_CONFIG"),
            (self.configure(revision=2, contract=2), "UNSUPPORTED"),
        )
        for payload, error_code in cases:
            with self.subTest(error_code=error_code, revision=payload["revision"]):
                result = self.configure_request(payload)
                self.assertEqual(result["ok"], 1)
                self.assertFalse(result["message"]["ok"])
                self.assertEqual(result["message"]["errorCode"], error_code)

    def test_read_bad_contract_or_revision_is_unsupported(self):
        for params in (
            {"contract": 2, "revision": 1},
            {"contract": 1, "revision": 0},
            {"contract": 1, "revision": True},
        ):
            with self.subTest(params=params):
                result = self.api.call({"message": "netflow.read", "params": params})
                self.assertEqual(result["ok"], 1)
                self.assertFalse(result["message"]["ok"])
                self.assertEqual(result["message"]["errorCode"], "UNSUPPORTED")

    def test_read_echoes_requested_revision_but_actual_has_stored_revision(self):
        self.configure_request(self.configure(revision=4))
        result = self.api.call({
            "message": "netflow.read",
            "params": {"contract": 1, "revision": 8},
        })
        self.assertEqual(result["message"]["revision"], 8)
        self.assertEqual(result["message"]["actual"]["revision"], 4)

    def test_unknown_message_raises(self):
        with self.assertRaisesRegex(Exception, 'FWNETFLOW_API: "unknown" request is not supported'):
            self.api.call({"message": "unknown"})

    def test_advertisement_and_invalid_versions_files(self):
        yaml = ModuleType("yaml")

        def safe_load(stream):
            source = stream.read()
            if source != (
                "components:\n  agent:\n    version: 6.6.7\n"
                "  vpp:\n    version: 26.02-rc0\n"
            ):
                raise ValueError("invalid test yaml")
            return {
                "components": {
                    "agent": {"version": "6.6.7"},
                    "vpp": {"version": "26.02-rc0"},
                }
            }

        yaml.safe_load = safe_load
        with TemporaryDirectory() as directory:
            path = Path(directory) / "versions.yaml"
            path.write_text(
                "components:\n  agent:\n    version: 6.6.7\n  vpp:\n    version: 26.02-rc0\n",
                encoding="utf-8",
            )
            api = self.api_module.FWNETFLOW_API(store=self.store, versions_file=str(path))
            with patch.dict(sys.modules, {"yaml": yaml}):
                self.assertEqual(api.advertisement(), {
                    "netflow": {
                        "contract": 1,
                        "versions": [10],
                        "agentBuild": "6.6.7",
                        "vppBuild": "26.02-rc0",
                    }
                })
                path.write_text("components: [", encoding="utf-8")
                self.assertIsNone(api.advertisement())
                self.assertIsNone(self.api_module.FWNETFLOW_API(
                    store=self.store, versions_file=str(path) + ".missing"
                ).advertisement())

    def test_store_round_trip_empty_and_unavailable(self):
        store = self.api_module.NetflowSqliteStore("state.sqlite", db_cls=FakeDb)
        self.assertIsNone(store.load())
        state = {"revision": 3, "body": {"enabled": False}}
        store.save(state)
        self.assertEqual(store.load(), state)
        self.assertEqual(store._db.table_name, "netflow")
        self.assertEqual(store._db.commits, 1)
        unavailable = self.api_module.UnavailableStore()
        self.assertIsNone(unavailable.load())
        with self.assertRaisesRegex(RuntimeError, "netflow store unavailable"):
            unavailable.save(state)

    def test_static_agent_wiring(self):
        fwglobals_text = (ROOT / "fwglobals.py").read_text(encoding="utf-8")
        fwstats_text = (ROOT / "fwstats.py").read_text(encoding="utf-8")
        ast.parse(fwglobals_text)
        ast.parse(fwstats_text)
        self.assertIn("'netflow.configure':", fwglobals_text)
        self.assertIn("'netflow.read':", fwglobals_text)
        self.assertIn("self.netflow_api      = FWNETFLOW_API()", fwglobals_text)
        self.assertIn("def _call_netflow_api(self, request):", fwglobals_text)
        self.assertIn("netflow = fwglobals.g.netflow_api.advertisement()", fwstats_text)
        self.assertIn('if isinstance(netflow, dict) and isinstance(netflow.get("netflow"), dict):', fwstats_text)
        self.assertIn("""info['netflow'] = netflow["netflow"]""", fwstats_text)
        self.assertNotIn("info['netflow'] = netflow\n", fwstats_text)


if __name__ == "__main__":
    unittest.main()

