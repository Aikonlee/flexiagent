import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from netflow import handler, wiring
from netflow.api import FWNETFLOW_API
from netflow.store import MemoryStore
from netflow.vpp_backend import VppFlowprobeBackend


class _RouterConfig:
    def __init__(self, interfaces):
        self.interfaces = interfaces

    def get_interfaces(self, type=None):
        if isinstance(self.interfaces, Exception):
            raise self.interfaces
        return self.interfaces


class _Client:
    def __init__(self):
        self.calls = []

    def call(self, name, **kwargs):
        self.calls.append((name, kwargs))
        return {"retval": 0}


class NetflowWiringTests(unittest.TestCase):
    @staticmethod
    def _new_api(**kwargs):
        fwobject = FWNETFLOW_API.__bases__[0]
        with patch.object(
            fwobject,
            "__init__",
            lambda instance: setattr(instance, "log", Mock()),
        ):
            return FWNETFLOW_API(**kwargs)

    def _resolve(self, wan_interfaces, linux_interfaces=None, *, vpp_names=None, indexes=None):
        linux_interfaces = linux_interfaces or {}
        vpp_names = vpp_names or {}
        indexes = indexes or {}
        fwglobals_stub = SimpleNamespace(
            g=SimpleNamespace(router_cfg=_RouterConfig(wan_interfaces))
        )
        fwutils_stub = SimpleNamespace(
            get_linux_interfaces=lambda cached=False: linux_interfaces,
            dev_id_to_vpp_if_name=lambda dev_id: vpp_names.get(dev_id, "vpp-" + dev_id),
            vpp_if_name_to_sw_if_index=lambda name: indexes.get(name, 1),
        )
        with patch.dict(
            sys.modules,
            {"fwglobals": fwglobals_stub, "fwutils": fwutils_stub},
        ):
            return wiring.resolve_wan_endpoint()

    def test_resolves_first_usable_and_skips_empty_or_invalid_addresses(self):
        result = self._resolve(
            [
                {"dev_id": "wan-empty", "addr": ""},
                {"dev_id": "wan-invalid", "addr": "300.1.1.1/24"},
                {"dev_id": "wan-good", "addr": "192.0.2.10/24"},
                {"dev_id": "wan-later", "addr": "192.0.2.11/24"},
            ],
            indexes={"vpp-wan-good": 4},
        )
        self.assertEqual(result, ("192.0.2.10", 4))

    def test_resolves_empty_address_from_linux_interface(self):
        result = self._resolve(
            [{"dev_id": "wan0", "addr": ""}],
            {"wan0": {"devId": "wan0", "IPv4": "198.51.100.8/24"}},
            indexes={"vpp-wan0": 7},
        )
        self.assertEqual(result, ("198.51.100.8", 7))

    def test_returns_none_for_unusable_resolution_cases(self):
        self.assertIsNone(self._resolve([]))
        self.assertIsNone(
            self._resolve(
                [{"dev_id": "wan0", "addr": "192.0.2.1"}],
                vpp_names={"wan0": None},
            )
        )
        self.assertIsNone(
            self._resolve(
                [{"dev_id": "wan0", "addr": "192.0.2.1"}],
                indexes={"vpp-wan0": None},
            )
        )
        fwglobals_stub = SimpleNamespace(
            g=SimpleNamespace(router_cfg=_RouterConfig(RuntimeError("bad cfg")))
        )
        fwutils_stub = SimpleNamespace()
        with patch.dict(
            sys.modules,
            {"fwglobals": fwglobals_stub, "fwutils": fwutils_stub},
        ):
            self.assertIsNone(wiring.resolve_wan_endpoint())

    def test_build_vpp_exporter_injects_backend(self):
        client = _Client()
        calls = []

        class Exporter:
            def __init__(self, **kwargs):
                calls.append(kwargs)

        result = wiring.build_vpp_exporter(client, "192.0.2.1", 3, Exporter)
        self.assertIsInstance(result, Exporter)
        self.assertIsInstance(calls[0]["backend"], VppFlowprobeBackend)

    @staticmethod
    def _enabled_payload(revision=1):
        deadline = (datetime.now(timezone.utc) + timedelta(seconds=60))
        return {
            "contract": 1,
            "revision": revision,
            "enabled": True,
            "collectorIp": "192.0.2.50",
            "collectorPort": 4739,
            "version": 10,
            "leaseUntil": deadline.isoformat(timespec="milliseconds").replace(
                "+00:00", "Z"
            ),
        }

    @staticmethod
    def _disabled_payload(revision):
        return {
            "contract": 1,
            "revision": revision,
            "enabled": False,
            "collectorIp": None,
            "collectorPort": None,
            "version": None,
            "leaseUntil": None,
        }

    def test_api_configures_and_reads_with_vpp_backend(self):
        client = _Client()
        api = self._new_api(
            store=MemoryStore(),
            endpoint_resolver=lambda: ("192.0.2.1", 5),
            vpp_client_provider=lambda: client,
        )
        reply = api._configure(self._enabled_payload())
        self.assertTrue(reply["message"]["ok"])
        self.assertTrue(api._read({"contract": 1, "revision": 1})["message"]["actual"]["enabled"])
        self.assertEqual(
            [call[0] for call in client.calls],
            [
                "ipfix_exporter_create_delete",
                "flowprobe_set_params",
                "flowprobe_interface_add_del",
            ],
        )

    def test_api_failure_does_not_persist_and_disable_skips_resolution(self):
        store = MemoryStore()
        client = _Client()

        def fail_resolution():
            raise RuntimeError("no WAN")

        api = self._new_api(
            store=store,
            endpoint_resolver=fail_resolution,
            vpp_client_provider=lambda: client,
        )
        failed = api._configure(self._enabled_payload())
        self.assertEqual(failed["ok"], 1)
        self.assertFalse(failed["message"]["ok"])
        self.assertEqual(failed["message"]["errorCode"], "APPLY_FAILED")
        self.assertIsNone(store.load())
        self.assertEqual(client.calls, [])

        self.assertTrue(api._configure(self._disabled_payload(1))["message"]["ok"])
        self.assertIsNotNone(store.load())
        api._endpoint_resolver = lambda: self.fail("disable attempted resolution")
        disabled = api._configure(self._disabled_payload(2))
        self.assertTrue(disabled["message"]["ok"])

    def test_advertisement_only_reports_ipfix_and_versions_are_validated(self):
        api = self._new_api(versions_file="versions.yaml")
        yaml = ModuleType("yaml")
        yaml.safe_load = lambda stream: {
            "components": {
                "agent": {"version": "agent-1"},
                "vpp": {"version": "vpp-1"},
            }
        }
        with patch.dict(sys.modules, {"yaml": yaml}), patch(
            "builtins.open", unittest.mock.mock_open()
        ):
            self.assertEqual(api.advertisement()["netflow"]["versions"], [10])
        self.assertEqual(
            handler.advertisement("agent-1", "vpp-1", versions=(10,)),
            {
                "netflow": {
                    "contract": 1,
                    "versions": [10],
                    "agentBuild": "agent-1",
                    "vppBuild": "vpp-1",
                }
            },
        )
        for versions in ((), (5, 5), (11,), (True,), "10"):
            with self.subTest(versions=versions):
                with self.assertRaises(ValueError):
                    handler.advertisement("agent-1", "vpp-1", versions=versions)


if __name__ == "__main__":
    unittest.main()
