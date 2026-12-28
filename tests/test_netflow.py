"""Tests for the NetFlow contract and lease exporter."""

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from netflow import advertisement, apply_configure, parse_advertisement, read_actual
from netflow.exporter import LeaseExporter, NullBackend


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


class MemoryStore:
    def __init__(self, value=None):
        self.value = value
        self.saves = []

    def load(self):
        return self.value

    def save(self, value):
        self.saves.append(value)
        self.value = value


class RecordingExporter:
    def __init__(self):
        self.starts = []
        self.stops = 0
        self.is_active = False
        self.deadline = None
        self.fail_start = False

    def start(self, ip, port, version, deadline):
        self.starts.append((ip, port, version, deadline))
        if self.fail_start:
            raise RuntimeError("start failed")
        self.is_active = True
        self.deadline = deadline

    def stop(self):
        self.stops += 1
        self.is_active = False

    def active(self):
        return self.is_active

    def lease_deadline(self):
        return self.deadline


def config(revision=1, **overrides):
    result = {
        "contract": 1,
        "revision": revision,
        "enabled": True,
        "collectorIp": "192.0.2.10",
        "collectorPort": 2055,
        "version": 9,
        "leaseUntil": (NOW + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
    }
    result.update(overrides)
    return result


class AdvertisementTests(unittest.TestCase):
    def test_advertisement_shape_and_parse(self):
        value = advertisement("agent-a", "vpp-b")
        self.assertEqual(value["netflow"], {
            "contract": 1,
            "versions": [5, 9, 10],
            "agentBuild": "agent-a",
            "vppBuild": "vpp-b",
        })
        self.assertEqual(parse_advertisement(value), value["netflow"])

    def test_advertisement_requires_builds(self):
        for agent, vpp in (("", "vpp"), ("agent", None)):
            with self.subTest(agent=agent, vpp=vpp):
                with self.assertRaises(ValueError):
                    advertisement(agent, vpp)

    def test_parse_rejects_bad_keys_contract_and_versions(self):
        good = advertisement("a", "v")
        self.assertIsNone(parse_advertisement({}))
        for change in (
            {"extra": True},
            {"contract": 2},
            {"versions": []},
            {"versions": [5, 5]},
            {"versions": [8]},
            {"versions": "5"},
            {"agentBuild": ""},
        ):
            candidate = {"netflow": dict(good["netflow"])}
            if "extra" in change:
                candidate["netflow"]["extra"] = True
            else:
                candidate["netflow"].update(change)
            self.assertIsNone(parse_advertisement(candidate))


class ConfigureTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.exporter = RecordingExporter()

    def test_enable_is_applied_and_persisted(self):
        payload = config()
        reply = apply_configure(payload, self.store, self.exporter, NOW)
        self.assertTrue(reply["ok"])
        self.assertEqual(self.exporter.starts[0][:3], ("192.0.2.10", 2055, 9))
        self.assertEqual(self.store.value, {
            "revision": 1,
            "body": {key: payload[key] for key in (
                "enabled", "collectorIp", "collectorPort", "version", "leaseUntil"
            )},
        })

    def test_disable_is_applied_and_persisted(self):
        payload = config(enabled=False, collectorIp=None, collectorPort=None, version=None, leaseUntil=None)
        reply = apply_configure(payload, self.store, self.exporter, NOW)
        self.assertTrue(reply["ok"])
        self.assertEqual(self.exporter.stops, 1)
        self.assertFalse(self.store.value["body"]["enabled"])

    def test_stale_revision_rejected(self):
        self.assertTrue(apply_configure(config(2), self.store, self.exporter, NOW)["ok"])
        reply = apply_configure(config(1), self.store, self.exporter, NOW)
        self.assertEqual(reply["errorCode"], "INVALID_CONFIG")
        self.assertEqual(len(self.store.saves), 1)

    def test_same_revision_changed_config_rejected(self):
        apply_configure(config(), self.store, self.exporter, NOW)
        reply = apply_configure(config(collectorPort=3000), self.store, self.exporter, NOW)
        self.assertEqual(reply["errorCode"], "INVALID_CONFIG")

    def test_identical_replay_and_later_lease_renewal(self):
        first = config()
        self.assertTrue(apply_configure(first, self.store, self.exporter, NOW)["ok"])
        self.assertTrue(apply_configure(first, self.store, self.exporter, NOW)["ok"])
        renewed = config(leaseUntil=(NOW + timedelta(seconds=90)).isoformat().replace("+00:00", "Z"))
        self.assertTrue(apply_configure(renewed, self.store, self.exporter, NOW)["ok"])
        self.assertEqual(len(self.store.saves), 3)

    def test_same_revision_disabled_replay_accepted(self):
        disabled = config(enabled=False, collectorIp=None, collectorPort=None, version=None, leaseUntil=None)
        self.assertTrue(apply_configure(disabled, self.store, self.exporter, NOW)["ok"])
        self.assertTrue(apply_configure(disabled, self.store, self.exporter, NOW)["ok"])

    def test_invalid_leases_rejected(self):
        for lease in (
            NOW.isoformat().replace("+00:00", "Z"),
            (NOW + timedelta(seconds=121)).isoformat().replace("+00:00", "Z"),
        ):
            self.assertEqual(
                apply_configure(config(leaseUntil=lease), self.store, self.exporter, NOW)["errorCode"],
                "INVALID_CONFIG",
            )
        self.assertEqual(self.store.saves, [])

    def test_invalid_ips_rejected(self):
        for ip in ("0.1.2.3", "127.0.0.1", "224.1.2.3", "2001:db8::1"):
            self.assertEqual(
                apply_configure(config(collectorIp=ip), self.store, self.exporter, NOW)["errorCode"],
                "INVALID_CONFIG",
            )

    def test_invalid_port_version_and_contract_codes(self):
        for port in (0, 65536, True):
            self.assertEqual(
                apply_configure(config(collectorPort=port), self.store, self.exporter, NOW)["errorCode"],
                "INVALID_CONFIG",
            )
        self.assertEqual(
            apply_configure(config(version=8), self.store, self.exporter, NOW)["errorCode"],
            "INVALID_CONFIG",
        )
        self.assertEqual(
            apply_configure(config(contract=2), self.store, self.exporter, NOW)["errorCode"],
            "UNSUPPORTED",
        )

    def test_exact_keys_and_disabled_destination(self):
        payload = config()
        payload["extra"] = 1
        self.assertEqual(apply_configure(payload, self.store, self.exporter, NOW)["errorCode"], "INVALID_CONFIG")
        payload = config()
        del payload["version"]
        self.assertEqual(apply_configure(payload, self.store, self.exporter, NOW)["errorCode"], "INVALID_CONFIG")
        payload = config(enabled=False, collectorIp="192.0.2.1", collectorPort=None, version=None, leaseUntil=None)
        self.assertEqual(apply_configure(payload, self.store, self.exporter, NOW)["errorCode"], "INVALID_CONFIG")
        self.assertEqual(self.store.saves, [])

    def test_bad_types_and_start_failure_do_not_persist(self):
        self.assertEqual(
            apply_configure(config(revision=True), self.store, self.exporter, NOW)["errorCode"],
            "INVALID_CONFIG",
        )
        self.exporter.fail_start = True
        self.assertEqual(
            apply_configure(config(), self.store, self.exporter, NOW)["errorCode"],
            "APPLY_FAILED",
        )
        self.assertEqual(self.store.saves, [])

    def test_save_failure_after_start_stops_exporter_and_preserves_state(self):
        persisted = {
            "revision": 1,
            "body": {
                "enabled": False,
                "collectorIp": None,
                "collectorPort": None,
                "version": None,
                "leaseUntil": None,
            },
        }

        class FailingStore(MemoryStore):
            def save(self, value):
                raise RuntimeError("save failed")

        store = FailingStore(persisted)
        reply = apply_configure(config(revision=2), store, self.exporter, NOW)

        self.assertEqual(reply["errorCode"], "APPLY_FAILED")
        self.assertEqual(self.exporter.stops, 1)
        self.assertFalse(self.exporter.is_active)
        self.assertEqual(store.value, persisted)


class ReadActualTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore()
        self.exporter = RecordingExporter()
        apply_configure(config(), self.store, self.exporter, NOW)

    def test_active_actual_and_disabled_after_stop(self):
        reply = read_actual(self.store, self.exporter, NOW)
        self.assertTrue(reply["actual"]["enabled"])
        self.assertTrue(reply["actual"]["leaseUntil"].endswith("Z"))
        self.exporter.stop()
        self.assertFalse(read_actual(self.store, self.exporter, NOW)["actual"]["enabled"])

    def test_expired_actual_and_fresh_handler_are_disabled(self):
        self.assertFalse(read_actual(self.store, self.exporter, NOW + timedelta(seconds=61))["actual"]["enabled"])
        reboot_exporter = RecordingExporter()
        self.assertFalse(read_actual(self.store, reboot_exporter, NOW)["actual"]["enabled"])

    def test_expiry_tick_and_backward_jump_make_actual_disabled(self):
        for jump in (timedelta(seconds=61), timedelta(seconds=-1)):
            wall = [NOW]
            mono = [0.0]
            live = LeaseExporter(
                backend=NullBackend(),
                clock=lambda: wall[0],
                monotonic=lambda: mono[0],
            )
            live.start("192.0.2.10", 2055, 9, NOW + timedelta(seconds=60))
            wall[0] += jump
            mono[0] += 1
            self.assertTrue(live.tick())
            self.assertFalse(read_actual(self.store, live, wall[0])["actual"]["enabled"])

    def test_read_without_state_reports_revision_zero(self):
        reply = read_actual(MemoryStore(), RecordingExporter(), NOW)
        self.assertEqual(reply["actual"]["revision"], 0)
        self.assertIsNone(reply["actual"]["leaseUntil"])


class LeaseExporterTests(unittest.TestCase):
    def setUp(self):
        self.wall = [NOW]
        self.mono = [10.0]
        self.backend = NullBackend()
        self.exporter = LeaseExporter(
            backend=self.backend,
            clock=lambda: self.wall[0],
            monotonic=lambda: self.mono[0],
            watchdog_interval=0.05,
        )

    def start(self):
        self.exporter.start("192.0.2.10", 2055, 9, NOW + timedelta(seconds=10))

    def test_expiry_stops_backend_once_and_new_instance_is_inactive(self):
        self.start()
        self.wall[0] += timedelta(seconds=10)
        self.mono[0] += 10
        self.assertTrue(self.exporter.tick())
        self.assertEqual(self.backend.calls.count(("stop",)), 1)
        self.exporter.stop()
        self.assertEqual(self.backend.calls.count(("stop",)), 1)
        fresh = LeaseExporter(backend=NullBackend(), clock=lambda: NOW)
        self.assertFalse(fresh.active())

    def test_stop_is_idempotent(self):
        self.start()
        self.exporter.stop()
        self.exporter.stop()
        self.assertEqual(self.backend.calls.count(("stop",)), 1)
        self.assertFalse(self.exporter.active())

    def test_backward_wall_clock_jump_stops_export(self):
        self.start()
        self.wall[0] -= timedelta(seconds=1)
        self.mono[0] += 1
        self.assertTrue(self.exporter.tick())
        self.assertFalse(self.exporter.active())
        self.assertEqual(self.backend.calls.count(("stop",)), 1)

    def test_forward_jump_past_deadline_stops_export(self):
        self.start()
        self.wall[0] += timedelta(seconds=20)
        self.mono[0] += 1
        self.assertTrue(self.exporter.tick())
        self.assertFalse(self.exporter.active())


if __name__ == "__main__":
    unittest.main()
