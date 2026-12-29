import socket
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from netflow.vpp_backend import VppFlowprobeBackend


class FakeClient:
    def __init__(self, replies=None):
        self.calls = []
        self.replies = list(replies or [])

    def call(self, name, **kwargs):
        self.calls.append((name, kwargs))
        if self.replies:
            reply = self.replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        return {"retval": 0}


class VppFlowprobeBackendTests(unittest.TestCase):
    def make_backend(self, client=None, **kwargs):
        client = client or FakeClient()
        defaults = {
            "client": client,
            "src_address": "192.0.2.10",
            "sw_if_index": 7,
        }
        defaults.update(kwargs)
        return VppFlowprobeBackend(**defaults), client

    def assert_exporter_disabled(self, calls, index=-1):
        zero = {"af": 0, "un": {"ip4": bytes(4)}}
        expected = dict(calls[0][1], collector_address=zero, src_address=zero)
        self.assertEqual(calls[index], ("set_ipfix_exporter", expected))

    def test_path_mtu_boundaries(self):
        for mtu in (68, 1450):
            backend, client = self.make_backend(path_mtu=mtu)
            backend.start("198.51.100.20", 4739, 10)
            self.assertEqual(client.calls[0][1]["path_mtu"], mtu)

    def test_constructor_validation_makes_no_calls(self):
        invalid_configs = [
            {"src_address": "192.000.2.1"},
            {"src_address": "224.0.0.1"},
            {"src_address": "0.1.2.3"},
            {"sw_if_index": 0},
            {"sw_if_index": True},
            {"template_interval": 0},
            {"template_interval": 601},
            {"template_interval": True},
            {"path_mtu": 67},
            {"path_mtu": 1451},
            {"active_timer": 0},
            {"active_timer": 86401},
            {"passive_timer": 0},
            {"passive_timer": 86401},
            {"active_timer": 61, "passive_timer": 60},
        ]
        for config in invalid_configs:
            with self.subTest(config=config):
                client = FakeClient()
                with self.assertRaises(ValueError):
                    self.make_backend(client=client, **config)
                self.assertEqual(client.calls, [])

    def test_start_issues_expected_calls(self):
        backend, client = self.make_backend()
        backend.start("198.51.100.20", 4739, 10)
        addr = {"af": 0, "un": {"ip4": socket.inet_pton(socket.AF_INET, "198.51.100.20")}}
        src = {"af": 0, "un": {"ip4": socket.inet_pton(socket.AF_INET, "192.0.2.10")}}
        self.assertEqual(
            client.calls,
            [
                (
                    "set_ipfix_exporter",
                    {
                        "collector_address": addr,
                        "collector_port": 4739,
                        "src_address": src,
                        "vrf_id": 0,
                        "path_mtu": 1450,
                        "template_interval": 30,
                        "udp_checksum": True,
                    },
                ),
                (
                    "flowprobe_set_params",
                    {"record_flags": 6, "active_timer": 15, "passive_timer": 60},
                ),
                (
                    "flowprobe_interface_add_del",
                    {
                        "is_add": True,
                        "which": 0,
                        "direction": 2,
                        "sw_if_index": 7,
                    },
                ),
            ],
        )
        self.assertTrue(backend.configured())
        self.assertEqual(backend.collector(), ("198.51.100.20", 4739))

    def test_unsupported_version_and_invalid_collector_make_no_calls(self):
        for version in (5, 9):
            backend, client = self.make_backend()
            with self.assertRaisesRegex(ValueError, "version 10"):
                backend.start("198.51.100.20", 4739, version)
            self.assertEqual(client.calls, [])
        for ip, port in (("0.0.0.0", 4739), ("224.0.0.1", 4739), ("198.51.100.20", 0),
                         ("198.51.100.20", 65536), ("198.51.100.20", True)):
            backend, client = self.make_backend()
            with self.subTest(ip=ip, port=port):
                with self.assertRaises(ValueError):
                    backend.start(ip, port, 10)
                self.assertEqual(client.calls, [])

    def test_failures_roll_back_and_leave_unconfigured(self):
        for replies, expected_names in (
            ([{"retval": 0}, {"retval": -1}], [
                "set_ipfix_exporter", "flowprobe_set_params",
                "set_ipfix_exporter",
            ]),
            ([{"retval": 0}, {"retval": 0}, {"retval": -1}], [
                "set_ipfix_exporter", "flowprobe_set_params",
                "flowprobe_interface_add_del", "flowprobe_interface_add_del",
                "set_ipfix_exporter",
            ]),
        ):
            backend, client = self.make_backend(FakeClient(replies))
            with self.assertRaisesRegex(RuntimeError, "VPP flowprobe start failed"):
                backend.start("198.51.100.20", 4739, 10)
            self.assertEqual([name for name, _ in client.calls], expected_names)
            self.assert_exporter_disabled(client.calls)
            if "flowprobe_interface_add_del" in expected_names:
                self.assertEqual(client.calls[-2][1], dict(client.calls[2][1], is_add=False))
            self.assertFalse(backend.configured())
            self.assertIsNone(backend.collector())

    def test_none_and_nonzero_replies_fail_but_zero_succeeds(self):
        for reply in (None, {}, {"retval": 1}):
            backend, client = self.make_backend(FakeClient([reply]))
            with self.assertRaises(RuntimeError):
                backend.start("198.51.100.20", 4739, 10)
            self.assertFalse(backend.configured())
            self.assertEqual(len(client.calls), 1)
        backend, client = self.make_backend(FakeClient([{"retval": 0}] * 3))
        backend.start("198.51.100.20", 4739, 10)
        self.assertTrue(backend.configured())
        self.assertEqual(len(client.calls), 3)

    def test_object_replies_for_start_stop_and_failed_restart(self):
        class Reply:
            def __init__(self, retval):
                self.retval = retval

        backend, client = self.make_backend(FakeClient([Reply(0)] * 5 + [Reply(-7)]))
        backend.start("198.51.100.20", 4739, 10)
        self.assertTrue(backend.configured())
        backend.stop()
        self.assertFalse(backend.configured())
        self.assert_exporter_disabled(client.calls)

        with self.assertRaisesRegex(RuntimeError, "retval -7"):
            backend.start("198.51.100.20", 4739, 10)
        self.assertFalse(backend.configured())
        self.assertIsNone(backend.collector())

    def test_stop_is_idempotent_and_clears_state(self):
        backend, client = self.make_backend()
        self.assertFalse(backend.configured())
        self.assertIsNone(backend.collector())
        backend.stop()
        self.assertEqual(client.calls, [])
        backend.start("198.51.100.20", 4739, 10)
        backend.stop()
        self.assertEqual(
            [name for name, _ in client.calls[-2:]],
            ["flowprobe_interface_add_del", "set_ipfix_exporter"],
        )
        self.assertFalse(client.calls[-2][1]["is_add"])
        self.assert_exporter_disabled(client.calls)
        self.assertFalse(backend.configured())
        self.assertIsNone(backend.collector())
        count = len(client.calls)
        backend.stop()
        self.assertEqual(len(client.calls), count)

    def test_start_reconfigures_by_stopping_first(self):
        backend, client = self.make_backend()
        backend.start("198.51.100.20", 4739, 10)
        backend.start("203.0.113.8", 4740, 10)
        names = [name for name, _ in client.calls]
        self.assertEqual(
            names,
            [
                "set_ipfix_exporter",
                "flowprobe_set_params",
                "flowprobe_interface_add_del",
                "flowprobe_interface_add_del",
                "set_ipfix_exporter",
                "set_ipfix_exporter",
                "flowprobe_set_params",
                "flowprobe_interface_add_del",
            ],
        )
        self.assertFalse(client.calls[3][1]["is_add"])
        self.assert_exporter_disabled(client.calls, 4)
        self.assertEqual(backend.collector(), ("203.0.113.8", 4740))


if __name__ == "__main__":
    unittest.main()
