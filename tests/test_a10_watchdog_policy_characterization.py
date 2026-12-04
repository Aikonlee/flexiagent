"""Regression coverage for the forward-first management watchdog policy."""
import ast
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call


def load_watchdog():
    path = Path(__file__).resolve().parents[1] / "fwwatchdog.py"
    tree = ast.parse(path.read_text(), filename=str(path))
    watchdog = next(node for node in tree.body
                    if isinstance(node, ast.ClassDef) and node.name == "FwWatchdogConnection")
    return compile(ast.Module(body=[watchdog], type_ignores=[]), str(path), "exec")


class Harness:
    def __init__(self, failures=0, idle=True):
        self.clock = Mock(return_value=1000.0)
        self.db = Mock()
        self.db.fetch.return_value = failures
        self.netplan = Mock()
        self.fwutils = Mock()
        self.router_api = Mock()
        self.router_api.state_is_starting_stopping.return_value = False
        self.router_api.state_is_started.return_value = True
        self.wan_monitor = Mock()
        self.recovery = Mock()
        self.recovery.is_idle.return_value = idle
        self.log = Mock()

        class FwObject:
            def __init__(obj):
                obj.log = self.log

        namespace = {
            "FwObject": FwObject,
            "fwglobals": SimpleNamespace(g=SimpleNamespace(
                db=self.db, router_api=self.router_api, wan_monitor=self.wan_monitor)),
            "fwrecover_connection": SimpleNamespace(FwRecoverConnection=lambda: self.recovery),
            "fwnetplan": self.netplan,
            "fwutils": self.fwutils,
            "time": SimpleNamespace(monotonic=self.clock),
        }
        exec(load_watchdog(), namespace)
        self.watchdog = namespace["FwWatchdogConnection"]()

    def update(self, connected):
        self.watchdog.update_connection_status(connected)


class TestForwardFirst(unittest.TestCase):
    failures_key = "watchdog/connection/reconnect_failures"

    def setUp(self):
        self.harnesses = []

    def harness(self, **kwargs):
        harness = Harness(**kwargs)
        self.harnesses.append(harness)
        return harness

    def tearDown(self):
        for harness in self.harnesses:
            harness.recovery.start.assert_not_called()
            harness.fwutils.fwdump.assert_not_called()
            self.assertEqual(harness.wan_monitor.mock_calls, [])

    def test_transient_outage_and_reconnect(self):
        harness = self.harness()
        harness.update(False)
        self.assertEqual(harness.watchdog.reconnect_failures, 1)
        harness.log.warning.assert_not_called()
        harness.router_api.state_is_started.assert_not_called()
        harness.recovery.update_connection_status.assert_not_called()
        harness.netplan.generate_recovery_netplan.assert_not_called()

        harness.update(True)
        self.assertEqual(harness.watchdog.reconnect_failures, 0)
        self.assertEqual(harness.db.put.call_args_list,
                         [call(self.failures_key, 1), call(self.failures_key, 0)])
        harness.netplan.generate_recovery_netplan.assert_called_once_with()
        harness.recovery.update_connection_status.assert_not_called()

    def test_sustained_outage_caps_count_and_rate_limits_warnings(self):
        harness = self.harness()
        cap = harness.watchdog._MAX_FAILURES
        for _ in range(cap + 10):
            harness.update(False)
        self.assertEqual(harness.watchdog.reconnect_failures, cap)
        self.assertEqual(harness.db.put.call_args_list,
                         [call(self.failures_key, count) for count in range(1, cap + 1)])
        harness.log.warning.assert_called_once_with(
            f"event=management_disconnect policy=forward_first consecutive_failures=2 counter_cap={cap} "
            "router_started=true wan_reachable=unknown diagnosis=incomplete"
        )
        harness.router_api.state_is_started.assert_called_once_with()

        harness.clock.return_value += harness.watchdog._WARNING_INTERVAL - 1
        harness.update(False)
        self.assertEqual(harness.log.warning.call_count, 1)
        harness.router_api.state_is_started.assert_called_once_with()
        harness.router_api.state_is_started.return_value = False
        harness.clock.return_value += 1
        harness.update(False)
        self.assertEqual(harness.log.warning.call_count, 2)
        self.assertIn("router_started=false", harness.log.warning.call_args.args[0])
        self.assertEqual(harness.db.put.call_count, cap)
        harness.recovery.update_connection_status.assert_not_called()
        harness.netplan.generate_recovery_netplan.assert_not_called()

    def test_disconnect_while_router_starting_or_stopping_is_ignored(self):
        harness = self.harness(failures=1, idle=False)
        harness.router_api.state_is_starting_stopping.return_value = True
        harness.update(False)
        self.assertEqual(harness.watchdog.reconnect_failures, 1)
        harness.db.put.assert_not_called()
        harness.log.warning.assert_not_called()
        harness.recovery.update_connection_status.assert_not_called()
        harness.netplan.generate_recovery_netplan.assert_not_called()

    def test_preexisting_recovery_receives_only_reconnect_success(self):
        harness = self.harness(failures=7, idle=False)
        for _ in range(10):
            harness.update(False)
        self.assertEqual(harness.watchdog.reconnect_failures, 17)
        harness.recovery.is_idle.assert_not_called()
        harness.recovery.update_connection_status.assert_not_called()
        harness.netplan.generate_recovery_netplan.side_effect = RuntimeError("netplan failed")

        with self.assertRaisesRegex(RuntimeError, "netplan failed"):
            harness.update(True)
        harness.recovery.update_connection_status.assert_called_once_with(True)
        self.assertEqual(harness.watchdog.reconnect_failures, 0)
        harness.db.put.assert_called_with(self.failures_key, 0)

    def test_warning_cooldown_survives_quick_reconnect(self):
        harness = self.harness()
        for connected in (False, False, True, False, False):
            harness.update(connected)
        self.assertEqual(harness.watchdog.reconnect_failures, 2)
        self.assertEqual(harness.log.warning.call_count, 1)

    def test_legacy_counter_is_clamped_on_load(self):
        harness = self.harness(failures=1000000)
        harness.db.fetch.assert_called_once_with(self.failures_key, default_val=0)
        harness.update(False)
        self.assertEqual(harness.watchdog.reconnect_failures, harness.watchdog._MAX_FAILURES)
        harness.db.put.assert_not_called()
        harness.update(True)
        harness.db.put.assert_called_once_with(self.failures_key, 0)

    def test_invalid_stored_counters_start_at_zero(self):
        for value in (None, -17, True, 2.5, "12", {"failure_count": 4}):
            with self.subTest(value=value):
                harness = self.harness(failures=value)
                self.assertEqual(harness.watchdog.reconnect_failures, 0)
                harness.db.put.assert_not_called()
                harness.update(False)
                self.assertEqual(harness.watchdog.reconnect_failures, 1)
                harness.db.put.assert_called_once_with(self.failures_key, 1)
                harness.log.warning.assert_not_called()

    def test_diagnostic_values_and_exceptions_are_redacted(self):
        secret = "token=private address=192.0.2.17"
        for state in (secret, RuntimeError(secret)):
            with self.subTest(state=type(state)):
                harness = self.harness(failures=1)
                harness.router_api.state_is_starting_stopping.side_effect = RuntimeError(secret)
                if isinstance(state, Exception):
                    harness.router_api.state_is_started.side_effect = state
                else:
                    harness.router_api.state_is_started.return_value = state
                harness.update(False)
                self.assertEqual(harness.log.mock_calls, [call.warning(
                    "event=management_disconnect policy=forward_first consecutive_failures=2 counter_cap=255 "
                    "router_started=unknown wan_reachable=unknown diagnosis=incomplete"
                )])
                harness.db.put.assert_called_once_with(self.failures_key, 2)
                harness.netplan.generate_recovery_netplan.assert_not_called()

    def test_logger_failure_preserves_cooldown_and_reconnect(self):
        harness = self.harness(failures=1)
        harness.log.warning.side_effect = RuntimeError("logger failed")
        harness.update(False)
        harness.update(False)
        harness.log.warning.assert_called_once()
        harness.update(True)
        self.assertEqual(harness.watchdog.reconnect_failures, 0)
        harness.netplan.generate_recovery_netplan.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
