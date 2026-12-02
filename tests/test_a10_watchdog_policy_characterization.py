"""A10 (REVIEW ONLY): read-only characterization of fwwatchdog.FwWatchdogConnection.update_connection_status.

NOT a regression test for a fix: fwwatchdog.py is never modified. These tests pin the policy that is
shipped TODAY (unconditional `if not connected: return`, i.e. connection recovery is bypassed for every
management disconnect) so a future policy change shows up as an explicit, reviewed test change.

TestWithoutBypassWhatIf additionally evaluates, in memory only, what the *unmodified* upstream-style
logic would do if that bypass block were removed (AST transform of the extracted method; nothing is
written back).  It documents the transient-failure risk described in watchdog-review.md.

Run: /usr/bin/python3 -m unittest tests.test_a10_watchdog_policy_characterization   (from agent/)
"""
import ast
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

sys.path.insert(0, __import__("os").path.dirname(__file__))
import fw_ast_loader  # noqa: E402


def _is_unconditional_not_connected_return(node):
    return (isinstance(node, ast.If)
            and isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not)
            and isinstance(node.test.operand, ast.Name) and node.test.operand.id == "connected"
            and len(node.body) == 1 and isinstance(node.body[0], ast.Return)
            and node.body[0].value is None and not node.orelse)


def load_update_connection_status(remove_bypass=False):
    path = fw_ast_loader.src_dir() / "fwwatchdog.py"
    tree = ast.parse(path.read_text(), filename=str(path))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "FwWatchdogConnection")
    fn = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "update_connection_status")
    removed = [n for n in fn.body if _is_unconditional_not_connected_return(n)]
    if remove_bypass:
        fn.body = [n for n in fn.body if n not in removed]
    return fn, len(removed)


class Harness:
    def __init__(self, remove_bypass=False, starting_stopping=False, internet=None, idle=True, failures=0):
        fn, self.bypass_blocks_found = load_update_connection_status(remove_bypass)
        self.time = Mock(return_value=1000.0)
        self.db = Mock()
        self.wan_monitor = SimpleNamespace(check_internet=Mock(return_value=internet))
        self.netplan = SimpleNamespace(generate_recovery_netplan=Mock())
        self.fwutils = SimpleNamespace(fwdump=Mock())
        g = SimpleNamespace(
            router_api=SimpleNamespace(state_is_starting_stopping=lambda: starting_stopping),
            db=self.db, wan_monitor=self.wan_monitor)
        ns = {"fwglobals": SimpleNamespace(g=g), "fwnetplan": self.netplan, "fwutils": self.fwutils,
              "time": SimpleNamespace(time=self.time)}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), "fwwatchdog.py(extracted)", "exec"), ns)
        self.recovery = SimpleNamespace(is_idle=Mock(return_value=idle), start=Mock(),
                                        update_connection_status=Mock())
        self.obj = SimpleNamespace(recovery=self.recovery, reconnect_failures=failures)
        self.update = lambda connected: ns["update_connection_status"](self.obj, connected)


class TestCurrentPolicyCharacterization(unittest.TestCase):
    def test_exactly_one_unconditional_disconnect_bypass_exists_today(self):
        self.assertEqual(Harness().bypass_blocks_found, 1)

    def test_disconnect_while_router_starting_or_stopping_is_ignored(self):
        h = Harness(starting_stopping=True)
        h.update(False)
        self.assertEqual(h.obj.reconnect_failures, 0)
        h.db.put.assert_not_called()
        h.recovery.start.assert_not_called()

    def test_repeated_disconnects_never_count_or_start_recovery(self):
        for internet in (None, False, True):
            with self.subTest(wan_monitor_internet=internet):
                h = Harness(internet=internet)
                for _ in range(10):
                    h.update(False)
                self.assertEqual(h.obj.reconnect_failures, 0)       # failure counter never advances
                h.db.put.assert_not_called()                        # nothing persisted
                h.wan_monitor.check_internet.assert_not_called()    # WAN monitor never consulted
                self.fwutils_not_dumped(h)
                h.recovery.start.assert_not_called()

    def fwutils_not_dumped(self, h):
        h.fwutils.fwdump.assert_not_called()

    def test_active_recovery_is_never_fed_a_failure(self):
        h = Harness(idle=False)
        for _ in range(10):
            h.update(False)
        h.recovery.update_connection_status.assert_not_called()    # IN_PROGRESS recovery can never fail/advance

    def test_connected_resets_counter_persists_and_refreshes_recovery_netplan(self):
        h = Harness(failures=7)
        h.update(True)
        self.assertEqual(h.obj.reconnect_failures, 0)
        h.db.put.assert_called_once_with("watchdog/connection/reconnect_failures", 0)
        h.netplan.generate_recovery_netplan.assert_called_once()
        h.recovery.start.assert_not_called()

    def test_connected_with_recovery_in_progress_reports_success_to_recovery(self):
        h = Harness(idle=False)
        h.update(True)
        h.recovery.update_connection_status.assert_called_once_with(True)


class TestWithoutBypassWhatIf(unittest.TestCase):
    """HYPOTHETICAL (in-memory AST edit only): behaviour if the bypass block were deleted."""

    def run_failures(self, n, **kw):
        h = Harness(remove_bypass=True, **kw)
        self.assertEqual(h.bypass_blocks_found, 1)
        for _ in range(n):
            h.update(False)
        return h

    def test_first_failure_is_forgiven(self):
        h = self.run_failures(1, internet=None)
        self.assertEqual(h.obj.reconnect_failures, 1)
        h.recovery.start.assert_not_called()

    def test_second_failure_with_wan_monitor_alive_does_not_recover(self):
        # transient manager-DNS/TLS failure while WAN pings are fine -> guarded by check_internet(True)
        h = self.run_failures(2, internet=True)
        h.recovery.start.assert_not_called()

    def test_second_failure_with_unknown_wan_state_starts_recovery(self):
        # RISK: check_internet() returns None when no WAN routes/probes yet (e.g. right after
        # start-router). None is falsy -> recovery starts -> _RecoverRouterConfiguration may stop-router.
        h = self.run_failures(2, internet=None)
        h.recovery.start.assert_called_once()
        h.fwutils.fwdump.assert_called_once()

    def test_second_failure_with_all_wans_dead_starts_recovery(self):
        h = self.run_failures(2, internet=False)
        h.recovery.start.assert_called_once()

    def test_failures_persist_so_counter_survives_agent_restart(self):
        h = self.run_failures(3, internet=True)
        h.db.put.assert_called_with("watchdog/connection/reconnect_failures", 3)


if __name__ == "__main__":
    unittest.main()
