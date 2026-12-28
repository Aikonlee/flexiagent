"""Lease-bound NetFlow exporter with a daemon watchdog."""

import logging
import threading
import time
from datetime import datetime, timedelta, timezone

_LOGGER = logging.getLogger(__name__)


class NullBackend:
    """Backend placeholder that records start and stop calls."""

    def __init__(self):
        self.calls = []

    def start(self, collector_ip, collector_port, version):
        self.calls.append(("start", collector_ip, collector_port, version))

    def stop(self):
        self.calls.append(("stop",))


class LeaseExporter:
    """Run a backend only while its wall-clock lease remains valid."""

    def __init__(
        self,
        backend=None,
        clock=None,
        watchdog_interval=0.25,
        monotonic=None,
    ):
        if watchdog_interval <= 0:
            raise ValueError("watchdog_interval must be positive")
        self._backend = backend if backend is not None else NullBackend()
        self._clock = clock if clock is not None else lambda: datetime.now(timezone.utc)
        self._monotonic = monotonic if monotonic is not None else time.monotonic
        self._interval = min(float(watchdog_interval), 1.0)
        self._lock = threading.RLock()
        self._active = False
        self._deadline = None
        self._last_wall = None
        self._last_monotonic = None
        self._reason = None
        self._stop_event = threading.Event()
        self._thread = None

    def start(self, collector_ip, collector_port, version, lease_deadline):
        """Start the backend and begin monitoring the supplied lease deadline."""
        with self._lock:
            self._backend.start(collector_ip, collector_port, version)
            wall_now = self._clock()
            self._deadline = lease_deadline
            self._last_wall = wall_now
            self._last_monotonic = self._monotonic()
            self._reason = None
            self._active = True
            self._stop_event.clear()
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._watch,
                    name="netflow-lease-watchdog",
                    daemon=True,
                )
                self._thread.start()

    def stop(self):
        """Stop the backend once and clear in-memory active state."""
        with self._lock:
            self._stop_event.set()
            if not self._active:
                return
            self._stop_backend_locked("stopped")

    def active(self):
        """Return whether the exporter is currently marked active."""
        with self._lock:
            return self._active

    def lease_deadline(self):
        """Return the current lease deadline, if one is active."""
        with self._lock:
            return self._deadline if self._active else None

    def tick(self):
        """Evaluate expiry and wall-clock jumps; exposed for deterministic tests."""
        with self._lock:
            if not self._active:
                return False
            wall_now = self._clock()
            mono_now = self._monotonic()
            wall_delta = (wall_now - self._last_wall).total_seconds()
            mono_delta = max(0.0, mono_now - self._last_monotonic)
            expected_wall = self._last_wall + timedelta(seconds=mono_delta)
            reason = None
            if wall_now < self._last_wall:
                reason = "clock_moved_backwards"
            elif wall_now >= self._deadline:
                reason = "lease_expired"
            elif wall_now > expected_wall and expected_wall < self._deadline <= wall_now:
                reason = "clock_jump_past_deadline"
            self._last_wall = wall_now
            self._last_monotonic = mono_now
            if reason is not None:
                self._stop_backend_locked(reason)
                return True
            return False

    def _watch(self):
        while not self._stop_event.wait(self._interval):
            self.tick()

    def _stop_backend_locked(self, reason):
        try:
            self._backend.stop()
        except Exception:
            _LOGGER.exception("NetFlow backend stop failed")
        finally:
            self._active = False
            self._reason = reason
            self._stop_event.set()
