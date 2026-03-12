"""
NFS Monitor Engine

Orchestrates all collectors in a polling loop (daemon mode) or
runs a single pass (CLI mode). Handles:
    - Collector registration and lifecycle
    - Alert cooldown / dedup / escalation
    - Graceful shutdown via signal handling
    - PID file management for daemon mode
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

from collectors.base import BaseCollector, Finding, Severity
from collectors.io_latency import IOLatencyCollector
from collectors.kernel_log import KernelLogCollector
from collectors.mount_health import MountHealthCollector
from collectors.network import NetworkCollector
from collectors.permission_errors import PermissionErrorCollector
from collectors.rpc_stats import RPCStatsCollector
from utils.config import Config

logger = logging.getLogger("nfs_monitor.engine")

# ── Collector registry ────────────────────────────────────────────────────
_COLLECTOR_CLASSES: list[type[BaseCollector]] = [
    MountHealthCollector,
    RPCStatsCollector,
    IOLatencyCollector,
    KernelLogCollector,
    NetworkCollector,
    PermissionErrorCollector,
]


class AlertTracker:
    """
    Tracks per-mount error counts for escalation and cooldown.

    - Escalation: N consecutive errors on the same mount → CRITICAL
    - Cooldown: suppress duplicate alerts within a time window
    """

    def __init__(self, escalation_count: int = 3, cooldown_seconds: int = 300):
        self._escalation_count = escalation_count
        self._cooldown_seconds = cooldown_seconds
        # key: (collector, mount_point, event_prefix) → count
        self._error_counts: dict[tuple[str, str, str], int] = {}
        # key: (collector, mount_point, event_prefix) → last_alert_ts
        self._last_alert: dict[tuple[str, str, str], float] = {}

    def process(self, finding: Finding) -> Finding | None:
        """
        Apply escalation and cooldown logic.

        Returns the (possibly escalated) Finding, or None if suppressed.
        """
        if finding.severity == Severity.INFO:
            return finding  # Always pass through INFO

        key = (finding.collector, finding.mount_point, finding.event[:50])
        now = time.time()

        # ── Cooldown check ────────────────────────────────────────────────
        last = self._last_alert.get(key, 0.0)
        if (now - last) < self._cooldown_seconds:
            return None  # Suppress duplicate

        # ── Escalation ────────────────────────────────────────────────────
        if finding.severity in (Severity.ERROR, Severity.WARNING):
            self._error_counts[key] = self._error_counts.get(key, 0) + 1
            if self._error_counts[key] >= self._escalation_count:
                finding = Finding(
                    collector=finding.collector,
                    severity=Severity.CRITICAL,
                    event=f"[ESCALATED] {finding.event}",
                    mount_point=finding.mount_point,
                    server=finding.server,
                    data={
                        **finding.data,
                        "consecutive_errors": self._error_counts[key],
                        "escalation_threshold": self._escalation_count,
                    },
                )
                self._error_counts[key] = 0  # Reset after escalation

        self._last_alert[key] = now
        return finding

    def reset(self, mount_point: str = "") -> None:
        """Reset counters, optionally for a specific mount."""
        if mount_point:
            self._error_counts = {
                k: v for k, v in self._error_counts.items() if k[1] != mount_point
            }
        else:
            self._error_counts.clear()
            self._last_alert.clear()


class MonitorEngine:
    """
    Central orchestrator for NFS monitoring.

    Usage:
        engine = MonitorEngine(config)
        engine.run_once()       # CLI: single pass
        engine.run_daemon()     # Daemon: continuous loop
    """

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self._shutdown = threading.Event()
        self._collectors: list[BaseCollector] = []
        self._alert_tracker = AlertTracker(
            escalation_count=cfg["alerts"]["escalation_count"],
            cooldown_seconds=cfg["alerts"]["cooldown_seconds"],
        )
        self._cycle_count = 0
        self._init_collectors()

    def _init_collectors(self) -> None:
        """Instantiate all enabled collectors."""
        for cls in _COLLECTOR_CLASSES:
            instance = cls(self.cfg)
            if instance.enabled:
                logger.info("Collector enabled: %s", instance.name)
                self._collectors.append(instance)
            else:
                logger.debug("Collector disabled: %s", instance.name)

        if not self._collectors:
            logger.warning("No collectors are enabled! Check your configuration.")

    # ── Single-pass execution (CLI mode) ──────────────────────────────────
    def run_once(self) -> list[Finding]:
        """Execute all collectors once and return all findings."""
        self._cycle_count += 1
        all_findings: list[Finding] = []

        logger.info("=== Collection cycle %d ===", self._cycle_count)
        cycle_start = time.monotonic()

        for collector in self._collectors:
            try:
                start = time.monotonic()
                findings = collector.collect()
                elapsed = (time.monotonic() - start) * 1000
                logger.debug(
                    "Collector %s completed in %.1fms with %d finding(s)",
                    collector.name,
                    elapsed,
                    len(findings),
                )
                all_findings.extend(findings)
            except Exception:
                logger.exception("Collector %s raised an exception", collector.name)
                all_findings.append(
                    Finding(
                        collector=collector.name,
                        severity=Severity.ERROR,
                        event=f"Collector {collector.name} crashed",
                        data={"error": "See exception in log"},
                    )
                )

        cycle_elapsed = (time.monotonic() - cycle_start) * 1000

        # Apply alert tracking (escalation / cooldown)
        processed: list[Finding] = []
        for f in all_findings:
            result = self._alert_tracker.process(f)
            if result is not None:
                processed.append(result)

        # Log all findings
        for f in processed:
            log_fn = getattr(logger, f.severity.value.lower(), logger.info)
            log_fn(
                f.event,
                extra={"collector": f.collector, "data": f.to_dict()},
            )

        # Summary
        counts = {}
        for f in processed:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        logger.info(
            "Cycle %d complete in %.1fms: %s",
            self._cycle_count,
            cycle_elapsed,
            ", ".join(f"{k}={v}" for k, v in sorted(counts.items())),
            extra={"data": {"cycle": self._cycle_count, "duration_ms": round(cycle_elapsed, 1), **counts}},
        )

        return processed

    # ── Daemon loop ───────────────────────────────────────────────────────
    def run_daemon(self) -> None:
        """Run the polling loop until signalled to stop."""
        self._install_signal_handlers()
        self._write_pid()

        interval = self.cfg.poll_interval
        logger.info(
            "Daemon started (PID %d, interval %ds, %d collector(s))",
            os.getpid(),
            interval,
            len(self._collectors),
        )

        try:
            while not self._shutdown.is_set():
                try:
                    self.run_once()
                except Exception:
                    logger.exception("Unhandled exception in collection cycle")

                # Sleep in small increments so we can respond to signals quickly
                self._shutdown.wait(timeout=interval)
        finally:
            self._remove_pid()
            logger.info("Daemon stopped.")

    def stop(self) -> None:
        """Signal the daemon loop to shut down."""
        logger.info("Shutdown requested.")
        self._shutdown.set()

    # ── Signal handling ───────────────────────────────────────────────────
    def _install_signal_handlers(self) -> None:
        signal.signal(signal.SIGTERM, self._handle_signal)
        signal.signal(signal.SIGINT, self._handle_signal)
        signal.signal(signal.SIGHUP, self._handle_sighup)

    def _handle_signal(self, signum: int, frame: Any) -> None:
        sig_name = signal.Signals(signum).name
        logger.info("Received %s — initiating graceful shutdown", sig_name)
        self.stop()

    def _handle_sighup(self, signum: int, frame: Any) -> None:
        """SIGHUP triggers an alert tracker reset (future: config reload)."""
        logger.info("Received SIGHUP — resetting alert counters")
        self._alert_tracker.reset()

    # ── PID file ──────────────────────────────────────────────────────────
    def _write_pid(self) -> None:
        pid_path = Path(self.cfg["daemon"]["pid_file"])
        try:
            pid_path.parent.mkdir(parents=True, exist_ok=True)
            pid_path.write_text(str(os.getpid()))
        except OSError as exc:
            logger.warning("Could not write PID file %s: %s", pid_path, exc)

    def _remove_pid(self) -> None:
        pid_path = Path(self.cfg["daemon"]["pid_file"])
        try:
            pid_path.unlink(missing_ok=True)
        except OSError:
            pass
