"""
I/O Latency Probe Collector

Performs lightweight filesystem probes on each NFS mount to measure
real-world latency as experienced by applications:
    - stat()  — metadata latency (always safe, read-only)
    - write() — data-path latency (optional, requires write permission)
"""

from __future__ import annotations

import os
import tempfile
import time

from collectors.base import BaseCollector, Finding
from utils.nfs_parsers import parse_proc_mounts


class IOLatencyCollector(BaseCollector):
    name = "io_latency"

    def collect(self) -> list[Finding]:
        findings: list[Finding] = []
        mounts = parse_proc_mounts()

        warn_ms = self._section.get("warning_ms", 500)
        error_ms = self._section.get("error_ms", 2000)
        probe_timeout = self._section.get("probe_timeout", 5)
        do_write = self._section.get("write_probe", False)

        for mount in mounts:
            mp = mount.mount_point
            srv = mount.server

            # ── stat() probe ──────────────────────────────────────────────
            stat_result = self._probe_stat(mp, probe_timeout)
            if stat_result["error"]:
                findings.append(
                    self._error(
                        f"stat() probe failed: {stat_result['error']}",
                        mount_point=mp,
                        server=srv,
                        data=stat_result,
                    )
                )
            else:
                latency = stat_result["latency_ms"]
                if latency >= error_ms:
                    findings.append(
                        self._error(
                            f"stat() latency {latency:.1f}ms exceeds error threshold ({error_ms}ms)",
                            mount_point=mp,
                            server=srv,
                            data=stat_result,
                        )
                    )
                elif latency >= warn_ms:
                    findings.append(
                        self._warn(
                            f"stat() latency {latency:.1f}ms exceeds warning threshold ({warn_ms}ms)",
                            mount_point=mp,
                            server=srv,
                            data=stat_result,
                        )
                    )
                else:
                    findings.append(
                        self._info(
                            f"stat() latency {latency:.1f}ms — OK",
                            mount_point=mp,
                            server=srv,
                            data=stat_result,
                        )
                    )

            # ── write() probe (optional) ──────────────────────────────────
            if do_write:
                write_result = self._probe_write(mp, probe_timeout)
                if write_result["error"]:
                    findings.append(
                        self._warn(
                            f"write() probe failed: {write_result['error']}",
                            mount_point=mp,
                            server=srv,
                            data=write_result,
                        )
                    )
                else:
                    latency = write_result["latency_ms"]
                    if latency >= error_ms:
                        findings.append(
                            self._error(
                                f"write() latency {latency:.1f}ms exceeds error threshold",
                                mount_point=mp,
                                server=srv,
                                data=write_result,
                            )
                        )
                    elif latency >= warn_ms:
                        findings.append(
                            self._warn(
                                f"write() latency {latency:.1f}ms exceeds warning threshold",
                                mount_point=mp,
                                server=srv,
                                data=write_result,
                            )
                        )

        return findings

    # ── Probe implementations ─────────────────────────────────────────────

    @staticmethod
    def _probe_stat(mount_point: str, timeout: int) -> dict:
        """Time a stat() call on the mount point root."""
        result = {"probe": "stat", "mount_point": mount_point, "error": None, "latency_ms": 0.0}
        start = time.monotonic()
        try:
            os.stat(mount_point)
            elapsed = (time.monotonic() - start) * 1000
            result["latency_ms"] = round(elapsed, 2)
        except OSError as exc:
            elapsed = (time.monotonic() - start) * 1000
            result["latency_ms"] = round(elapsed, 2)
            result["error"] = f"[errno {exc.errno}] {os.strerror(exc.errno)}"
        return result

    @staticmethod
    def _probe_write(mount_point: str, timeout: int) -> dict:
        """Write and immediately delete a small temp file on the mount."""
        result = {"probe": "write", "mount_point": mount_point, "error": None, "latency_ms": 0.0}
        start = time.monotonic()
        try:
            fd, path = tempfile.mkstemp(
                prefix=".nfs_monitor_probe_", dir=mount_point
            )
            os.write(fd, b"probe\n")
            os.fsync(fd)
            os.close(fd)
            os.unlink(path)
            elapsed = (time.monotonic() - start) * 1000
            result["latency_ms"] = round(elapsed, 2)
        except OSError as exc:
            elapsed = (time.monotonic() - start) * 1000
            result["latency_ms"] = round(elapsed, 2)
            result["error"] = f"[errno {exc.errno}] {os.strerror(exc.errno)}"
        return result
