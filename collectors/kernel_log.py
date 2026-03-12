"""
Kernel Log Collector

Scans kernel ring buffer (dmesg / /dev/kmsg) for NFS-related error
patterns. Maintains a high-water mark to avoid re-reporting old messages.
"""

from __future__ import annotations

import re
import subprocess
import time

from collectors.base import BaseCollector, Finding


class KernelLogCollector(BaseCollector):
    name = "kernel_log"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Track the most recent kernel timestamp we've already processed
        self._last_seen_ts: float = 0.0

    def collect(self) -> list[Finding]:
        findings: list[Finding] = []
        tail_lines = self._section.get("dmesg_tail_lines", 200)
        patterns = self._section.get("patterns", [])

        if not patterns:
            return findings

        compiled = [re.compile(p, re.IGNORECASE) for p in patterns]
        lines = self._read_dmesg(tail_lines)

        new_matches: list[dict] = []

        for ts, text in lines:
            # Skip lines we've already seen
            if ts <= self._last_seen_ts:
                continue

            for pattern in compiled:
                if pattern.search(text):
                    new_matches.append({"kernel_ts": ts, "message": text, "pattern": pattern.pattern})
                    break  # One match per line is enough

        if new_matches:
            # Update high-water mark
            self._last_seen_ts = max(m["kernel_ts"] for m in new_matches)

            # Try to extract mount/server info from the message
            for match in new_matches:
                server = self._extract_server(match["message"])
                severity_fn = self._classify_severity(match["message"])
                findings.append(
                    severity_fn(
                        f"Kernel NFS message: {match['message'][:200]}",
                        server=server,
                        data={
                            "kernel_timestamp": match["kernel_ts"],
                            "matched_pattern": match["pattern"],
                            "full_message": match["message"],
                        },
                    )
                )

            findings.append(
                self._info(
                    f"Scanned dmesg: {len(new_matches)} new NFS-related message(s)",
                    data={"total_lines_scanned": len(lines), "new_matches": len(new_matches)},
                )
            )
        else:
            findings.append(
                self._info(
                    "Kernel log scan: no new NFS errors",
                    data={"lines_scanned": len(lines)},
                )
            )

        return findings

    # ── dmesg reader ──────────────────────────────────────────────────────
    @staticmethod
    def _read_dmesg(tail_lines: int) -> list[tuple[float, str]]:
        """
        Read dmesg with timestamps. Returns list of (kernel_timestamp, text).

        Uses ``dmesg --time-format=raw`` for machine-parseable timestamps.
        """
        entries: list[tuple[float, str]] = []
        try:
            result = subprocess.run(
                ["dmesg", "--time-format=raw", "--nopager"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                return entries
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return entries

        lines = result.stdout.strip().splitlines()
        # Take only the tail
        for line in lines[-tail_lines:]:
            # Format: "<timestamp> <message>"
            # e.g. "1234567.890123 NFS: server 10.0.1.50 not responding"
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            try:
                ts = float(parts[0])
                entries.append((ts, parts[1]))
            except ValueError:
                # Fall back — some dmesg formats differ
                entries.append((0.0, line))

        return entries

    # ── Helpers ───────────────────────────────────────────────────────────
    @staticmethod
    def _extract_server(message: str) -> str:
        """Try to pull an IP or hostname from a kernel NFS message."""
        # Common pattern: "NFS: server 10.0.1.50 not responding"
        m = re.search(r"server\s+([\d.]+|[\w.-]+)", message, re.IGNORECASE)
        return m.group(1) if m else ""

    def _classify_severity(self, message: str):
        """Return the appropriate Finding factory based on message content."""
        msg_lower = message.lower()
        # Critical / Error — service-impacting conditions
        if any(kw in msg_lower for kw in (
            "not responding", "timed out", "estale", "stale file handle",
            "lease expired", "delegation revoked", "session not found",
            "rdma disconnect", "rdma transport",
        )):
            return self._error
        # Warning — degraded but not down
        if any(kw in msg_lower for kw in (
            "retrans", "permission denied", "access denied",
            "delegation recalled", "state recovery", "session reset",
            "slot table", "sequence error",
            "xprtrdma", "rdma connect", "rdma credit",
        )):
            return self._warn
        return self._warn  # Default to warning for any matched kernel message
