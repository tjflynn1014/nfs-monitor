"""
Permission Error Collector

Monitors system logs (journald or syslog) for NFS-related permission
and access-denied events.  These often indicate:
    - Export policy mismatches on the PowerScale side
    - UID/GID mapping issues (root squash, user mapping)
    - Kerberos / AUTH_SYS failures
"""

from __future__ import annotations

import re
import subprocess
import time

from collectors.base import BaseCollector, Finding


# Patterns that indicate NFS permission problems
_PERMISSION_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"nfs.*permission denied",
        r"nfs.*access denied",
        r"nfs.*operation not permitted",
        r"nfs.*EACCES",
        r"nfs.*EPERM",
        r"rpc.*auth.*rejected",
        r"rpc.*auth.*failed",
        r"mount\.nfs.*access denied",
        r"mount\.nfs.*permission denied",
        # NFSv4-specific permission/auth errors
        r"nfs4.*denied",
        r"nfs4?.*WRONGSEC",              # wrong security flavor (e.g. AUTH_SYS vs krb5)
        r"nfs.*GSS.*context",            # Kerberos GSS context failures
        r"nfs.*GSS.*expired",            # expired Kerberos tickets
        r"nfs.*sec.*negotiat",           # security negotiation failures
    )
]


class PermissionErrorCollector(BaseCollector):
    name = "permission_errors"

    def collect(self) -> list[Finding]:
        findings: list[Finding] = []
        source = self._section.get("log_source", "journald")
        lookback = self._section.get("lookback_seconds", 120)

        if source == "journald":
            log_lines = self._read_journald(lookback)
        else:
            log_lines = self._read_syslog(lookback)

        matches: list[dict] = []
        for line in log_lines:
            for pat in _PERMISSION_PATTERNS:
                if pat.search(line):
                    matches.append({"line": line, "pattern": pat.pattern})
                    break

        if matches:
            # Deduplicate similar messages
            unique_msgs = set()
            deduped: list[dict] = []
            for m in matches:
                # Normalise the line for dedup (strip timestamps/PIDs)
                normalised = re.sub(r"\d+", "N", m["line"])
                if normalised not in unique_msgs:
                    unique_msgs.add(normalised)
                    deduped.append(m)

            for m in deduped:
                server = self._extract_server(m["line"])
                findings.append(
                    self._warn(
                        f"NFS permission error in {source}: {m['line'][:200]}",
                        server=server,
                        data={
                            "source": source,
                            "matched_pattern": m["pattern"],
                            "raw_line": m["line"],
                        },
                    )
                )

            findings.append(
                self._info(
                    f"Permission scan: {len(matches)} hit(s), {len(deduped)} unique",
                    data={
                        "total_matches": len(matches),
                        "unique_matches": len(deduped),
                        "lookback_seconds": lookback,
                        "source": source,
                    },
                )
            )
        else:
            findings.append(
                self._info(
                    f"Permission scan: no NFS access errors in last {lookback}s",
                    data={"source": source, "lookback_seconds": lookback},
                )
            )

        return findings

    # ── Log source readers ────────────────────────────────────────────────
    @staticmethod
    def _read_journald(lookback_seconds: int) -> list[str]:
        """Query journald for recent NFS-related entries."""
        try:
            result = subprocess.run(
                [
                    "journalctl",
                    "--no-pager",
                    f"--since={lookback_seconds} seconds ago",
                    "--grep=nfs|NFS|mount\\.nfs|rpc",
                    "--output=short-iso",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if result.returncode not in (0, 1):
                # rc=1 means no matches, which is fine
                return []
            return result.stdout.strip().splitlines()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return []

    @staticmethod
    def _read_syslog(lookback_seconds: int) -> list[str]:
        """Read /var/log/messages for NFS-related lines (fallback for non-systemd)."""
        lines: list[str] = []
        cutoff = time.time() - lookback_seconds
        try:
            with open("/var/log/messages") as fh:
                for line in fh:
                    # Rough time filter: skip obviously old lines
                    # (syslog timestamps aren't epoch, so we just take the tail)
                    if any(kw in line.lower() for kw in ("nfs", "mount.nfs", "rpc")):
                        lines.append(line.strip())
        except OSError:
            pass
        # Return only the tail (approximate lookback)
        return lines[-500:]

    @staticmethod
    def _extract_server(line: str) -> str:
        m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
        return m.group(1) if m else ""
