"""
Mount Health Collector

Detects:
    - Missing / unmounted NFS mount points
    - Stale file handle errors (ESTALE from stat())
    - Mount option drift from expected baselines
    - Mounts that have become read-only unexpectedly
"""

from __future__ import annotations

import errno
import os
from typing import Any

from collectors.base import BaseCollector, Finding
from utils.nfs_parsers import NFSMount, parse_proc_mounts


class MountHealthCollector(BaseCollector):
    name = "mount_health"

    def collect(self) -> list[Finding]:
        findings: list[Finding] = []
        mounts = parse_proc_mounts()

        if not mounts:
            findings.append(
                self._warn(
                    "No NFS mounts detected in /proc/mounts",
                    data={"detail": "Either no NFS volumes are mounted or /proc/mounts is unreadable."},
                )
            )
            return findings

        findings.append(
            self._info(
                f"Discovered {len(mounts)} NFS mount(s)",
                data={"mounts": [f"{m.remote} (v{m.nfs_version}/{m.transport})" for m in mounts]},
            )
        )

        for mount in mounts:
            findings.extend(self._check_mount(mount))

        return findings

    # ── Per-mount checks ──────────────────────────────────────────────────
    def _check_mount(self, mount: NFSMount) -> list[Finding]:
        findings: list[Finding] = []
        mp = mount.mount_point
        srv = mount.server

        # 1. Accessibility — can we stat the mount point?
        findings.extend(self._probe_stat(mount))

        # 2. Read-only detection
        if mount.options.get("ro") is True:
            findings.append(
                self._warn(
                    "Mount is read-only",
                    mount_point=mp,
                    server=srv,
                    data={"options": dict(mount.options)},
                )
            )

        # 3. Option drift
        if self._section.get("check_option_drift", False):
            findings.extend(self._check_option_drift(mount))

        # 4. NFSv4 security flavor info
        if mount.nfs_version.startswith("4"):
            sec = mount.options.get("sec", "sys")
            if sec == "sys":
                findings.append(
                    self._info(
                        "NFSv4 mount using AUTH_SYS (sec=sys); Kerberos (krb5/krb5i/krb5p) available for stronger security",
                        mount_point=mp,
                        server=srv,
                        data={"sec": sec, "nfs_version": mount.nfs_version},
                    )
                )

        return findings

    def _probe_stat(self, mount: NFSMount) -> list[Finding]:
        """Attempt stat() on the mount point to detect staleness / hangs."""
        mp = mount.mount_point
        srv = mount.server
        findings: list[Finding] = []

        try:
            os.stat(mp)
        except OSError as exc:
            if exc.errno == errno.ESTALE:
                findings.append(
                    self._error(
                        "Stale file handle (ESTALE) on mount",
                        mount_point=mp,
                        server=srv,
                        data={"errno": exc.errno, "strerror": os.strerror(exc.errno)},
                    )
                )
            elif exc.errno == errno.EACCES:
                findings.append(
                    self._warn(
                        "Permission denied accessing mount point",
                        mount_point=mp,
                        server=srv,
                        data={"errno": exc.errno, "strerror": os.strerror(exc.errno)},
                    )
                )
            elif exc.errno in (errno.EIO, errno.ETIMEDOUT):
                findings.append(
                    self._error(
                        f"I/O error or timeout on mount point: {os.strerror(exc.errno)}",
                        mount_point=mp,
                        server=srv,
                        data={"errno": exc.errno, "strerror": os.strerror(exc.errno)},
                    )
                )
            else:
                findings.append(
                    self._error(
                        f"Unexpected OS error on mount: {os.strerror(exc.errno)}",
                        mount_point=mp,
                        server=srv,
                        data={"errno": exc.errno, "strerror": os.strerror(exc.errno)},
                    )
                )
        return findings

    def _check_option_drift(self, mount: NFSMount) -> list[Finding]:
        """Compare current mount options against configured baselines."""
        baselines: dict[str, Any] = self.cfg.get("mount_baselines", {})
        expected = baselines.get(mount.mount_point)
        if not expected:
            return []

        findings: list[Finding] = []
        drifts: dict[str, dict[str, str]] = {}

        for key, expected_val in expected.items():
            actual_val = mount.options.get(key)
            # Normalise booleans — a bare flag like "hard" is True in our parser
            if isinstance(expected_val, bool):
                actual_bool = actual_val is True or actual_val == ""
                if actual_bool != expected_val:
                    drifts[key] = {"expected": str(expected_val), "actual": str(actual_val)}
            else:
                if str(actual_val) != str(expected_val):
                    drifts[key] = {"expected": str(expected_val), "actual": str(actual_val)}

        if drifts:
            findings.append(
                self._warn(
                    f"Mount option drift detected ({len(drifts)} option(s))",
                    mount_point=mount.mount_point,
                    server=mount.server,
                    data={"drifts": drifts, "current_options": dict(mount.options)},
                )
            )
        return findings
