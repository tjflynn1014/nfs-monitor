"""
Parsers for Linux NFS client kernel interfaces.

Extracts structured data from:
    /proc/mounts           — active NFS mount points and options
    /proc/self/mountstats  — per-mount RPC/NFS statistics
    nfsstat (cli)          — aggregate NFS client stats
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ═════════════════════════════════════════════════════════════════════════════
# /proc/mounts parser
# ═════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True, slots=True)
class NFSMount:
    """Represents one NFS mount from /proc/mounts."""

    server: str  # e.g. "10.0.1.50"
    export: str  # e.g. "/ifs/data"
    mount_point: str  # e.g. "/mnt/data"
    fs_type: str  # "nfs" or "nfs4"
    options: dict[str, str | bool]  # parsed mount options

    @property
    def remote(self) -> str:
        return f"{self.server}:{self.export}"

    @property
    def transport(self) -> str:
        """Return the transport protocol: 'tcp', 'udp', or 'rdma'."""
        proto = str(self.options.get("proto", "tcp")).lower()
        if proto == "rdma":
            return "rdma"
        return proto  # typically "tcp" or "udp"

    @property
    def nfs_version(self) -> str:
        """Return normalised NFS version string (e.g. '3', '4.0', '4.1', '4.2')."""
        vers = str(self.options.get("vers", self.options.get("nfsvers", "")))
        if vers.startswith("4."):
            return vers  # Already includes minor version, e.g. "4.1"
        if vers == "4" or self.fs_type == "nfs4":
            minor = self.options.get("minorversion", "0")
            minor_str = str(minor)
            return f"4.{minor_str}"
        return vers or "3"


def parse_proc_mounts(path: str = "/proc/mounts") -> list[NFSMount]:
    """Parse /proc/mounts and return only NFS entries."""
    mounts: list[NFSMount] = []
    try:
        text = Path(path).read_text()
    except OSError:
        return mounts

    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        device, mount_point, fs_type = parts[0], parts[1], parts[2]
        if fs_type not in ("nfs", "nfs4"):
            continue

        raw_opts = parts[3] if len(parts) > 3 else ""
        options: dict[str, str | bool] = {}
        for opt in raw_opts.split(","):
            if "=" in opt:
                k, v = opt.split("=", 1)
                options[k] = v
            else:
                options[opt] = True

        server, _, export = device.partition(":")
        mounts.append(
            NFSMount(
                server=server,
                export=export,
                mount_point=mount_point,
                fs_type=fs_type,
                options=options,
            )
        )
    return mounts


# ═════════════════════════════════════════════════════════════════════════════
# /proc/self/mountstats parser
# ═════════════════════════════════════════════════════════════════════════════
@dataclass(slots=True)
class MountStats:
    """Per-mount NFS statistics parsed from /proc/self/mountstats."""

    mount_point: str = ""
    device: str = ""
    nfs_version: str = ""
    # Byte counters
    bytes_read: int = 0
    bytes_written: int = 0
    # RPC aggregate
    rpc_ops_total: int = 0
    rpc_retransmits: int = 0
    rpc_timeouts: int = 0
    # Per-operation stats: op_name -> dict of counters
    per_op: dict[str, dict[str, int]] = field(default_factory=dict)


def parse_mountstats(
    path: str = "/proc/self/mountstats",
    mounts: list[NFSMount] | None = None,
) -> list[MountStats]:
    """
    Parse per-mount NFS statistics.

    Returns one MountStats per NFS mount. Non-NFS mounts are skipped.
    If *mounts* is provided (from ``parse_proc_mounts``), the precise NFS
    version (e.g. ``"4.1"``) is cross-referenced from mount options.
    """
    results: list[MountStats] = []
    try:
        text = Path(path).read_text()
    except OSError:
        return results

    # Build a lookup for precise version from /proc/mounts
    _version_map: dict[str, str] = {}
    if mounts:
        for m in mounts:
            _version_map[m.mount_point] = m.nfs_version

    current: MountStats | None = None
    in_per_op = False

    for line in text.splitlines():
        stripped = line.strip()

        # ── New device block ──────────────────────────────────────────────
        if stripped.startswith("device "):
            if current is not None and current.device:
                results.append(current)
            current = MountStats()
            # Example: "device 10.0.1.50:/ifs/data mounted on /mnt/data with fstype nfs statvers=1.1"
            m = re.match(
                r"device\s+(\S+)\s+mounted on\s+(\S+)\s+with fstype\s+(\S+)",
                stripped,
            )
            if m:
                current.device = m.group(1)
                current.mount_point = m.group(2)
                fs = m.group(3)
                if fs not in ("nfs", "nfs4"):
                    current = None
                    continue
                # Cross-reference /proc/mounts for precise minor version
                mp = current.mount_point
                if mp in _version_map:
                    current.nfs_version = _version_map[mp]
                else:
                    current.nfs_version = "4.0" if fs == "nfs4" else "3"
            in_per_op = False
            continue

        if current is None:
            continue

        # ── Byte counters ─────────────────────────────────────────────────
        if stripped.startswith("bytes:"):
            parts = stripped.split()
            if len(parts) >= 3:
                current.bytes_read = int(parts[1])
                current.bytes_written = int(parts[2])

        # ── RPC totals ────────────────────────────────────────────────────
        # "RPC iostats version: 1.1  p/v: 100003/3 (nfs)"
        if "RPC iostats" in stripped:
            in_per_op = False

        # "rpcsends:  123456"
        # There is no single retransmit/timeout line; we sum per-op below.

        # ── Per-op section ────────────────────────────────────────────────
        if stripped.startswith("per-op statistics"):
            in_per_op = True
            continue

        if in_per_op and ":" in stripped:
            # "READ: 9876 9876 0 1234567 9876543 12 345 360 0 0"
            # Fields: ops, transmits, retrans, bytes_sent, bytes_recv,
            #         queue_ms, rtt_ms, execute_ms, errors, ...
            parts = stripped.split()
            op_name = parts[0].rstrip(":")
            nums = [int(x) for x in parts[1:] if x.isdigit()]
            if len(nums) >= 8:
                op_data = {
                    "ops": nums[0],
                    "transmits": nums[1],
                    "retrans": nums[2],
                    "bytes_sent": nums[3],
                    "bytes_recv": nums[4],
                    "queue_ms": nums[5],
                    "rtt_ms": nums[6],
                    "execute_ms": nums[7],
                }
                if len(nums) >= 9:
                    op_data["errors"] = nums[8]
                current.per_op[op_name] = op_data
                current.rpc_ops_total += nums[0]
                current.rpc_retransmits += nums[2]
                # retrans field represents timeouts + retransmissions

    # Don't forget the last mount
    if current is not None and current.device:
        results.append(current)

    return results


# ═════════════════════════════════════════════════════════════════════════════
# nfsstat CLI parser (fallback / supplemental)
# ═════════════════════════════════════════════════════════════════════════════
def parse_nfsstat_client() -> dict[str, Any]:
    """
    Run ``nfsstat -c`` and parse aggregate client-side NFS stats.

    Returns a flat dict of counter names → values.
    """
    stats: dict[str, Any] = {}
    try:
        result = subprocess.run(
            ["nfsstat", "-c"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            return stats
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return stats

    current_section = ""
    for line in result.stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Client"):
            continue
        # Section headers like "Client rpc stats:"
        if stripped.endswith(":"):
            current_section = stripped.rstrip(":").lower().replace(" ", "_")
            continue
        # Alternating label / value lines
        parts = stripped.split()
        # nfsstat outputs pairs of label lines and value lines
        # We store raw tokens; callers can interpret as needed.
        for i, token in enumerate(parts):
            if token.isdigit():
                key = f"{current_section}_{i}"
                stats[key] = int(token)

    return stats
