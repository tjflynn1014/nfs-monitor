"""
RPC Statistics Collector

Monitors per-mount NFS RPC statistics from /proc/self/mountstats:
    - Retransmit rate (percentage of total ops)
    - Timeout delta between polling intervals
    - Per-operation latency (RTT, execute time)
    - Error counts per operation
"""

from __future__ import annotations

from typing import Any

from collectors.base import BaseCollector, Finding
from utils.nfs_parsers import MountStats, parse_mountstats, parse_proc_mounts


# NFSv4 operation categories for targeted analysis
_V4_SESSION_OPS = frozenset({
    "SETCLIENTID", "SETCLIENTID_CONFIRM",  # v4.0
    "EXCHANGE_ID", "CREATE_SESSION", "DESTROY_SESSION",  # v4.1+
})
_V4_DELEGATION_OPS = frozenset({"DELEGRETURN", "DELEGPURGE"})
_V4_LOCK_OPS = frozenset({"LOCK", "LOCKU", "LOCKT"})
_V4_STATEFUL_OPS = frozenset({"OPEN", "CLOSE", "OPEN_CONFIRM", "OPEN_DOWNGRADE"})


class RPCStatsCollector(BaseCollector):
    name = "rpc_stats"

    def collect(self) -> list[Finding]:
        findings: list[Finding] = []
        mounts = parse_proc_mounts()
        all_stats = parse_mountstats(mounts=mounts)

        if not all_stats:
            findings.append(
                self._info(
                    "No NFS mount statistics available in /proc/self/mountstats"
                )
            )
            return findings

        retrans_pct_thresh = self._section.get("retransmit_pct_threshold", 5.0)
        timeout_delta_thresh = self._section.get("timeout_delta_threshold", 10)

        for ms in all_stats:
            findings.extend(
                self._analyse_mount(ms, retrans_pct_thresh, timeout_delta_thresh)
            )

        return findings

    def _analyse_mount(
        self,
        ms: MountStats,
        retrans_pct_thresh: float,
        timeout_delta_thresh: int,
    ) -> list[Finding]:
        findings: list[Finding] = []
        mp = ms.mount_point
        srv = ms.device.split(":")[0] if ":" in ms.device else ms.device

        # ── Retransmit rate ───────────────────────────────────────────────
        if ms.rpc_ops_total > 0:
            retrans_pct = (ms.rpc_retransmits / ms.rpc_ops_total) * 100
            if retrans_pct >= retrans_pct_thresh:
                findings.append(
                    self._warn(
                        f"High NFS retransmit rate: {retrans_pct:.2f}%",
                        mount_point=mp,
                        server=srv,
                        data={
                            "retransmits": ms.rpc_retransmits,
                            "total_ops": ms.rpc_ops_total,
                            "retransmit_pct": round(retrans_pct, 2),
                            "threshold_pct": retrans_pct_thresh,
                        },
                    )
                )

        # ── Delta-based timeout detection ─────────────────────────────────
        prev = self._prev_state.get(mp)
        if prev is not None:
            timeout_delta = ms.rpc_retransmits - prev.get("retransmits", 0)
            if timeout_delta > timeout_delta_thresh:
                findings.append(
                    self._error(
                        f"Timeout spike: {timeout_delta} new retransmits since last check",
                        mount_point=mp,
                        server=srv,
                        data={
                            "delta": timeout_delta,
                            "threshold": timeout_delta_thresh,
                            "current_total": ms.rpc_retransmits,
                            "previous_total": prev.get("retransmits", 0),
                        },
                    )
                )

        # Save current state for next delta
        self._prev_state[mp] = {
            "retransmits": ms.rpc_retransmits,
            "ops_total": ms.rpc_ops_total,
        }

        # ── Per-operation analysis ────────────────────────────────────────
        findings.extend(self._check_per_op(ms, mp, srv))

        # ── Byte throughput summary (INFO) ────────────────────────────────
        snapshot_data: dict[str, Any] = {
            "bytes_read": ms.bytes_read,
            "bytes_written": ms.bytes_written,
            "rpc_ops_total": ms.rpc_ops_total,
            "rpc_retransmits": ms.rpc_retransmits,
            "nfs_version": ms.nfs_version,
        }
        # Include v4 stateful operation summary when applicable
        if ms.nfs_version.startswith("4"):
            v4_ops = {}
            for op in ("OPEN", "CLOSE", "DELEGRETURN", "LOCK", "SEQUENCE"):
                if op in ms.per_op:
                    v4_ops[op] = ms.per_op[op].get("ops", 0)
            if v4_ops:
                snapshot_data["v4_stateful_ops"] = v4_ops
        findings.append(
            self._info(
                "RPC stats snapshot",
                mount_point=mp,
                server=srv,
                data=snapshot_data,
            )
        )

        return findings

    def _check_per_op(
        self, ms: MountStats, mp: str, srv: str
    ) -> list[Finding]:
        """Flag operations with high latency or error counts."""
        findings: list[Finding] = []

        # Thresholds for per-op alerting (in ms)
        rtt_warn_ms = 200
        exec_warn_ms = 500

        for op_name, op_data in ms.per_op.items():
            ops = op_data.get("ops", 0)
            if ops == 0:
                continue

            avg_rtt = op_data.get("rtt_ms", 0) / ops if ops else 0
            avg_exec = op_data.get("execute_ms", 0) / ops if ops else 0
            errors = op_data.get("errors", 0)
            retrans = op_data.get("retrans", 0)

            issues: list[str] = []
            if avg_rtt > rtt_warn_ms:
                issues.append(f"avg_rtt={avg_rtt:.1f}ms")
            if avg_exec > exec_warn_ms:
                issues.append(f"avg_exec={avg_exec:.1f}ms")
            if errors > 0:
                issues.append(f"errors={errors}")
            if retrans > 0 and ops > 0 and (retrans / ops) * 100 > 5:
                issues.append(f"retrans_rate={retrans / ops * 100:.1f}%")

            if issues:
                findings.append(
                    self._warn(
                        f"Operation {op_name}: {', '.join(issues)}",
                        mount_point=mp,
                        server=srv,
                        data={
                            "operation": op_name,
                            "ops": ops,
                            "avg_rtt_ms": round(avg_rtt, 2),
                            "avg_execute_ms": round(avg_exec, 2),
                            "errors": errors,
                            "retransmits": retrans,
                        },
                    )
                )

        # ── NFSv4-specific operation checks ────────────────────────────────
        if ms.nfs_version.startswith("4"):
            findings.extend(self._check_v4_ops(ms, mp, srv))

        return findings

    def _check_v4_ops(
        self, ms: MountStats, mp: str, srv: str
    ) -> list[Finding]:
        """Flag NFSv4-specific operation issues (session, delegation, locks)."""
        findings: list[Finding] = []

        # Session establishment errors are critical — the v4 session is broken
        for op_name in _V4_SESSION_OPS:
            op = ms.per_op.get(op_name)
            if op and op.get("errors", 0) > 0:
                findings.append(
                    self._error(
                        f"NFSv4 session operation {op_name} has errors",
                        mount_point=mp,
                        server=srv,
                        data={
                            "operation": op_name,
                            "ops": op["ops"],
                            "errors": op["errors"],
                            "nfs_version": ms.nfs_version,
                        },
                    )
                )

        # SEQUENCE errors (v4.1+) indicate slot table exhaustion
        seq_op = ms.per_op.get("SEQUENCE")
        if seq_op and seq_op.get("errors", 0) > 0:
            findings.append(
                self._warn(
                    f"NFSv4.1 SEQUENCE errors (possible slot table exhaustion)",
                    mount_point=mp,
                    server=srv,
                    data={
                        "operation": "SEQUENCE",
                        "ops": seq_op["ops"],
                        "errors": seq_op["errors"],
                        "nfs_version": ms.nfs_version,
                    },
                )
            )

        # High DELEGRETURN latency indicates slow delegation callbacks
        deleg_op = ms.per_op.get("DELEGRETURN")
        if deleg_op and deleg_op.get("ops", 0) > 0:
            avg_exec = deleg_op["execute_ms"] / deleg_op["ops"]
            if avg_exec > 500:
                findings.append(
                    self._warn(
                        f"Slow delegation returns: avg {avg_exec:.1f}ms",
                        mount_point=mp,
                        server=srv,
                        data={
                            "operation": "DELEGRETURN",
                            "ops": deleg_op["ops"],
                            "avg_execute_ms": round(avg_exec, 2),
                            "nfs_version": ms.nfs_version,
                        },
                    )
                )

        return findings
