#!/usr/bin/env python3
"""
nfs_monitor — PowerScale (OneFS) NFS Client-Side Diagnostics (v3/v4.x/RDMA)

Usage:
    nfs_monitor daemon              # Run as a continuous monitoring daemon
    nfs_monitor check               # Single diagnostic pass (CLI mode)
    nfs_monitor check --json        # Single pass, output findings as JSON to stdout
    nfs_monitor check --collector mount_health   # Run specific collector only
    nfs_monitor status              # Show current NFS mount summary
    nfs_monitor version             # Print version and exit

Configuration:
    /etc/nfs-monitor/nfs_monitor.yaml   (primary)
    ~/.config/nfs-monitor/nfs_monitor.yaml (user fallback)
    NFS_MONITOR_CONFIG env var          (override)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import textwrap
from pathlib import Path

# ── Ensure the project root is importable ─────────────────────────────────
_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from collectors.base import Finding, Severity
from engine import MonitorEngine
from utils.config import load_config
from utils.logging_setup import setup_logging
from utils.nfs_parsers import parse_proc_mounts, parse_mountstats

__version__ = "1.2.0"

# ── ANSI colours for terminal output ─────────────────────────────────────
_COLORS = {
    "INFO": "\033[36m",      # Cyan
    "WARNING": "\033[33m",   # Yellow
    "ERROR": "\033[31m",     # Red
    "CRITICAL": "\033[1;31m",  # Bold Red
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
}


def _colorize(text: str, severity: str) -> str:
    """Wrap text in ANSI colour codes based on severity."""
    if not sys.stderr.isatty():
        return text
    color = _COLORS.get(severity, "")
    return f"{color}{text}{_COLORS['RESET']}"


# ═════════════════════════════════════════════════════════════════════════════
# CLI Commands
# ═════════════════════════════════════════════════════════════════════════════

def cmd_daemon(args: argparse.Namespace) -> int:
    """Run the continuous monitoring daemon."""
    if os.geteuid() != 0:
        print("ERROR: Daemon mode requires root privileges.", file=sys.stderr)
        return 1

    cfg = load_config(args.config)

    # Override stderr echo when running as daemon (background)
    if not args.foreground:
        cfg._data["logging"]["stderr_echo"] = False

    setup_logging(cfg)
    engine = MonitorEngine(cfg)

    if args.foreground:
        print(f"Starting NFS Monitor daemon in foreground (interval={cfg.poll_interval}s)...",
              file=sys.stderr)
    engine.run_daemon()
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    """Run a single diagnostic pass."""
    cfg = load_config(args.config)
    cfg._data["logging"]["stderr_echo"] = not args.json  # Suppress stderr noise for JSON
    setup_logging(cfg)

    # If a specific collector was requested, disable all others
    if args.collector:
        for name in cfg._data["collectors"]:
            cfg._data["collectors"][name]["enabled"] = name == args.collector
        if not cfg.is_collector_enabled(args.collector):
            # Re-enable the requested one (it may have been disabled)
            if args.collector in cfg._data["collectors"]:
                cfg._data["collectors"][args.collector]["enabled"] = True
            else:
                print(f"Unknown collector: {args.collector}", file=sys.stderr)
                print(f"Available: {', '.join(cfg._data['collectors'].keys())}", file=sys.stderr)
                return 1

    engine = MonitorEngine(cfg)
    findings = engine.run_once()

    if args.json:
        output = [f.to_dict() for f in findings]
        print(json.dumps(output, indent=2, default=str))
    else:
        _print_findings_table(findings)

    # Exit code: 2 if any CRITICAL, 1 if any ERROR, 0 otherwise
    severities = {f.severity for f in findings}
    if Severity.CRITICAL in severities:
        return 2
    if Severity.ERROR in severities:
        return 1
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    """Print a summary of current NFS mounts and basic health."""
    mounts = parse_proc_mounts()
    stats = parse_mountstats(mounts=mounts)

    if not mounts:
        print("No NFS mounts found.")
        return 0

    # Build a lookup for stats by mount point
    stats_map = {s.mount_point: s for s in stats}

    print(f"\n{'=' * 80}")
    print(f"  NFS Mount Status — {len(mounts)} mount(s) detected")
    print(f"{'=' * 80}\n")

    for m in mounts:
        print(f"  {_COLORS['BOLD']}{m.mount_point}{_COLORS['RESET']}" if sys.stderr.isatty() else f"  {m.mount_point}")
        print(f"    Server:     {m.server}")
        print(f"    Export:     {m.export}")
        print(f"    Type:       {m.fs_type} (vers={m.nfs_version}, {m.transport})")
        print(f"    Options:    {', '.join(f'{k}={v}' if v is not True else k for k, v in m.options.items())}")

        if ms := stats_map.get(m.mount_point):
            retrans_pct = (ms.rpc_retransmits / ms.rpc_ops_total * 100) if ms.rpc_ops_total else 0
            print(f"    RPC Ops:    {ms.rpc_ops_total:,}")
            print(f"    Retrans:    {ms.rpc_retransmits:,} ({retrans_pct:.2f}%)")
            print(f"    Bytes R/W:  {ms.bytes_read:,} / {ms.bytes_written:,}")

        print()

    return 0


def cmd_version(args: argparse.Namespace) -> int:
    print(f"nfs_monitor {__version__}")
    return 0


# ═════════════════════════════════════════════════════════════════════════════
# Output formatting
# ═════════════════════════════════════════════════════════════════════════════

def _print_findings_table(findings: list[Finding]) -> None:
    """Pretty-print findings to stderr as a coloured table."""
    if not findings:
        print("\n  No findings to report.\n", file=sys.stderr)
        return

    # Group by severity
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.severity.value, []).append(f)

    print(f"\n{'═' * 80}", file=sys.stderr)
    print("  NFS Monitor — Diagnostic Results", file=sys.stderr)
    print(f"{'═' * 80}", file=sys.stderr)

    # Summary bar
    counts = {sev: len(fs) for sev, fs in groups.items()}
    summary_parts = []
    for sev in ("CRITICAL", "ERROR", "WARNING", "INFO"):
        if count := counts.get(sev, 0):
            summary_parts.append(_colorize(f"{sev}: {count}", sev))
    print(f"\n  Summary: {' | '.join(summary_parts)}\n", file=sys.stderr)

    # Detail
    for sev in ("CRITICAL", "ERROR", "WARNING", "INFO"):
        if sev not in groups:
            continue
        print(f"  {_colorize(f'── {sev} ', sev)}{'─' * 60}", file=sys.stderr)
        for f in groups[sev]:
            mp = f.mount_point or "(global)"
            srv = f.server or ""
            prefix = f"[{f.collector}]"
            line = f"    {prefix:22s} {mp:30s} {srv:16s} {f.event}"
            print(_colorize(line, sev), file=sys.stderr)
        print(file=sys.stderr)

    print(f"{'═' * 80}\n", file=sys.stderr)


# ═════════════════════════════════════════════════════════════════════════════
# Argument parser
# ═════════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nfs_monitor",
        description="PowerScale (OneFS) NFS Client-Side Diagnostics (v3/v4.x/RDMA)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              nfs_monitor check                    # Quick diagnostic scan
              nfs_monitor check --json             # Machine-readable output
              nfs_monitor check -c rpc_stats       # Check only RPC stats
              nfs_monitor daemon --foreground       # Run daemon in foreground
              nfs_monitor status                   # Show mount summary
        """),
    )
    parser.add_argument(
        "--config", "-C",
        type=str,
        default=None,
        help="Path to YAML config file (default: auto-discover)",
    )

    sub = parser.add_subparsers(dest="command", help="Command to execute")

    # ── daemon ────────────────────────────────────────────────────────────
    p_daemon = sub.add_parser("daemon", help="Run as continuous monitoring daemon")
    p_daemon.add_argument(
        "--foreground", "-f",
        action="store_true",
        help="Stay in foreground (don't suppress stderr)",
    )

    # ── check ─────────────────────────────────────────────────────────────
    p_check = sub.add_parser("check", help="Run a single diagnostic pass")
    p_check.add_argument(
        "--json", "-j",
        action="store_true",
        help="Output findings as JSON to stdout",
    )
    p_check.add_argument(
        "--collector", "-c",
        type=str,
        default=None,
        help="Run only this collector (e.g. mount_health, rpc_stats, io_latency, kernel_log, network, permission_errors)",
    )

    # ── status ────────────────────────────────────────────────────────────
    sub.add_parser("status", help="Show NFS mount summary")

    # ── version ───────────────────────────────────────────────────────────
    sub.add_parser("version", help="Print version and exit")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    dispatch = {
        "daemon": cmd_daemon,
        "check": cmd_check,
        "status": cmd_status,
        "version": cmd_version,
    }

    if args.command is None:
        parser.print_help()
        return 0

    handler = dispatch.get(args.command)
    if handler is None:
        parser.print_help()
        return 1

    return handler(args)


if __name__ == "__main__":
    sys.exit(main())
