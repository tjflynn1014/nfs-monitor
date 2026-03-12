# NFS Client Monitor — PowerScale (OneFS) Diagnostics

A production-grade, client-side NFS monitoring and diagnostics tool designed for
large-scale Linux environments mounting PowerScale (Isilon/OneFS) exports.
Supports NFSv3, NFSv4.0/4.1/4.2, and NFS over RDMA (NFSoRDMA).

## Architecture

```
nfs_monitor.py  (CLI entry point)
    │
    ├── engine.py  (MonitorEngine — orchestrator, daemon loop, alert tracking)
    │
    ├── collectors/
    │   ├── base.py              — BaseCollector ABC + Finding dataclass
    │   ├── mount_health.py      — Stale handles, mount availability, option drift
    │   ├── rpc_stats.py         — Retransmits, timeouts, per-op latency, v4 session ops
    │   ├── io_latency.py        — Real-time stat()/write() latency probes
    │   ├── kernel_log.py        — dmesg scanning for NFS/v4/RDMA error patterns
    │   ├── network.py           — Reachability probes (TCP/2049, RDMA/20049, portmapper)
    │   └── permission_errors.py — journald/syslog scanning for access denied, WRONGSEC, GSS
    │
    ├── utils/
    │   ├── config.py            — YAML config loader with validation & defaults
    │   ├── logging_setup.py     — Structured JSON logger with rotation
    │   └── nfs_parsers.py       — /proc/mounts, /proc/self/mountstats, nfsstat parsers
    │
    ├── config/
    │   └── nfs_monitor.yaml     — Documented default configuration
    │
    ├── docs/
    │   ├── design.md            — Design document
    │   └── workflow.md          — Mermaid workflow diagrams
    │
    └── deploy/
        ├── nfs-monitor.service  — systemd unit
        ├── nfs-monitor.logrotate — logrotate config
        └── install.sh           — Deployment script
```

## Quick Start

```bash
# Install
sudo bash deploy/install.sh

# Single diagnostic scan
sudo /opt/nfs-monitor/nfs_monitor.py check

# JSON output (pipe to jq, ship to ELK, etc.)
sudo /opt/nfs-monitor/nfs_monitor.py check --json

# Run a specific collector only
sudo /opt/nfs-monitor/nfs_monitor.py check --collector network

# View mount summary
sudo /opt/nfs-monitor/nfs_monitor.py status

# Start daemon
sudo systemctl start nfs-monitor
sudo systemctl enable nfs-monitor
```

## What It Monitors

| Collector            | What It Detects                                                        | Data Source                |
|----------------------|------------------------------------------------------------------------|----------------------------|
| `mount_health`       | Stale handles (ESTALE), mount failures, option drift, v4 security info | `/proc/mounts`, `stat()`   |
| `rpc_stats`          | Retransmit rates, timeout spikes, per-op latency, v4 session/delegation errors | `/proc/self/mountstats`    |
| `io_latency`         | Real-world metadata/data latency per mount                             | `stat()`, `write()` probes |
| `kernel_log`         | NFS errors in dmesg (v3, v4 delegation/lease/session, RDMA)            | `dmesg`                    |
| `network`            | Server reachability — TCP/2049, portmapper/111 (v3), RDMA/20049        | Socket connect probes      |
| `permission_errors`  | EACCES, EPERM, AUTH failures, WRONGSEC, Kerberos/GSS errors            | `journald` / `syslog`     |

## Protocol Support

| Feature | NFSv3 | NFSv4.0 | NFSv4.1 | NFSv4.2 | RDMA |
|---------|:-----:|:-------:|:-------:|:-------:|:----:|
| Mount discovery & version detection | Yes | Yes | Yes | Yes | Yes |
| Transport detection (tcp/rdma) | tcp/udp | tcp | tcp | tcp | rdma |
| RPC stats & per-op latency | Yes | Yes | Yes | Yes | Yes |
| Session operation checks | — | SETCLIENTID | EXCHANGE_ID, SEQUENCE | EXCHANGE_ID, SEQUENCE | Same |
| Delegation monitoring | — | DELEGRETURN | DELEGRETURN | DELEGRETURN | Same |
| Portmapper probe (111) | Yes | Skipped | Skipped | Skipped | Skipped |
| NFS port probe (2049) | Yes | Yes | Yes | Yes | Skipped |
| RDMA port probe (20049) | — | — | — | — | Yes |
| Kernel log patterns | General | + delegation, lease | + session, slot | Same | + xprtrdma, rpcrdma |
| Permission/auth patterns | General | + WRONGSEC, GSS | Same | Same | Same |

## Configuration

Edit `/etc/nfs-monitor/nfs_monitor.yaml` — all settings are documented inline.

Key settings:
- `daemon.poll_interval_seconds` — how often to check (default: 60, range: 10-600)
- `collectors.<name>.enabled` — toggle individual collectors
- `io_latency.warning_ms` / `error_ms` — latency thresholds
- `rpc_stats.retransmit_pct_threshold` — alert when retransmit rate exceeds N%
- `network.rdma_port` — NFS/RDMA port to probe (default: 20049)
- `mount_baselines` — define expected mount options per mount point
- `alerts.escalation_count` — consecutive errors before escalation to CRITICAL (default: 3)
- `alerts.cooldown_seconds` — suppress duplicate alerts within window (default: 300)

## Alert System

The AlertTracker prevents alert fatigue:

- **Cooldown** — duplicate alerts for the same (collector, mount, event) are suppressed within a configurable window (default 5 minutes)
- **Escalation** — consecutive errors on the same mount auto-escalate to CRITICAL after N occurrences (default 3)
- **Reset** — `SIGHUP` (`systemctl reload nfs-monitor`) resets all alert counters

## Log Format

Every log line is a self-contained JSON object:

```json
{
  "timestamp": "2026-03-12T10:30:45.123456+00:00",
  "level": "WARNING",
  "collector": "rpc_stats",
  "event": "High NFS retransmit rate: 7.23%",
  "hostname": "app-server-042",
  "data": {
    "mount_point": "/mnt/data",
    "server": "10.0.1.50",
    "retransmits": 1234,
    "total_ops": 17082,
    "retransmit_pct": 7.23,
    "nfs_version": "4.1"
  }
}
```

## Exit Codes (CLI mode)

| Code | Meaning                    |
|------|----------------------------|
| 0    | All checks passed          |
| 1    | One or more ERROR findings |
| 2    | CRITICAL findings detected |

## Extending

### Adding a New Collector

1. Create `collectors/my_collector.py`, subclass `BaseCollector`
2. Implement `collect() -> list[Finding]`
3. Add to `_COLLECTOR_CLASSES` in `engine.py`
4. Add config section to `nfs_monitor.yaml`

### OneFS API Plugin

The architecture is designed for a future `collectors/onefs_api.py` that queries
the PowerScale Platform REST API for server-side diagnostics. The config already
reserves the `onefs_api` section.

## Documentation

- [Design Document](docs/design.md) — architecture, data model, collector details, protocol support
- [Workflow Diagrams](docs/workflow.md) — Mermaid diagrams for system flow, daemon loop, alert escalation

## Requirements

- Python 3.10+
- PyYAML (`pip install pyyaml`)
- Root access (for dmesg, journald)
- Linux (tested on RHEL 8/9, Ubuntu 22.04+)
