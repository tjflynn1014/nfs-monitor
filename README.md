# NFS Client Monitor — PowerScale (OneFS) NFSv3 Diagnostics

A production-grade, client-side NFS monitoring and diagnostics tool designed for
large-scale Linux environments mounting PowerScale (Isilon/OneFS) exports via NFSv3.

## Architecture

```
nfs_monitor.py  (CLI entry point)
    │
    ├── engine.py  (MonitorEngine — orchestrator, daemon loop, alert tracking)
    │
    ├── collectors/
    │   ├── base.py              — BaseCollector ABC + Finding dataclass
    │   ├── mount_health.py      — Stale handles, mount availability, option drift
    │   ├── rpc_stats.py         — Retransmits, timeouts, per-op latency from mountstats
    │   ├── io_latency.py        — Real-time stat()/write() latency probes
    │   ├── kernel_log.py        — dmesg scanning for NFS error patterns
    │   ├── network.py           — TCP reachability to NFS servers (2049, 111)
    │   └── permission_errors.py — journald/syslog scanning for access denied
    │
    ├── utils/
    │   ├── config.py            — YAML config loader with validation & defaults
    │   ├── logging_setup.py     — Structured JSON logger with rotation
    │   └── nfs_parsers.py       — /proc/mounts, /proc/self/mountstats, nfsstat parsers
    │
    ├── config/
    │   └── nfs_monitor.yaml     — Documented default configuration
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

| Collector            | What It Detects                                       | Data Source                |
|----------------------|-------------------------------------------------------|----------------------------|
| `mount_health`       | Stale handles (ESTALE), mount failures, option drift  | `/proc/mounts`, `stat()`   |
| `rpc_stats`          | Retransmit rates, timeout spikes, per-op latency      | `/proc/self/mountstats`    |
| `io_latency`         | Real-world metadata/data latency per mount             | `stat()`, `write()` probes |
| `kernel_log`         | "server not responding", NFS errors in dmesg           | `dmesg`                    |
| `network`            | TCP unreachable on NFS (2049) and portmapper (111)     | Socket connect probes      |
| `permission_errors`  | EACCES, EPERM, AUTH failures in system logs            | `journald` / `syslog`     |

## Configuration

Edit `/etc/nfs-monitor/nfs_monitor.yaml` — all settings are documented inline.

Key settings:
- `daemon.poll_interval_seconds` — how often to check (default: 60, range: 10-600)
- `collectors.<name>.enabled` — toggle individual collectors
- `io_latency.warning_ms` / `error_ms` — latency thresholds
- `rpc_stats.retransmit_pct_threshold` — alert when retransmit rate exceeds N%
- `mount_baselines` — define expected mount options per mount point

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
    "retransmit_pct": 7.23
  }
}
```

## Exit Codes (CLI mode)

| Code | Meaning                    |
|------|----------------------------|
| 0    | All checks passed          |
| 1    | One or more ERROR findings |
| 2    | CRITICAL findings detected |

## Extending: OneFS API Plugin

The architecture is designed for a future `collectors/onefs_api.py` that queries
the PowerScale Platform REST API. The config already reserves the `onefs_api`
section. Implement a new `BaseCollector` subclass and add it to the
`_COLLECTOR_CLASSES` list in `engine.py`.

## Requirements

- Python 3.10+
- PyYAML (`pip install pyyaml`)
- Root access
- Linux (tested on RHEL 8/9, Ubuntu 22.04+)
