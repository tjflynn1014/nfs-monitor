# NFS Monitor — Design Document

**Version:** 1.2.0
**Last Updated:** 2026-03-12

## 1. Purpose

NFS Monitor is a client-side monitoring and diagnostics tool for Linux hosts mounting NFS exports from Dell PowerScale (OneFS) clusters. It supports NFSv3, NFSv4.0/4.1/4.2, and NFS over RDMA.

The tool provides:
- Continuous daemon-mode monitoring with structured JSON logging
- Single-pass CLI diagnostics with human-readable or JSON output
- Alert deduplication and severity escalation
- Protocol-aware probing (TCP vs RDMA, portmapper vs direct connect)

## 2. Design Goals

| Goal | Approach |
|------|----------|
| Minimal footprint | Single external dependency (PyYAML); Python stdlib for everything else |
| Observable | Every event is a self-contained JSON line suitable for ELK, Splunk, or any log aggregator |
| Alert fatigue prevention | Cooldown windows suppress duplicate alerts; consecutive errors escalate to CRITICAL |
| Pluggable | New collectors inherit from `BaseCollector` and implement `collect()` |
| Safe | Read-only by default; write probes are opt-in; no mount/unmount operations |
| Protocol-aware | Automatically detects and adapts to NFSv3, NFSv4.x minor versions, and RDMA transport |

## 3. Architecture

### 3.1 Component Overview

```
nfs_monitor.py          CLI entry point (argparse, output formatting)
        |
    engine.py            MonitorEngine (orchestrator, daemon loop, signal handling)
        |                AlertTracker (dedup, escalation, cooldown)
        |
    collectors/          Six pluggable collectors
        base.py          BaseCollector ABC + Finding dataclass + Severity enum
        mount_health.py  Mount accessibility, stale handles, option drift
        rpc_stats.py     Retransmit rates, timeout spikes, per-op latency, v4 session ops
        io_latency.py    stat() and optional write() probes
        kernel_log.py    dmesg scanning with high-water mark
        network.py       TCP connect probes (version + transport aware)
        permission_errors.py  journald/syslog scanning for access-denied events
        |
    utils/
        config.py        YAML loader, deep merge, validation, embedded defaults
        logging_setup.py Structured JSON formatter, rotating file handler
        nfs_parsers.py   /proc/mounts, /proc/self/mountstats, nfsstat parsers
```

### 3.2 Data Model

#### Finding

The universal output type for all collectors. Every diagnostic observation is a `Finding`:

| Field | Type | Description |
|-------|------|-------------|
| `collector` | `str` | Originating collector name |
| `severity` | `Severity` | INFO, WARNING, ERROR, or CRITICAL |
| `event` | `str` | Human-readable description (max ~200 chars) |
| `mount_point` | `str` | Affected mount path (empty for global findings) |
| `server` | `str` | NFS server address (empty if unknown) |
| `data` | `dict` | Arbitrary structured payload for machine consumption |
| `ts` | `float` | Unix epoch timestamp (auto-populated) |

#### NFSMount

Parsed from `/proc/mounts`. Represents one active NFS mount.

| Property | Derivation |
|----------|------------|
| `server` | Extracted from device field (`10.0.1.50:/ifs/data` → `10.0.1.50`) |
| `export` | Extracted from device field → `/ifs/data` |
| `mount_point` | Second field in `/proc/mounts` |
| `fs_type` | `nfs` or `nfs4` |
| `options` | Parsed option string → `dict[str, str \| bool]` |
| `nfs_version` | Normalized from `vers=`, `nfsvers=`, `minorversion=` options → `"3"`, `"4.0"`, `"4.1"`, `"4.2"` |
| `transport` | From `proto=` option → `"tcp"`, `"udp"`, or `"rdma"` |

#### MountStats

Parsed from `/proc/self/mountstats`. Contains RPC statistics for one mount.

| Field | Description |
|-------|-------------|
| `rpc_ops_total` | Sum of all per-operation `ops` counts |
| `rpc_retransmits` | Sum of all per-operation `retrans` counts |
| `bytes_read` / `bytes_written` | Byte counters from the `bytes:` line |
| `per_op` | Dict of operation name → `{ops, transmits, retrans, bytes_sent, bytes_recv, queue_ms, rtt_ms, execute_ms, errors}` |
| `nfs_version` | Cross-referenced from `/proc/mounts` for precise minor version |

### 3.3 Execution Modes

**Daemon mode** (`nfs_monitor daemon`):
- Requires root (for dmesg, journald access)
- Installs SIGTERM/SIGINT → graceful shutdown, SIGHUP → alert counter reset
- Writes PID file
- Loops: `run_once()` → sleep(`poll_interval`) → repeat
- Sleep uses `threading.Event.wait()` for responsive signal handling

**Check mode** (`nfs_monitor check`):
- Single `run_once()` pass
- Exit code reflects worst severity: 0 (OK), 1 (ERROR), 2 (CRITICAL)
- Output: colored table (default) or JSON (`--json`)
- Supports `--collector <name>` to run a single collector

**Status mode** (`nfs_monitor status`):
- No engine instantiation
- Reads `/proc/mounts` and `/proc/self/mountstats` directly
- Prints mount summary with version, transport, RPC stats

## 4. Collector Design

### 4.1 Collector Interface

All collectors extend `BaseCollector` (ABC):

```python
class BaseCollector(ABC):
    name: str                          # Unique identifier
    cfg: Config                        # Full application config
    _section: dict                     # Collector-specific config section
    _prev_state: dict[str, Any]        # Per-mount state for delta calculations

    @property
    def enabled(self) -> bool           # Checks config

    @abstractmethod
    def collect(self) -> list[Finding]  # Execute one collection cycle
```

Each collector independently calls `parse_proc_mounts()` to discover current mounts. There is no centralized mount list passed from the engine. This means:
- Mounts that appear mid-cycle are picked up immediately
- Mounts that disappear are silently dropped
- Each collector can filter/group mounts as needed (e.g., network deduplicates by server)

### 4.2 Mount Health Collector

**Data source:** `/proc/mounts`, `os.stat()`
**Checks:**

1. **Accessibility** — `stat()` each mount point
   - ESTALE → ERROR (stale file handle)
   - EIO / ETIMEDOUT → ERROR (I/O failure)
   - EACCES → WARNING (permission issue)
2. **Read-only detection** — Flags unexpected `ro` option
3. **Option drift** — Compares current mount options against configured baselines in `mount_baselines`
4. **NFSv4 security info** — Notes when v4 mounts use AUTH_SYS (`sec=sys`) instead of Kerberos

### 4.3 RPC Stats Collector

**Data source:** `/proc/mounts`, `/proc/self/mountstats`

This collector cross-references both proc interfaces: `parse_proc_mounts()` provides precise NFS version, which is passed to `parse_mountstats(mounts=mounts)` for version-aware analysis.

**Checks:**

1. **Retransmit rate** — `(retransmits / total_ops) * 100` vs configurable threshold (default 5%)
2. **Timeout delta** — Compares retransmit count against previous cycle via `_prev_state`; spike above threshold (default 10) → ERROR
3. **Per-operation latency** — Flags ops with avg RTT > 200ms or avg execute > 500ms
4. **Per-operation errors/retrans** — Flags ops with errors > 0 or retrans rate > 5%
5. **NFSv4 session ops** — Errors on SETCLIENTID, EXCHANGE_ID, CREATE_SESSION → ERROR (broken session)
6. **NFSv4.1 SEQUENCE** — Errors indicate slot table exhaustion → WARNING
7. **DELEGRETURN latency** — Avg > 500ms indicates slow delegation returns → WARNING
8. **v4 stateful op summary** — INFO snapshot includes OPEN, CLOSE, DELEGRETURN, LOCK, SEQUENCE counts

### 4.4 I/O Latency Collector

**Data source:** Filesystem probes

1. **stat() probe** (always enabled) — Measures `os.stat()` latency on each mount
   - < `warning_ms` (500) → INFO
   - >= `warning_ms` → WARNING
   - >= `error_ms` (2000) → ERROR
2. **write() probe** (opt-in via `write_probe: true`) — Creates temp file, writes, fsyncs, deletes
   - Same threshold logic as stat probe
   - Requires write permission on mount

### 4.5 Kernel Log Collector

**Data source:** `dmesg --time-format=raw --nopager`

Maintains a `_last_seen_ts` high-water mark to avoid re-reporting messages across cycles.

**Pattern categories:**
- General NFS: server not responding, stale file handle, timeout, retransmit, EIO, ESTALE
- NFSv4 delegation: recalled, revoked, returning
- NFSv4 lease: expired, state expired
- NFSv4.1+ session: reset, not found, slot table, sequence error
- NFSv4 state: reclaim, recovery
- RDMA: xprtrdma, rpcrdma, RDMA disconnect, RDMA transport, svcrdma

**Severity classification:**
- ERROR: not responding, timed out, ESTALE, lease expired, delegation revoked, session not found, RDMA disconnect
- WARNING: retransmit, permission denied, delegation recalled, state recovery, session reset, slot table, xprtrdma, RDMA connect

### 4.6 Network Reachability Collector

**Data source:** TCP connect probes via `socket`

Deduplicates servers across mounts and tracks NFS versions and transports per server.

**Port selection logic:**

| Port | When probed | Severity on failure |
|------|-------------|---------------------|
| 2049 | TCP mounts present (skipped for RDMA-only servers) | ERROR |
| 111 | NFSv3 mounts present (skipped for v4-only) | ERROR |
| 20049 | RDMA mounts present (configurable via `rdma_port`) | WARNING |

Port 20049 failures are WARNING rather than ERROR because the NFS/RDMA service may not expose a TCP control channel.

### 4.7 Permission Error Collector

**Data source:** journald (`journalctl`) or syslog (`/var/log/messages`)

**Patterns matched:**
- General: permission denied, access denied, operation not permitted, EACCES, EPERM
- RPC auth: auth rejected, auth failed
- Mount errors: mount.nfs access/permission denied
- NFSv4: nfs4 denied, WRONGSEC (wrong security flavor)
- Kerberos/GSS: GSS context failures, GSS expired tickets, security negotiation failures

**Deduplication:** Normalizes log lines by replacing all digits with `"N"`, then deduplicates by normalized form.

## 5. Alert System

### 5.1 AlertTracker

Located in `engine.py`, the AlertTracker processes every Finding before logging.

**Key:** `(collector_name, mount_point, event_first_50_chars)`

**Behavior:**

| Condition | Action |
|-----------|--------|
| Severity == INFO | Always pass through |
| Same key within `cooldown_seconds` (default 300) | Suppress (return None) |
| Consecutive ERROR/WARNING count >= `escalation_count` (default 3) | Escalate to CRITICAL, reset counter |
| Otherwise | Pass through at original severity |

**Reset triggers:**
- SIGHUP signal (via `systemctl reload nfs-monitor`)
- Programmatic call to `alert_tracker.reset()`

### 5.2 Escalation Example

```
Cycle 1: mount_health → ERROR "Stale file handle" on /mnt/data   → logged
Cycle 2: mount_health → ERROR "Stale file handle" on /mnt/data   → suppressed (cooldown)
  ... cooldown expires ...
Cycle 6: mount_health → ERROR "Stale file handle" on /mnt/data   → logged (count=2)
Cycle 7: mount_health → ERROR "Stale file handle" on /mnt/data   → suppressed (cooldown)
  ... cooldown expires ...
Cycle 11: mount_health → ERROR "Stale file handle" on /mnt/data  → ESCALATED to CRITICAL (count=3)
```

## 6. Configuration

### 6.1 Resolution Order

1. `--config` CLI flag
2. `NFS_MONITOR_CONFIG` environment variable
3. `/etc/nfs-monitor/nfs_monitor.yaml`
4. `~/.config/nfs-monitor/nfs_monitor.yaml`
5. Embedded defaults (always present as fallback)

User config is deep-merged over embedded defaults — only specified keys override.

### 6.2 Validation

Performed at load time with logged warnings:
- `poll_interval_seconds`: clamped to 10–600 range
- `logging.level`: must be one of DEBUG, INFO, WARNING, ERROR, CRITICAL

### 6.3 Key Configuration Options

```yaml
daemon:
  poll_interval_seconds: 60       # 10–600
  pid_file: /var/run/nfs-monitor.pid

logging:
  log_dir: /var/log/nfs-monitor
  log_file: nfs-monitor.json
  level: INFO
  max_bytes: 52428800             # 50 MB per file
  backup_count: 10
  stderr_echo: true

collectors:
  mount_health:
    enabled: true
    check_option_drift: true

  rpc_stats:
    enabled: true
    retransmit_pct_threshold: 5.0
    timeout_delta_threshold: 10

  io_latency:
    enabled: true
    warning_ms: 500
    error_ms: 2000
    probe_timeout: 5
    write_probe: false

  kernel_log:
    enabled: true
    dmesg_tail_lines: 200
    patterns: [...]               # 27 regex patterns (v3, v4, RDMA)

  network:
    enabled: true
    connect_timeout: 3
    ports: [2049, 111]
    rdma_port: 20049

  permission_errors:
    enabled: true
    log_source: journald
    lookback_seconds: 120

mount_baselines: {}               # Per-mount expected options

alerts:
  escalation_count: 3
  cooldown_seconds: 300
```

## 7. Logging

### 7.1 Format

Every log entry is a self-contained JSON object:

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

### 7.2 Rotation

- **Built-in:** `RotatingFileHandler` with configurable `max_bytes` (50 MB) and `backup_count` (10)
- **External:** logrotate config in `deploy/nfs-monitor.logrotate` — daily, 30 copies, compressed

## 8. Deployment

### 8.1 Requirements

- Python 3.10+
- PyYAML >= 6.0
- Linux (RHEL 8/9, Ubuntu 22.04+)
- Root privileges (for dmesg, journald access)

### 8.2 systemd Integration

The daemon runs as a `Type=simple` systemd service with:

- **Restart:** `on-failure`, 10s delay, max 5 restarts per 5 minutes
- **Security hardening:** `ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges=true`, `PrivateTmp=true`
- **Writable paths:** `/var/log/nfs-monitor`, `/var/run` only
- **Reload:** `ExecReload=/bin/kill -HUP $MAINPID` resets alert counters
- **Dependencies:** `After=network-online.target remote-fs.target nfs-client.target`

### 8.3 Installation

```bash
sudo bash deploy/install.sh     # Installs package, config, systemd unit, logrotate
sudo nfs_monitor.py check       # Verify single-pass diagnostics
sudo systemctl start nfs-monitor
sudo systemctl enable nfs-monitor
```

## 9. Protocol Support Matrix

| Feature | NFSv3 | NFSv4.0 | NFSv4.1 | NFSv4.2 | RDMA |
|---------|:-----:|:-------:|:-------:|:-------:|:----:|
| Mount discovery | Yes | Yes | Yes | Yes | Yes |
| Version detection | `"3"` | `"4.0"` | `"4.1"` | `"4.2"` | Any |
| Transport detection | tcp/udp | tcp | tcp | tcp | rdma |
| stat() probes | Yes | Yes | Yes | Yes | Yes |
| RPC retransmit/timeout | Yes | Yes | Yes | Yes | Yes |
| Per-op latency | Yes | Yes | Yes | Yes | Yes |
| Portmapper probe (111) | Yes | Skipped | Skipped | Skipped | Skipped |
| NFS port probe (2049) | Yes | Yes | Yes | Yes | Skipped* |
| RDMA port probe (20049) | N/A | N/A | N/A | N/A | Yes |
| Session op checks | N/A | SETCLIENTID | EXCHANGE_ID, SEQUENCE | EXCHANGE_ID, SEQUENCE | Same |
| Delegation checks | N/A | DELEGRETURN | DELEGRETURN | DELEGRETURN | Same |
| Kernel log (dmesg) | Yes | Yes + v4 patterns | Yes + session patterns | Yes | Yes + RDMA patterns |
| Permission/auth errors | Yes | Yes + WRONGSEC, GSS | Yes | Yes | Yes |
| Security flavor info | N/A | sec= check | sec= check | sec= check | sec= check |

*TCP/2049 is skipped for RDMA-only servers; probed on TCP/20049 instead.

## 10. Extensibility

### Adding a New Collector

1. Create `collectors/my_collector.py`
2. Subclass `BaseCollector`, set `name = "my_collector"`
3. Implement `collect() -> list[Finding]`
4. Add the class to `_COLLECTOR_CLASSES` in `engine.py`
5. Add a config section under `collectors:` in `nfs_monitor.yaml`

The collector will automatically be instantiated, checked for `enabled`, and called each cycle.

### Planned: OneFS API Collector

A reserved `onefs_api` config section exists for a future collector that queries the PowerScale REST API for server-side diagnostics (export policy, quota usage, cluster health). This would complement the client-side view.

## 11. Security Considerations

- **Root required:** The daemon needs root for `dmesg` and `journalctl` access. systemd hardening limits the blast radius.
- **Read-only by default:** No writes to NFS mounts unless `write_probe: true` is explicitly configured.
- **No credentials in config:** The OneFS API section uses `password_env` (environment variable reference) rather than inline secrets.
- **No network listeners:** The tool only makes outbound TCP connections for reachability probes. It does not open any server sockets.
- **Log file permissions:** Created with mode 750; logrotate creates with 0640 root:root.
