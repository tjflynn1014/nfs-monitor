# NFS Monitor — Workflow Diagrams

## System Overview

```mermaid
graph TB
    subgraph "Linux Client Host"
        CLI["nfs_monitor.py<br/>(CLI Entry Point)"]
        Engine["MonitorEngine<br/>(Orchestrator)"]
        AT["AlertTracker<br/>(Escalation + Cooldown)"]
        Logger["JSON Logger<br/>(Rotating File)"]

        subgraph "Collectors"
            MH["Mount Health"]
            RPC["RPC Stats"]
            IOL["I/O Latency"]
            KL["Kernel Log"]
            NET["Network"]
            PE["Permission Errors"]
        end

        subgraph "Data Sources"
            PM["/proc/mounts"]
            MS["/proc/self/mountstats"]
            DM["dmesg"]
            JD["journald / syslog"]
            FS["Filesystem<br/>(stat / write probes)"]
            TCP["TCP Sockets"]
        end

        subgraph "NFS Mounts"
            M1["/mnt/data<br/>v3/tcp"]
            M2["/mnt/home<br/>v4.1/tcp"]
            M3["/mnt/fast<br/>v4.2/rdma"]
        end

        CLI --> Engine
        Engine --> AT
        Engine --> Logger

        Engine --> MH
        Engine --> RPC
        Engine --> IOL
        Engine --> KL
        Engine --> NET
        Engine --> PE

        MH --> PM
        MH --> FS
        RPC --> PM
        RPC --> MS
        IOL --> FS
        KL --> DM
        NET --> TCP
        PE --> JD

        FS --> M1
        FS --> M2
        FS --> M3
    end

    subgraph "PowerScale Cluster"
        NFS2049["NFS TCP :2049"]
        NFS20049["NFS RDMA :20049"]
        PM111["Portmapper :111"]
    end

    TCP --> NFS2049
    TCP --> NFS20049
    TCP --> PM111

    Logger --> LogFile["/var/log/nfs-monitor/<br/>nfs-monitor.json"]
    LogFile --> ELK["ELK / Splunk /<br/>Log Aggregator"]
```

## CLI Command Flow

```mermaid
flowchart TD
    Start([nfs_monitor.py]) --> Parse["Parse CLI args<br/>(argparse)"]
    Parse --> Dispatch{Command?}

    Dispatch -->|daemon| DRoot{Root?}
    DRoot -->|No| Err1["EXIT 1:<br/>Requires root"]
    DRoot -->|Yes| LoadCfg1["Load YAML Config"]
    LoadCfg1 --> SetupLog1["Setup JSON Logging"]
    SetupLog1 --> CreateEngine1["Create MonitorEngine"]
    CreateEngine1 --> RunDaemon["run_daemon()"]

    Dispatch -->|check| LoadCfg2["Load YAML Config"]
    LoadCfg2 --> FilterColl{--collector?}
    FilterColl -->|Yes| DisableOthers["Disable other collectors"]
    FilterColl -->|No| SetupLog2["Setup JSON Logging"]
    DisableOthers --> SetupLog2
    SetupLog2 --> CreateEngine2["Create MonitorEngine"]
    CreateEngine2 --> RunOnce["run_once()"]
    RunOnce --> Output{--json?}
    Output -->|Yes| JSONOut["Print JSON to stdout"]
    Output -->|No| TableOut["Print colored table to stderr"]
    JSONOut --> ExitCode
    TableOut --> ExitCode{Max severity?}
    ExitCode -->|CRITICAL| Exit2["EXIT 2"]
    ExitCode -->|ERROR| Exit1["EXIT 1"]
    ExitCode -->|Otherwise| Exit0["EXIT 0"]

    Dispatch -->|status| ReadMounts["parse_proc_mounts()"]
    ReadMounts --> ReadStats["parse_mountstats()"]
    ReadStats --> PrintSummary["Print mount summary table"]

    Dispatch -->|version| PrintVer["Print v1.2.0"]
```

## Daemon Polling Loop

```mermaid
sequenceDiagram
    participant SYS as systemd
    participant D as Daemon Loop
    participant E as MonitorEngine
    participant C as Collectors
    participant AT as AlertTracker
    participant L as JSON Logger

    SYS->>D: Start service
    D->>D: Install signal handlers
    D->>D: Write PID file

    loop Every poll_interval (default 60s)
        D->>E: run_once()

        loop For each enabled collector
            E->>C: collector.collect()
            C->>C: Read /proc/mounts
            C->>C: Run probes
            C-->>E: list[Finding]
        end

        loop For each Finding
            E->>AT: process(finding)
            alt INFO severity
                AT-->>E: Pass through
            else Cooldown active
                AT-->>E: None (suppress)
            else Consecutive errors >= threshold
                AT-->>E: Escalated to CRITICAL
            else Normal
                AT-->>E: Finding unchanged
            end
        end

        E->>L: Log all processed findings
        L->>L: Write JSON to rotating file

        D->>D: shutdown.wait(timeout=interval)
    end

    Note over D: SIGTERM/SIGINT received
    D->>D: Set shutdown event
    D->>D: Remove PID file
    D->>L: "Daemon stopped."
```

## Alert Escalation Flow

```mermaid
flowchart TD
    F([Finding arrives]) --> InfoCheck{Severity == INFO?}
    InfoCheck -->|Yes| PassThrough["Pass through unchanged"]

    InfoCheck -->|No| CooldownCheck{"Last alert for<br/>(collector, mount, event)<br/>within cooldown window?"}
    CooldownCheck -->|Yes| Suppress["Return None<br/>(suppress duplicate)"]

    CooldownCheck -->|No| IncrCount["Increment consecutive<br/>error count for key"]
    IncrCount --> EscCheck{"Count >= escalation_count<br/>(default 3)?"}
    EscCheck -->|Yes| Escalate["Escalate to CRITICAL<br/>Reset counter to 0"]
    EscCheck -->|No| Emit["Emit finding at<br/>original severity"]

    Escalate --> UpdateTS["Update last_alert timestamp"]
    Emit --> UpdateTS
    UpdateTS --> Return([Return Finding])

    Note1["SIGHUP resets<br/>all counters"] -.-> IncrCount
```

## Collector Data Flow

```mermaid
flowchart LR
    subgraph "Mount Discovery"
        PM["/proc/mounts"] --> Parser["parse_proc_mounts()"]
        Parser --> Mounts["list[NFSMount]<br/>server, export, mount_point,<br/>fs_type, options,<br/>nfs_version, transport"]
    end

    subgraph "Mount Health"
        Mounts --> MH_Loop["For each mount"]
        MH_Loop --> Stat["os.stat(mount_point)"]
        Stat --> |ESTALE| MH_Err1["ERROR: Stale handle"]
        Stat --> |EIO| MH_Err2["ERROR: I/O error"]
        Stat --> |EACCES| MH_Warn1["WARN: Permission denied"]
        Stat --> |OK| MH_OK["Check options"]
        MH_OK --> RO{"Read-only?"}
        RO -->|Yes| MH_Warn2["WARN: Read-only mount"]
        MH_OK --> Drift{"Option drift?"}
        Drift -->|Yes| MH_Warn3["WARN: Option drift"]
        MH_OK --> V4Sec{"v4 + sec=sys?"}
        V4Sec -->|Yes| MH_Info["INFO: AUTH_SYS on v4"]
    end

    subgraph "RPC Stats"
        Mounts --> MS_Parse["parse_mountstats(mounts)"]
        MS_Parse --> Stats["list[MountStats]"]
        Stats --> RPC_Loop["For each mount"]
        RPC_Loop --> Retrans{"retrans_pct ><br/>threshold?"}
        Retrans -->|Yes| RPC_Warn["WARN: High retransmit"]
        RPC_Loop --> Delta{"Timeout delta ><br/>threshold?"}
        Delta -->|Yes| RPC_Err["ERROR: Timeout spike"]
        RPC_Loop --> PerOp["Check per-op latency"]
        RPC_Loop --> V4Ops{"v4 mount?"}
        V4Ops -->|Yes| V4Check["Check session,<br/>delegation, sequence ops"]
    end

    subgraph "Network Probes"
        Mounts --> Dedup["De-duplicate by server"]
        Dedup --> ServerLoop["For each server"]
        ServerLoop --> PortLogic["Determine ports:<br/>2049 (TCP)<br/>111 (v3 only)<br/>20049 (RDMA)"]
        PortLogic --> Probe["TCP connect probe"]
        Probe -->|Success| NET_Info["INFO: Reachable"]
        Probe -->|Fail| NET_Err["ERROR/WARN: Unreachable"]
    end
```

## Network Probe Port Selection

```mermaid
flowchart TD
    Start([Server detected]) --> Classify["Classify mounts"]
    Classify --> V3{"Has NFSv3<br/>mounts?"}
    Classify --> RDMA{"Has RDMA<br/>mounts?"}
    Classify --> TCP{"Has TCP<br/>mounts?"}

    V3 -->|Yes| Port111["Probe TCP/111<br/>(portmapper)"]
    V3 -->|No| Skip111["Skip port 111"]

    TCP -->|Yes| Port2049["Probe TCP/2049<br/>(NFS)"]
    RDMA -->|Yes| RDMAOnly{"RDMA only?<br/>(no TCP mounts)"}
    RDMAOnly -->|Yes| Skip2049["Skip TCP/2049"]
    RDMAOnly -->|No| Port2049

    RDMA -->|Yes| Port20049["Probe TCP/20049<br/>(NFS/RDMA)"]
    RDMA -->|No| SkipRDMA["Skip RDMA port"]

    Port111 --> Collect["Collect findings"]
    Port2049 --> Collect
    Port20049 --> Collect
    Skip111 --> Collect
    Skip2049 --> Collect
    SkipRDMA --> Collect
```

## Configuration Resolution

```mermaid
flowchart TD
    Start([load_config]) --> Explicit{"--config<br/>flag provided?"}
    Explicit -->|Yes| LoadFile["Load specified file"]
    Explicit -->|No| EnvVar{"NFS_MONITOR_CONFIG<br/>env var set?"}
    EnvVar -->|Yes| LoadFile
    EnvVar -->|No| Search["Search well-known paths"]

    Search --> Path1["/etc/nfs-monitor/<br/>nfs_monitor.yaml"]
    Search --> Path2["~/.config/nfs-monitor/<br/>nfs_monitor.yaml"]

    Path1 -->|Found| LoadFile
    Path2 -->|Found| LoadFile
    Path1 -->|Not found| Path2
    Path2 -->|Not found| Defaults["Use embedded defaults only"]

    LoadFile --> Merge["Deep merge:<br/>user config over defaults"]
    Merge --> Validate["Validate config"]
    Defaults --> Validate
    Validate --> Config([Config object])
```

## Deployment Architecture

```mermaid
graph TB
    subgraph "Linux Client Node"
        subgraph "systemd"
            SVC["nfs-monitor.service<br/>(Type=simple, Restart=on-failure)"]
        end

        subgraph "NFS Monitor Process"
            Daemon["nfs_monitor daemon"]
        end

        subgraph "Security Sandbox"
            PS["ProtectSystem=strict"]
            PH["ProtectHome=true"]
            NP["NoNewPrivileges=true"]
            PT["PrivateTmp=true"]
        end

        subgraph "Filesystem"
            Cfg["/etc/nfs-monitor/<br/>nfs_monitor.yaml"]
            Logs["/var/log/nfs-monitor/<br/>nfs-monitor.json"]
            PID["/var/run/<br/>nfs-monitor.pid"]
        end

        subgraph "Log Management"
            LR["logrotate<br/>(daily, 30 copies, compress)"]
        end

        SVC --> Daemon
        Daemon --> Cfg
        Daemon --> Logs
        Daemon --> PID
        LR --> Logs
        PS --> Daemon
        PH --> Daemon
        NP --> Daemon
        PT --> Daemon
    end

    subgraph "Signal Handling"
        TERM["SIGTERM/SIGINT"] -->|Graceful shutdown| Daemon
        HUP["SIGHUP"] -->|Reset alert counters| Daemon
        HUP -.->|systemctl reload| SVC
    end
```
