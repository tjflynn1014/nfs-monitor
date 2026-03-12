"""
Configuration loader with validation, defaults, and hot-reload support.
"""

from __future__ import annotations

import copy
import logging
import os
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

# ── Embedded defaults (mirrors the shipped YAML) ─────────────────────────────
_DEFAULTS: dict[str, Any] = {
    "daemon": {
        "poll_interval_seconds": 60,
        "pid_file": "/var/run/nfs-monitor.pid",
        "shutdown_timeout": 10,
    },
    "logging": {
        "log_dir": "/var/log/nfs-monitor",
        "log_file": "nfs-monitor.json",
        "level": "INFO",
        "max_bytes": 52_428_800,
        "backup_count": 10,
        "stderr_echo": True,
    },
    "collectors": {
        "mount_health": {"enabled": True, "check_option_drift": True},
        "rpc_stats": {
            "enabled": True,
            "retransmit_pct_threshold": 5.0,
            "timeout_delta_threshold": 10,
        },
        "io_latency": {
            "enabled": True,
            "warning_ms": 500,
            "error_ms": 2000,
            "probe_timeout": 5,
            "write_probe": False,
        },
        "kernel_log": {
            "enabled": True,
            "dmesg_tail_lines": 200,
            "patterns": [
                "nfs.*server.*not responding",
                "nfs.*stale file handle",
                "nfs.*timed out",
                "RPC.*timeout",
            ],
        },
        "network": {
            "enabled": True,
            "connect_timeout": 3,
            "ports": [2049, 111],
        },
        "permission_errors": {
            "enabled": True,
            "log_source": "journald",
            "lookback_seconds": 120,
        },
    },
    "mount_baselines": {},
    "onefs_api": {"enabled": False},
    "alerts": {
        "escalation_count": 3,
        "cooldown_seconds": 300,
    },
}

# ── Paths searched in order ───────────────────────────────────────────────────
_SEARCH_PATHS = [
    Path("/etc/nfs-monitor/nfs_monitor.yaml"),
    Path("/etc/nfs-monitor/nfs_monitor.yml"),
    Path.home() / ".config" / "nfs-monitor" / "nfs_monitor.yaml",
]


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge *override* into a copy of *base*."""
    merged = copy.deepcopy(base)
    for key, val in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(val, dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def _validate(cfg: dict) -> list[str]:
    """Return a list of warnings/errors (empty = valid)."""
    issues: list[str] = []
    interval = cfg.get("daemon", {}).get("poll_interval_seconds", 60)
    if not isinstance(interval, (int, float)) or interval < 10:
        issues.append(
            f"daemon.poll_interval_seconds={interval} is below minimum (10). "
            "Will clamp to 10."
        )
    if interval > 600:
        issues.append(
            f"daemon.poll_interval_seconds={interval} exceeds 600. "
            "Will clamp to 600."
        )
    level = cfg.get("logging", {}).get("level", "INFO")
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        issues.append(f"logging.level='{level}' is invalid. Falling back to INFO.")
    return issues


class Config:
    """Immutable-ish configuration holder with dict-like access."""

    __slots__ = ("_data", "_path")

    def __init__(self, data: dict[str, Any], path: Path | None = None) -> None:
        self._data = data
        self._path = path

    # ── dict-style access ─────────────────────────────────────────────────
    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    @property
    def raw(self) -> dict[str, Any]:
        return copy.deepcopy(self._data)

    @property
    def source_path(self) -> Path | None:
        return self._path

    # ── Convenience accessors ─────────────────────────────────────────────
    @property
    def poll_interval(self) -> int:
        val = self._data["daemon"]["poll_interval_seconds"]
        return max(10, min(600, int(val)))

    @property
    def log_dir(self) -> Path:
        return Path(self._data["logging"]["log_dir"])

    @property
    def log_file(self) -> Path:
        return self.log_dir / self._data["logging"]["log_file"]

    @property
    def log_level(self) -> str:
        lvl = self._data["logging"]["level"]
        if lvl in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            return lvl
        return "INFO"

    def collector_cfg(self, name: str) -> dict[str, Any]:
        return self._data.get("collectors", {}).get(name, {"enabled": False})

    def is_collector_enabled(self, name: str) -> bool:
        return self.collector_cfg(name).get("enabled", False)


def load_config(path: str | Path | None = None) -> Config:
    """
    Load configuration from YAML, merging over embedded defaults.

    Resolution order:
        1. Explicit *path* argument
        2. ``NFS_MONITOR_CONFIG`` environment variable
        3. Well-known search paths
        4. Embedded defaults only (no file)
    """
    resolved: Path | None = None

    if path is not None:
        resolved = Path(path)
    elif env := os.environ.get("NFS_MONITOR_CONFIG"):
        resolved = Path(env)
    else:
        for candidate in _SEARCH_PATHS:
            if candidate.is_file():
                resolved = candidate
                break

    if resolved is not None and resolved.is_file():
        logger.info("Loading config from %s", resolved)
        with open(resolved) as fh:
            user_data = yaml.safe_load(fh) or {}
        merged = _deep_merge(_DEFAULTS, user_data)
    else:
        if resolved is not None:
            logger.warning("Config file %s not found; using defaults.", resolved)
        else:
            logger.info("No config file found; using embedded defaults.")
        merged = copy.deepcopy(_DEFAULTS)
        resolved = None

    for issue in _validate(merged):
        logger.warning("Config validation: %s", issue)

    return Config(merged, resolved)
