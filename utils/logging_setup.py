"""
Structured JSON logging with rotation and optional stderr echo.

Every log record is a single JSON line containing:
    timestamp, level, collector, event, data, hostname
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from utils.config import Config


class _JSONFormatter(logging.Formatter):
    """Formats each record as a single JSON line."""

    _hostname = socket.gethostname()

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "collector": getattr(record, "collector", record.name),
            "event": record.getMessage(),
            "hostname": self._hostname,
        }
        # Attach structured payload if the caller passed `extra={"data": ...}`
        if hasattr(record, "data"):
            entry["data"] = record.data
        if record.exc_info and record.exc_info[1] is not None:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def setup_logging(cfg: Config) -> logging.Logger:
    """
    Configure the root ``nfs_monitor`` logger hierarchy.

    Returns the top-level logger. Collectors obtain children via
    ``logging.getLogger("nfs_monitor.<name>")``.
    """
    log_dir: Path = cfg.log_dir
    log_dir.mkdir(parents=True, exist_ok=True)

    root_logger = logging.getLogger("nfs_monitor")
    root_logger.setLevel(cfg.log_level)
    root_logger.handlers.clear()

    # ── Rotating JSON file handler ────────────────────────────────────────
    file_handler = logging.handlers.RotatingFileHandler(
        filename=str(cfg.log_file),
        maxBytes=cfg["logging"]["max_bytes"],
        backupCount=cfg["logging"]["backup_count"],
    )
    file_handler.setFormatter(_JSONFormatter())
    root_logger.addHandler(file_handler)

    # ── Optional stderr echo (foreground / debug) ─────────────────────────
    if cfg["logging"].get("stderr_echo", False):
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setFormatter(_JSONFormatter())
        root_logger.addHandler(stderr_handler)

    return root_logger


def get_collector_logger(name: str) -> logging.Logger:
    """Return a child logger that auto-tags records with the collector name."""
    child = logging.getLogger(f"nfs_monitor.{name}")
    # Inject the collector name into every record from this logger.
    old_factory = logging.getLogRecordFactory()

    def _factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = old_factory(*args, **kwargs)
        if not hasattr(record, "collector"):
            record.collector = name  # type: ignore[attr-defined]
        return record

    # NOTE: We set the factory globally — but the collector field is
    # overridden per-record only when missing, so this is safe.
    logging.setLogRecordFactory(_factory)
    return child
