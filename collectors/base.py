"""
Base collector interface and shared data types.

Every monitoring collector inherits from ``BaseCollector`` and implements
the ``collect()`` coroutine. Findings are reported as ``Finding`` objects
which are serialised to structured JSON by the logging layer.
"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from utils.config import Config


class Severity(str, Enum):
    """Finding severity levels, ordered by increasing urgency."""

    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


@dataclass(slots=True)
class Finding:
    """
    A single diagnostic observation from a collector.

    Attributes:
        collector:    Name of the originating collector.
        severity:     Severity level.
        event:        Short, human-readable event description.
        mount_point:  Affected mount point (if applicable).
        server:       NFS server address (if applicable).
        data:         Arbitrary structured payload for deep inspection.
        ts:           Unix epoch timestamp (auto-filled).
    """

    collector: str
    severity: Severity
    event: str
    mount_point: str = ""
    server: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


class BaseCollector(ABC):
    """
    Abstract base class for all monitoring collectors.

    Subclasses must:
        1. Set ``name`` as a class variable.
        2. Implement ``collect()`` returning a list of Findings.
    """

    name: str = "base"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self._section = cfg.collector_cfg(self.name)
        self.logger = logging.getLogger(f"nfs_monitor.{self.name}")
        # Per-mount state for delta calculations between cycles
        self._prev_state: dict[str, Any] = {}

    @property
    def enabled(self) -> bool:
        return self._section.get("enabled", False)

    @abstractmethod
    def collect(self) -> list[Finding]:
        """Execute one collection cycle and return findings."""
        ...

    # ── Helpers ───────────────────────────────────────────────────────────
    def _info(self, event: str, **kwargs: Any) -> Finding:
        return Finding(collector=self.name, severity=Severity.INFO, event=event, **kwargs)

    def _warn(self, event: str, **kwargs: Any) -> Finding:
        return Finding(collector=self.name, severity=Severity.WARNING, event=event, **kwargs)

    def _error(self, event: str, **kwargs: Any) -> Finding:
        return Finding(collector=self.name, severity=Severity.ERROR, event=event, **kwargs)

    def _critical(self, event: str, **kwargs: Any) -> Finding:
        return Finding(collector=self.name, severity=Severity.CRITICAL, event=event, **kwargs)
