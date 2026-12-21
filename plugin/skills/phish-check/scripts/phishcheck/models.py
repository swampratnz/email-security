"""Core data types shared by the parser, analyzers and report."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    """One piece of evidence about a message.

    ``id`` is a stable machine-readable identifier (e.g. ``auth.dmarc_fail``) so that
    downstream tools, tests and the Claude skill can rely on it. ``title`` and
    ``detail`` are for people.
    """

    id: str
    category: str
    severity: Severity
    title: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity.label,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
        }
