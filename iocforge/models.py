"""Data models shared by the iocforge modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
TYPES = ("ipv4", "domain", "url", "email", "md5", "sha1", "sha256", "cve")
TYPE_INDEX = {name: index for index, name in enumerate(TYPES)}


class IocError(Exception):
    """Raised when an input cannot be read or an indicator type is unknown."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one annotation rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str


@dataclass(frozen=True)
class Indicator:
    """One normalized, deduplicated indicator found in the input."""

    type: str
    value: str
    count: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "value": self.value, "count": self.count}


@dataclass(frozen=True)
class Finding:
    """One rule hit on one indicator (or on the whole input)."""

    rule_id: str
    severity: str
    indicator_type: str
    indicator: str
    title: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "indicator_type": self.indicator_type,
            "indicator": self.indicator,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class ExtractResult:
    """Indicators and findings extracted from one input text."""

    source: str
    indicators: tuple[Indicator, ...] = field(default_factory=tuple)
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, Any]:
        by_type: dict[str, int] = {name: 0 for name in TYPES}
        for indicator in self.indicators:
            by_type[indicator.type] += 1
        finding_counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            finding_counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return {
            "indicators": len(self.indicators),
            "by_type": by_type,
            "findings": finding_counts,
        }
