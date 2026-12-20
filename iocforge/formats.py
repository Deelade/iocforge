"""Report renderers for iocforge: text, JSON and CSV, plus rule listing."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from . import __version__
from .models import SEVERITIES, TYPES, ExtractResult, Rule
from .rules import RULES

FORMATS = ("text", "json", "csv")


def _type_summary(by_type: dict[str, int]) -> str:
    return ", ".join(f"{name} {by_type[name]}" for name in TYPES)


def _finding_count(count: int) -> str:
    return f"{count} finding" if count == 1 else f"{count} findings"


def _indicator_count(count: int) -> str:
    return f"{count} indicator" if count == 1 else f"{count} indicators"


def format_text(result: ExtractResult) -> str:
    """Human readable report: summary, indicator list and finding blocks."""
    summary = result.summary()
    findings = summary["findings"]
    header = (
        f"iocforge {__version__}: {result.source} - "
        f"{_indicator_count(summary['indicators'])} ({_type_summary(summary['by_type'])}), "
        f"{_finding_count(findings['total'])} "
        f"(critical {findings['critical']}, high {findings['high']}, "
        f"medium {findings['medium']}, low {findings['low']})"
    )
    lines = [header, "", "Indicators:"]
    if not result.indicators:
        lines.append("  (none)")
    for indicator in result.indicators:
        suffix = f" (x{indicator.count})" if indicator.count > 1 else ""
        lines.append(f"  {indicator.type:<6} {indicator.value}{suffix}")
    lines.append("")
    if not result.findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    lines.append("Findings:")
    for finding in result.findings:
        lines.append("")
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} - "
            f"{finding.indicator_type} {finding.indicator}"
        )
        lines.append(f"  {finding.detail}")
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: ExtractResult) -> dict[str, Any]:
    summary = result.summary()
    finding_counts = summary["findings"]
    return {
        "tool": "iocforge",
        "version": __version__,
        "source": result.source,
        "summary": {
            "indicators": summary["indicators"],
            "by_type": {name: summary["by_type"][name] for name in TYPES},
            "findings": {
                "total": finding_counts["total"],
                **{severity: finding_counts[severity] for severity in SEVERITIES},
            },
        },
        "indicators": [indicator.to_dict() for indicator in result.indicators],
        "findings": [finding.to_dict() for finding in result.findings],
    }


def format_json(result: ExtractResult) -> str:
    return json.dumps(build_report(result), indent=2) + "\n"


def format_csv(result: ExtractResult) -> str:
    """CSV with one row per indicator: type, value, count. Findings are not included."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["type", "value", "count"])
    for indicator in result.indicators:
        writer.writerow([indicator.type, indicator.value, indicator.count])
    return buffer.getvalue()


def render(result: ExtractResult, fmt: str) -> str:
    """Render a result in the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    if fmt == "csv":
        return format_csv(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every annotation rule."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
