"""Extraction engine: refang, extract, deduplicate and annotate indicators."""

from __future__ import annotations

from .extractors import (
    extract_cves,
    extract_domains,
    extract_emails,
    extract_hashes,
    extract_ipv4,
    extract_urls,
)
from .models import (
    TYPE_INDEX,
    TYPES,
    ExtractResult,
    Finding,
    Indicator,
)
from .refang import defang_markers, refang
from .rules import annotate, defanged_finding


def extract_text(
    text: str,
    source: str = "<text>",
    types: tuple[str, ...] | list[str] | None = None,
) -> ExtractResult:
    """Extract indicators from text and annotate them.

    ``types`` limits the returned indicators and findings to the given types.
    Duplicate counts are always measured on the full input.
    """
    raw = text or ""
    selected = set(types) if types else set(TYPES)
    unknown = sorted(selected - set(TYPES))
    if unknown:
        raise ValueError(f"unknown indicator type: {', '.join(unknown)}")

    markers = defang_markers(raw)
    work = refang(raw)

    url_matches = extract_urls(work)
    url_spans = [(start, start + len(value)) for start, value in url_matches]

    email_matches = extract_emails(work, url_spans)
    email_spans = [(start, start + len(value)) for start, value in email_matches]

    domain_matches = extract_domains(work, url_spans + email_spans)
    domain_spans = [(start, start + len(value)) for start, value in domain_matches]

    ipv4_matches = extract_ipv4(work, url_spans + email_spans + domain_spans)
    hash_matches = extract_hashes(work, url_spans)
    cve_matches = extract_cves(work, url_spans)

    matches: list[tuple[int, str, str]] = []
    matches += [(start, "url", value) for start, value in url_matches]
    matches += [(start, "email", value) for start, value in email_matches]
    matches += [(start, "domain", value) for start, value in domain_matches]
    matches += [(start, "ipv4", value) for start, value in ipv4_matches]
    matches += [(start, hash_type, value) for start, hash_type, value in hash_matches]
    matches += [(start, "cve", value) for start, value in cve_matches]
    matches.sort(key=lambda item: (item[0], TYPE_INDEX[item[1]], item[2]))

    grouped: dict[tuple[str, str], list] = {}
    for _start, indicator_type, value in matches:
        key = (indicator_type, value.lower())
        if key in grouped:
            grouped[key][1] += 1
        else:
            grouped[key] = [value, 1]

    indicators: list[Indicator] = []
    for (indicator_type, _key), (value, count) in grouped.items():
        if indicator_type not in selected:
            continue
        indicators.append(Indicator(type=indicator_type, value=value, count=count))
    indicators.sort(key=lambda ind: (TYPE_INDEX[ind.type], ind.value.lower()))

    findings: list[Finding] = []
    for indicator in indicators:
        findings.extend(annotate(indicator))
    if markers:
        findings.append(defanged_finding(markers))
    findings.sort(key=lambda f: (-{"critical": 4, "high": 3, "medium": 2, "low": 1}[f.severity], f.rule_id, f.indicator_type, f.indicator.lower()))

    return ExtractResult(
        source=source,
        indicators=tuple(indicators),
        findings=tuple(findings),
    )
