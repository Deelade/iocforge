"""Indicator extractors for iocforge.

Each extractor takes already-refanged text and returns (start, value) pairs
(hashes return (start, type, value)) so the engine can skip indicators nested
inside a URL, an email address or a domain, and count duplicates by span.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

# Small embedded TLD allowlist keeps file names such as report.txt, main.py or
# setup.json from being reported as domains.
TLDS = frozenset(
    """
    com net org edu gov mil int info biz io co us uk ca de fr au in ru cn jp br nl it es se ch eu me
    tv cc app dev cloud online site website tech store shop xyz top club live pro life world today
    email news blog link click zip mov tk ml ga cf gq work buzz ai gg sh ly to be at pl ua kz ir tr
    vn id pk ng za mx ar cl kr hk sg nz ie pt gr cz ro hu no fi dk sk bg hr rs lt lv ee is lu
    """.split()
)

_TLD_ALT = "|".join(sorted(TLDS, key=len, reverse=True))
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"

URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'`]+")
EMAIL_RE = re.compile(
    r"(?i)(?<![a-z0-9._%+-])([a-z0-9._%+-]+@(?:" + _LABEL + r"\.)+(?:" + _TLD_ALT + r"))(?![a-z0-9-])"
)
DOMAIN_RE = re.compile(
    r"(?i)(?<![@\w.-])((?:" + _LABEL + r"\.)+(?:" + _TLD_ALT + r"))(?![a-z0-9-])"
)
IPV4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
HASH_RE = re.compile(r"(?<![0-9A-Za-z])([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9A-Za-z])")
CVE_RE = re.compile(r"(?i)(?<![a-z0-9])CVE-(\d{4})-(\d{4,7})(?![a-z0-9])")
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
TRAILING_PUNCTUATION = ".,;:!?'\"`"


def _overlaps(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < span_end and end > span_start for span_start, span_end in spans)


def _trim_url(value: str) -> str:
    """Strip sentence punctuation and unbalanced closing brackets from a URL."""
    while value and value[-1] in TRAILING_PUNCTUATION:
        value = value[:-1]
    for open_char, close_char in (("(", ")"), ("[", "]"), ("{", "}")):
        while value.endswith(close_char) and value.count(close_char) > value.count(open_char):
            value = value[:-1]
    return value


def _valid_hostname(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[a-z0-9-]+", label, re.I):
            return False
    return True


def _valid_local_part(local: str) -> bool:
    if not local or len(local) > 64:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    return re.fullmatch(r"[a-z0-9._%+-]+", local, re.I) is not None


def extract_urls(text: str) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for match in URL_RE.finditer(text):
        value = _trim_url(match.group(0))
        if not value:
            continue
        try:
            parsed = urlsplit(value)
        except ValueError:
            continue
        if parsed.scheme.lower() not in ("http", "https", "ftp"):
            continue
        host = (parsed.hostname or "").lower()
        if "." not in host and ":" not in host:
            continue
        if not _valid_hostname(host):
            continue
        found.append((match.start(), value))
    return found


def extract_emails(text: str, blocked: list[tuple[int, int]] | None = None) -> list[tuple[int, str]]:
    blocked = blocked or []
    found: list[tuple[int, str]] = []
    for match in EMAIL_RE.finditer(text):
        start, end = match.start(1), match.end(1)
        if _overlaps(start, end, blocked):
            continue
        value = match.group(1)
        local, _, domain = value.partition("@")
        if not _valid_local_part(local):
            continue
        if not _valid_hostname(domain.lower()):
            continue
        found.append((start, value.lower()))
    return found


def extract_domains(text: str, blocked: list[tuple[int, int]] | None = None) -> list[tuple[int, str]]:
    blocked = blocked or []
    found: list[tuple[int, str]] = []
    for match in DOMAIN_RE.finditer(text):
        start, end = match.start(1), match.end(1)
        if _overlaps(start, end, blocked):
            continue
        value = match.group(1).lower()
        labels = value.split(".")
        if any(len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
            continue
        if labels[-1] not in TLDS:
            continue
        found.append((start, value))
    return found


def extract_ipv4(text: str, blocked: list[tuple[int, int]] | None = None) -> list[tuple[int, str]]:
    blocked = blocked or []
    found: list[tuple[int, str]] = []
    for match in IPV4_RE.finditer(text):
        start, end = match.start(1), match.end(1)
        if _overlaps(start, end, blocked):
            continue
        value = match.group(1)
        octets = value.split(".")
        if any(len(octet) > 1 and octet.startswith("0") for octet in octets):
            continue
        try:
            if any(int(octet) > 255 for octet in octets):
                continue
        except ValueError:  # pragma: no cover - regex guarantees digits
            continue
        found.append((start, value))
    return found


def extract_hashes(text: str, blocked: list[tuple[int, int]] | None = None) -> list[tuple[int, str, str]]:
    blocked = blocked or []
    found: list[tuple[int, str, str]] = []
    for match in HASH_RE.finditer(text):
        start, end = match.start(1), match.end(1)
        if _overlaps(start, end, blocked):
            continue
        value = match.group(1).lower()
        found.append((start, HASH_TYPES[len(value)], value))
    return found


def extract_cves(text: str, blocked: list[tuple[int, int]] | None = None) -> list[tuple[int, str]]:
    blocked = blocked or []
    found: list[tuple[int, str]] = []
    for match in CVE_RE.finditer(text):
        start, end = match.start(0), match.end(0)
        if _overlaps(start, end, blocked):
            continue
        found.append((start, f"CVE-{match.group(1)}-{match.group(2)}"))
    return found
