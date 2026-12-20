"""Defang and refang indicator text.

Analysts share indicators in defanged form (hxxp://, example[.]com, [@]) so
that mail clients and browsers do not turn them into live links. iocforge
refangs input before extraction and can defang or refang text on request.
"""

from __future__ import annotations

import re

SCHEME_DEFANG = (
    (re.compile(r"https://", re.I), "hxxps://"),
    (re.compile(r"http://", re.I), "hxxp://"),
    (re.compile(r"ftp://", re.I), "fxp://"),
)

# Display labels for markers found in raw input.
MARKER_PATTERNS = (
    ("hxxp", re.compile(r"hxxps?", re.I)),
    ("fxp", re.compile(r"fxp://", re.I)),
    ("[.]", re.compile(r"\[\.\]")),
    ("(.)", re.compile(r"\(\.\)")),
    ("{.}", re.compile(r"\{\.\}")),
    ("[dot]", re.compile(r"\[dot\]", re.I)),
    ("[@]", re.compile(r"\[@\]|\(@\)|\[at\]", re.I)),
    ("[:]", re.compile(r"\[:\]")),
    ("[://]", re.compile(r"\[://\]")),
    ("[//]", re.compile(r"\[//\]")),
)


def defang(text: str) -> str:
    """Return text with schemes, '@' and dots replaced by safe forms."""
    result = text
    for pattern, replacement in SCHEME_DEFANG:
        result = pattern.sub(replacement, result)
    result = result.replace("@", "[@]")
    result = result.replace(".", "[.]")
    return result


def refang(text: str) -> str:
    """Undo common defanging tricks so indicators can be parsed."""
    result = text
    replacements = (
        (r"\[\.\]|\(\.\)|\{\.\}", "."),
        (r"\[dot\]|\(dot\)|\{dot\}", "."),
        (r"\[@\]|\(@\)|\[at\]|\(at\)", "@"),
        (r"\[:\]", ":"),
        (r"\[://\]", "://"),
        (r"\[//\]", "//"),
        (r"\[/\s*/\s*\]", "//"),
    )
    for pattern, replacement in replacements:
        result = re.sub(pattern, replacement, result, flags=re.I)
    result = re.sub(r"hxxps://", "https://", result, flags=re.I)
    result = re.sub(r"hxxp://", "http://", result, flags=re.I)
    result = re.sub(r"fxp://", "ftp://", result, flags=re.I)
    return result


def defang_markers(text: str) -> tuple[str, ...]:
    """Return sorted labels of every defang marker present in text."""
    found = [label for label, pattern in MARKER_PATTERNS if pattern.search(text)]
    return tuple(sorted(set(found)))
