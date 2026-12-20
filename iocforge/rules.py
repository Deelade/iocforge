"""Annotation rules for indicators extracted by iocforge."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from .models import Finding, Indicator, Rule

SUSPICIOUS_TLDS = frozenset(
    "zip mov top xyz click link tk ml ga cf gq work buzz".split()
)
EXECUTABLE_EXTENSIONS = frozenset(
    "exe dll scr js zip iso lnk ps1 hta bat cmd vbs jar 7z rar".split()
)
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
SPECIAL_NETWORKS = tuple(
    ipaddress.ip_network(net) for net in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16")
)
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)

RULES: tuple[Rule, ...] = (
    Rule(
        "IOC-001",
        "Private IPv4 address (RFC 1918)",
        "medium",
        "The address is in a private range (10/8, 172.16/12 or 192.168/16). It identifies an internal host and is not routable on the internet.",
        "Confirm the internal asset and keep private addresses out of external block lists.",
    ),
    Rule(
        "IOC-002",
        "Loopback, link-local or unspecified IPv4",
        "low",
        "The address is loopback (127/8), link-local (169.254/16) or unspecified (0/8). It is usually noise or a local service reference.",
        "Check the log source before escalating.",
    ),
    Rule(
        "IOC-003",
        "Documentation-range IPv4",
        "low",
        "The address is in a documentation range (192.0.2/24, 198.51.100/24 or 203.0.113/24) used in examples and sanitized logs.",
        "Treat as a placeholder, not a live host.",
    ),
    Rule(
        "IOC-004",
        "IP-literal URL",
        "medium",
        "The URL uses an IP address instead of a hostname. Phishing and malware payloads often skip DNS to hide the real host.",
        "Open the URL only in an isolated environment and check the IP in threat intelligence.",
    ),
    Rule(
        "IOC-005",
        "Punycode domain",
        "high",
        "A domain label starts with 'xn--' (punycode). Lookalike characters can make the domain appear to be a trusted brand.",
        "Decode the punycode and compare the domain with the brand it imitates.",
    ),
    Rule(
        "IOC-006",
        "Suspicious TLD",
        "medium",
        "The top-level domain is often abused in phishing and malware campaigns (zip, mov, top, xyz, click, link, tk, ml, ga, cf, gq, work, buzz).",
        "Add extra scrutiny to the sender, the content and the download path.",
    ),
    Rule(
        "IOC-007",
        "Userinfo in URL",
        "high",
        "The URL puts text and '@' before the host. Attackers use it to make a malicious host look like a trusted name.",
        "Read only the part after '@' as the real host.",
    ),
    Rule(
        "IOC-008",
        "Plain HTTP URL",
        "low",
        "The URL uses http:// and is not encrypted. Credentials and content can be read or changed in transit.",
        "Prefer https:// and verify the certificate when the site supports it.",
    ),
    Rule(
        "IOC-009",
        "Non-standard port in URL",
        "low",
        "The URL names a port other than 80 or 443. Alternate ports are common in malware staging and C2.",
        "Check the port against the expected service and block unusual outbound ports.",
    ),
    Rule(
        "IOC-010",
        "Executable or archive in URL path",
        "high",
        "The URL path ends with an executable or archive extension such as .exe, .ps1, .hta, .js, .dll, .zip, .iso or .lnk.",
        "Do not download. Submit the URL and any file to a sandbox for review.",
    ),
    Rule(
        "IOC-011",
        "Long domain",
        "low",
        "The domain or URL host is longer than 40 characters. Long hostnames are used to hide the real brand or bypass filters.",
        "Read the domain from the right and compare it with the expected brand.",
    ),
    Rule(
        "IOC-012",
        "Defanged input found",
        "low",
        "The input contains defanged markers such as hxxp, [.] or [@]. iocforge refanged the text before extraction.",
        "Keep sharing indicators defanged; no action needed.",
    ),
    Rule(
        "IOC-013",
        "Duplicate indicator",
        "low",
        "The same indicator appears more than once in the input. iocforge counted the occurrences and kept one entry.",
        "Use the count to spot repeated activity, then deduplicate before blocking.",
    ),
)
RULES_BY_ID = {rule.id: rule for rule in RULES}


def _finding(rule_id: str, indicator_type: str, indicator: str, detail: str) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        indicator_type=indicator_type,
        indicator=indicator,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
    )


def _url_parts(url: str):
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    return parsed, host, port


def _url_findings(indicator: Indicator) -> list[Finding]:
    findings: list[Finding] = []
    value = indicator.value
    parts = _url_parts(value)
    if parts is None:
        return findings
    parsed, host, port = parts

    if host:
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip:
            findings.append(_finding("IOC-004", "url", value, f"URL host {host} is an IP literal."))
        labels = host.split(".")
        if any(label.startswith("xn--") for label in labels):
            findings.append(_finding("IOC-005", "url", value, f"URL host {host} contains a punycode label."))
        if len(labels) > 1 and labels[-1] in SUSPICIOUS_TLDS:
            findings.append(_finding("IOC-006", "url", value, f"URL host {host} uses suspicious TLD '.{labels[-1]}'."))
        if len(host) > 40:
            findings.append(_finding("IOC-011", "url", value, f"URL host is {len(host)} characters long."))

    if "@" in parsed.netloc:
        findings.append(_finding("IOC-007", "url", value, "URL has userinfo before '@'; the host after '@' is the real destination."))
    if parsed.scheme.lower() == "http":
        findings.append(_finding("IOC-008", "url", value, "URL uses unencrypted http://."))
    if port is not None and port not in (80, 443):
        findings.append(_finding("IOC-009", "url", value, f"URL uses non-standard port {port}."))

    basename = parsed.path.rsplit("/", 1)[-1].lower()
    if "." in basename:
        extension = basename.rsplit(".", 1)[-1]
        if extension in EXECUTABLE_EXTENSIONS:
            findings.append(_finding("IOC-010", "url", value, f"URL path ends with executable or archive extension '.{extension}'."))
    return findings


def _domain_findings(indicator: Indicator) -> list[Finding]:
    findings: list[Finding] = []
    value = indicator.value
    labels = value.split(".")
    if any(label.startswith("xn--") for label in labels):
        findings.append(_finding("IOC-005", "domain", value, f"Domain {value} contains a punycode label."))
    if labels and labels[-1] in SUSPICIOUS_TLDS:
        findings.append(_finding("IOC-006", "domain", value, f"Domain {value} uses suspicious TLD '.{labels[-1]}'."))
    if len(value) > 40:
        findings.append(_finding("IOC-011", "domain", value, f"Domain is {len(value)} characters long."))
    return findings


def _ipv4_findings(indicator: Indicator) -> list[Finding]:
    findings: list[Finding] = []
    value = indicator.value
    try:
        address = ipaddress.ip_address(value)
    except ValueError:  # pragma: no cover - extractor validates addresses
        return findings
    if any(address in network for network in SPECIAL_NETWORKS):
        findings.append(_finding("IOC-002", "ipv4", value, f"{value} is loopback, link-local or unspecified."))
    elif any(address in network for network in DOCUMENTATION_NETWORKS):
        findings.append(_finding("IOC-003", "ipv4", value, f"{value} is in a documentation range."))
    elif any(address in network for network in PRIVATE_NETWORKS):
        findings.append(_finding("IOC-001", "ipv4", value, f"{value} is an RFC 1918 private address."))
    return findings


def annotate(indicator: Indicator) -> list[Finding]:
    """Return every finding that applies to one deduplicated indicator."""
    findings: list[Finding] = []
    if indicator.type == "url":
        findings.extend(_url_findings(indicator))
    elif indicator.type == "domain":
        findings.extend(_domain_findings(indicator))
    elif indicator.type == "ipv4":
        findings.extend(_ipv4_findings(indicator))
    if indicator.count > 1:
        findings.append(
            _finding(
                "IOC-013",
                indicator.type,
                indicator.value,
                f"Indicator appears {indicator.count} times in the input.",
            )
        )
    return findings


def defanged_finding(markers: tuple[str, ...]) -> Finding:
    """Build the single source-level finding for defanged input."""
    labels = ", ".join(markers) if markers else "defang markers"
    return _finding(
        "IOC-012",
        "input",
        "(input)",
        f"Input contains defanged indicators ({labels}); refanged before extraction.",
    )
