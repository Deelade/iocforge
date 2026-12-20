# iocforge

Indicator-of-compromise (IOC) extractor and normalizer for SOC analysts. Give it notes, emails, logs or reports, plain or defanged, and it pulls out IPs, domains, URLs, emails, file hashes and CVEs, then flags risky patterns.

Python 3.10+, standard library only. No network calls, no third-party packages.

## What it does

- Refangs common defanging (`hxxp`, `hxxps`, `[.]`, `[@]`, `[dot]`, `[:]`, `[://]`, ...) before extraction and records a low finding when the input was defanged.
- Extracts 8 indicator types: `ipv4`, `domain`, `url`, `email`, `md5`, `sha1`, `sha256`, `cve`.
- Deduplicates indicators, sorts them by type then value, and counts repeats.
- Applies 13 named rules (`IOC-001` to `IOC-013`) and reports findings in text or JSON. CSV lists indicators only.
- Uses a small embedded TLD allowlist so file names such as `report.txt`, `main.py` or `setup.json` are not reported as domains.
- Does not report the same thing twice: indicators nested inside a URL or an email are skipped as standalone indicators, and the URL rules check the host directly.

## Usage

```bash
python3 -m iocforge extract examples/defanged-report.txt
python3 -m iocforge extract examples/phishing-email.txt --format json
python3 -m iocforge extract examples/mixed-logs.txt --min-severity medium
python3 -m iocforge extract examples/clean.txt --format csv
cat notes.txt | python3 -m iocforge extract -
python3 -m iocforge extract report.txt --type url,ipv4 --min-severity low --format json -o report.json
python3 -m iocforge defang "https://example.com/login"
python3 -m iocforge refang "hxxps://example[.]com/login"
python3 -m iocforge rules
```

### Commands

| Command | Purpose |
| --- | --- |
| `extract <file\|->` | Extract and annotate indicators from a text file, or stdin with `-`. Options: `--format text\|json\|csv` (default `text`), `--type ipv4,domain,...` (default all), `--min-severity critical\|high\|medium\|low` (default `high`), `-o FILE`. |
| `defang <text\|->` | Turn literal text, a file path, or stdin into defanged form. |
| `refang <text\|->` | Reverse common defanging tricks. Accepts literal text, a file path, or stdin. |
| `rules` | List all 13 annotation rules with descriptions and fixes. |

### Exit codes

- `0` - no findings at or above `--min-severity` (a clean input exits 0 too).
- `1` - at least one finding at or above `--min-severity`.
- `2` - usage error, unknown indicator type, or a file read/write error.

## Indicator types

| Type | What is extracted |
| --- | --- |
| `ipv4` | Dotted-quad IPv4 addresses with valid octets (0-255) and no leading zeros. |
| `domain` | Host names whose final label is in the embedded TLD allowlist (includes `zip`, `xyz`, `top`, `buzz` and other abused TLDs). |
| `url` | `http://`, `https://` and `ftp://` URLs with a dotted or IP-literal host. Trailing sentence punctuation and unbalanced closing brackets are trimmed. |
| `email` | Addresses with a valid local part and a domain from the TLD allowlist. |
| `md5` / `sha1` / `sha256` | Hex strings of exactly 32, 40 or 64 characters, lowercased. |
| `cve` | `CVE-YYYY-NNNN` to `CVE-YYYY-NNNNNNN`, normalized to upper case. |

## Annotation rules

| Rule | Severity | Title |
| --- | --- | --- |
| `IOC-001` | medium | Private IPv4 address (RFC 1918) |
| `IOC-002` | low | Loopback, link-local or unspecified IPv4 |
| `IOC-003` | low | Documentation-range IPv4 |
| `IOC-004` | medium | IP-literal URL |
| `IOC-005` | high | Punycode domain |
| `IOC-006` | medium | Suspicious TLD |
| `IOC-007` | high | Userinfo in URL |
| `IOC-008` | low | Plain HTTP URL |
| `IOC-009` | low | Non-standard port in URL |
| `IOC-010` | high | Executable or archive in URL path |
| `IOC-011` | low | Long domain |
| `IOC-012` | low | Defanged input found |
| `IOC-013` | low | Duplicate indicator |

- Suspicious TLDs: `zip`, `mov`, `top`, `xyz`, `click`, `link`, `tk`, `ml`, `ga`, `cf`, `gq`, `work`, `buzz`.
- Executable or archive extensions: `exe`, `dll`, `scr`, `js`, `zip`, `iso`, `lnk`, `ps1`, `hta`, `bat`, `cmd`, `vbs`, `jar`, `7z`, `rar`.
- Standard ports are 80 and 443; any other explicit port in a URL triggers `IOC-009`.

## Example: defanged SOC report

```console
$ python3 -m iocforge extract examples/defanged-report.txt
iocforge 1.0.0: examples/defanged-report.txt - 6 indicators (ipv4 1, domain 0, url 2, email 1, md5 1, sha1 0, sha256 0, cve 1), 7 findings (critical 0, high 1, medium 3, low 3)

Indicators:
  ipv4   10.0.0.5
  url    http://185.220.101.45:8080/update.exe
  url    https://paypa1-verify.top/login.php
  email  billing@paypa1-verify.top
  md5    44d88612fea8a8f36de82e1278abb02f
  cve    CVE-2024-12345

Findings:

[HIGH] IOC-010 Executable or archive in URL path - url http://185.220.101.45:8080/update.exe
  URL path ends with executable or archive extension '.exe'.
  Fix: Do not download. Submit the URL and any file to a sandbox for review.

[MEDIUM] IOC-001 Private IPv4 address (RFC 1918) - ipv4 10.0.0.5
  10.0.0.5 is an RFC 1918 private address.
  Fix: Confirm the internal asset and keep private addresses out of external block lists.

[MEDIUM] IOC-004 IP-literal URL - url http://185.220.101.45:8080/update.exe
  URL host 185.220.101.45 is an IP literal.
  Fix: Open the URL only in an isolated environment and check the IP in threat intelligence.

[MEDIUM] IOC-006 Suspicious TLD - url https://paypa1-verify.top/login.php
  URL host paypa1-verify.top uses suspicious TLD '.top'.
  Fix: Add extra scrutiny to the sender, the content and the download path.

[LOW] IOC-008 Plain HTTP URL - url http://185.220.101.45:8080/update.exe
  URL uses unencrypted http://.
  Fix: Prefer https:// and verify the certificate when the site supports it.

[LOW] IOC-009 Non-standard port in URL - url http://185.220.101.45:8080/update.exe
  URL uses non-standard port 8080.
  Fix: Check the port against the expected service and block unusual outbound ports.

[LOW] IOC-012 Defanged input found - input (input)
  Input contains defanged indicators ([.], [@], hxxp); refanged before extraction.
  Fix: Keep sharing indicators defanged; no action needed.
```

Exit code: `1` (the high finding meets the default `high` threshold).

## Example: clean input as CSV

```console
$ python3 -m iocforge extract examples/clean.txt --format csv
type,value,count
url,https://downloads.example.com/tools/agent.tar.gz,1
url,https://pypi.org/simple/,1
url,https://wiki.example.org/runbook,1
email,ops@example.com,1
```

Exit code: `0`.

## Example: JSON report

```console
$ python3 -m iocforge extract examples/clean.txt --format json
{
  "tool": "iocforge",
  "version": "1.0.0",
  "source": "examples/clean.txt",
  "summary": {
    "indicators": 4,
    "by_type": {
      "ipv4": 0,
      "domain": 0,
      "url": 3,
      "email": 1,
      "md5": 0,
      "sha1": 0,
      "sha256": 0,
      "cve": 0
    },
    "findings": {
      "total": 0,
      "critical": 0,
      "high": 0,
      "medium": 0,
      "low": 0
    }
  },
  "indicators": [
    {
      "type": "url",
      "value": "https://downloads.example.com/tools/agent.tar.gz",
      "count": 1
    },
    {
      "type": "url",
      "value": "https://pypi.org/simple/",
      "count": 1
    },
    {
      "type": "url",
      "value": "https://wiki.example.org/runbook",
      "count": 1
    },
    {
      "type": "email",
      "value": "ops@example.com",
      "count": 1
    }
  ],
  "findings": []
}
```

The other bundled samples:

- `examples/phishing-email.txt` - 6 indicators (ipv4 1, domain 1, url 2, email 2), 7 findings (high 1, medium 2, low 4); exit code 1.
- `examples/mixed-logs.txt` - 8 indicators (ipv4 3, domain 1, url 1, sha1 1, sha256 1, cve 1), 6 findings (medium 3, low 3); exit code 0 at the default threshold and 1 with `--min-severity medium`.

## Example: defang and refang

```console
$ python3 -m iocforge defang "http://10.0.0.1:8080/update.ps1"
hxxp://10[.]0[.]0[.]1:8080/update[.]ps1
$ python3 -m iocforge refang "hxxp://10[.]0[.]0[.]1:8080/update[.]ps1"
http://10.0.0.1:8080/update.ps1
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

267 tests, all passing locally on Python 3.12.3. CI runs the suite on Python 3.10, 3.11 and 3.12 and runs the demo commands above.

## Design notes and limitations

- Domain extraction is heuristic and depends on the embedded TLD allowlist. A domain with an unusual TLD outside the allowlist is missed.
- Standalone IPv6 addresses are not extracted. IPv6 is only recognized as the host of a URL (for the IP-literal rule).
- URLs with a single-label host, such as `http://intranet/wiki`, are skipped.
- Indicators nested inside a URL or an email are not listed as separate indicators. A URL is one indicator; its host is checked by the URL rules.
- `defang`/`refang` cover common forms (`hxxp`, `hxxps`, `fxp`, `[.]`, `(.)`, `{.}`, `[dot]`, `[@]`, `[at]`, `[:]`, `[://]`, `[//]`). Spaced forms such as `example dot com` are not handled.
- CSV output lists indicators only. Use `text` or `json` for findings.
- No network lookups, reputation checks or threat-intelligence enrichment. Everything is offline and deterministic.
- `IOC-006` and `IOC-011` apply to URL hosts as well as standalone domains; `IOC-001` to `IOC-003` apply to standalone IPv4 indicators only.

## License

MIT - see [LICENSE](LICENSE).
