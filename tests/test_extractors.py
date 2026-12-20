"""Tests for the individual extractors and the extraction engine."""

import unittest

from iocforge.engine import extract_text
from iocforge.extractors import (
    extract_cves,
    extract_domains,
    extract_emails,
    extract_hashes,
    extract_ipv4,
    extract_urls,
)
from iocforge.models import TYPES
from support import ids, triples

MD5 = "44d88612fea8a8f36de82e1278abb02f"
SHA1 = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def values(matches):
    return [value for _start, value in matches]


class UrlExtractionTests(unittest.TestCase):
    def test_simple_https(self):
        self.assertEqual(values(extract_urls("see https://example.com/path now")), ["https://example.com/path"])

    def test_http_and_ftp(self):
        found = values(extract_urls("http://a.example.com ftp://b.example.org/pub"))
        self.assertEqual(found, ["http://a.example.com", "ftp://b.example.org/pub"])

    def test_trailing_period_removed(self):
        self.assertEqual(values(extract_urls("Go to https://example.com/a.")), ["https://example.com/a"])

    def test_trailing_comma_removed(self):
        self.assertEqual(values(extract_urls("https://example.com/a, next")), ["https://example.com/a"])

    def test_unbalanced_closing_paren_removed(self):
        self.assertEqual(values(extract_urls("(see https://example.com/a)")), ["https://example.com/a"])

    def test_balanced_parentheses_kept(self):
        url = "https://en.wikipedia.org/wiki/Foo_(bar)"
        self.assertEqual(values(extract_urls(url)), [url])

    def test_query_string_kept(self):
        url = "https://example.com/search?q=1&lang=en"
        self.assertEqual(values(extract_urls(url)), [url])

    def test_port_kept(self):
        self.assertEqual(values(extract_urls("https://example.com:8443/x")), ["https://example.com:8443/x"])

    def test_empty_netloc_ignored(self):
        self.assertEqual(extract_urls("http:///path"), [])

    def test_single_label_host_ignored(self):
        self.assertEqual(extract_urls("http://intranet/wiki"), [])

    def test_ip_literal_url_found(self):
        self.assertEqual(values(extract_urls("http://185.220.101.45:8080/update.exe")), ["http://185.220.101.45:8080/update.exe"])

    def test_defanged_url_not_found_without_refang(self):
        self.assertEqual(extract_urls("hxxp://example[.]com"), [])


class EmailExtractionTests(unittest.TestCase):
    def test_simple_email(self):
        self.assertEqual(values(extract_emails("mail admin@example.com now")), ["admin@example.com"])

    def test_email_lowercased(self):
        self.assertEqual(values(extract_emails("Admin@Example.COM")), ["admin@example.com"])

    def test_plus_addressing(self):
        self.assertEqual(values(extract_emails("a.b+tag@sub.example.co.uk")), ["a.b+tag@sub.example.co.uk"])

    def test_invalid_double_dot_local(self):
        self.assertEqual(extract_emails("a..b@example.com"), [])

    def test_invalid_leading_dot_local(self):
        self.assertEqual(extract_emails(".admin@example.com"), [])

    def test_unknown_tld_ignored(self):
        self.assertEqual(extract_emails("user@host.local"), [])

    def test_blocked_span_skipped(self):
        text = "http://user@example.com/path"
        self.assertEqual(extract_emails(text, [(0, 27)]), [])

    def test_email_inside_url_skipped_by_engine(self):
        result = extract_text("http://user@example.com/path")
        self.assertEqual([t for t, _v, _c in triples(result)], ["url"])


class DomainExtractionTests(unittest.TestCase):
    def test_simple_domain(self):
        self.assertEqual(values(extract_domains("visit example.com today")), ["example.com"])

    def test_subdomain(self):
        self.assertEqual(values(extract_domains("api.v2.example.com")), ["api.v2.example.com"])

    def test_uppercase_lowercased(self):
        self.assertEqual(values(extract_domains("WWW.Example.COM")), ["www.example.com"])

    def test_multi_part_tld(self):
        self.assertEqual(values(extract_domains("news.bbc.co.uk")), ["news.bbc.co.uk"])

    def test_filenames_ignored(self):
        for text in ("report.txt", "main.py", "setup.json", "notes.md", "archive.yaml"):
            with self.subTest(text=text):
                self.assertEqual(extract_domains(text), [])

    def test_suspicious_tld_still_a_domain(self):
        self.assertEqual(values(extract_domains("evil.zip")), ["evil.zip"])

    def test_unknown_tld_ignored(self):
        self.assertEqual(extract_domains("service.internal"), [])

    def test_invalid_label_ignored(self):
        self.assertEqual(extract_domains("-bad.com"), [])
        self.assertEqual(extract_domains("bad-.com"), [])

    def test_blocked_span_skipped(self):
        text = "go to example.com now"
        self.assertEqual(extract_domains(text, [(0, len(text))]), [])

    def test_domain_inside_url_skipped_by_engine(self):
        result = extract_text("https://example.com/path")
        self.assertEqual([t for t, _v, _c in triples(result)], ["url"])

    def test_domain_inside_email_skipped_by_engine(self):
        result = extract_text("admin@example.com")
        self.assertEqual([t for t, _v, _c in triples(result)], ["email"])

    def test_email_at_sign_blocks_domain_match(self):
        self.assertEqual(extract_domains("admin@example.com"), [])


class Ipv4ExtractionTests(unittest.TestCase):
    def test_simple_ipv4(self):
        self.assertEqual(values(extract_ipv4("from 8.8.8.8 port 53")), ["8.8.8.8"])

    def test_octet_over_255_rejected(self):
        self.assertEqual(extract_ipv4("1.2.3.256"), [])
        self.assertEqual(extract_ipv4("999.1.1.1"), [])

    def test_leading_zero_rejected(self):
        self.assertEqual(extract_ipv4("010.1.2.3"), [])

    def test_zero_octet_allowed(self):
        self.assertEqual(values(extract_ipv4("0.0.0.0")), ["0.0.0.0"])

    def test_three_octets_rejected(self):
        self.assertEqual(extract_ipv4("1.2.3"), [])

    def test_five_octets_rejected(self):
        self.assertEqual(extract_ipv4("1.2.3.4.5"), [])

    def test_ip_inside_url_skipped_by_engine(self):
        result = extract_text("http://185.220.101.45:8080/update.exe")
        self.assertEqual([t for t, _v, _c in triples(result)], ["url"])

    def test_multiple_ips(self):
        found = values(extract_ipv4("10.0.0.5 and 192.168.1.1"))
        self.assertEqual(found, ["10.0.0.5", "192.168.1.1"])

    def test_blocked_span(self):
        text = "ip 10.0.0.5"
        self.assertEqual(extract_ipv4(text, [(0, len(text))]), [])


class HashExtractionTests(unittest.TestCase):
    def test_md5(self):
        self.assertEqual(extract_hashes(MD5), [(0, "md5", MD5)])

    def test_sha1(self):
        self.assertEqual(extract_hashes(SHA1), [(0, "sha1", SHA1)])

    def test_sha256(self):
        self.assertEqual(extract_hashes(SHA256), [(0, "sha256", SHA256)])

    def test_uppercase_lowercased(self):
        self.assertEqual(extract_hashes(MD5.upper())[0][2], MD5)

    def test_wrong_lengths_ignored(self):
        for length in (31, 33, 39, 41, 63, 65, 16):
            with self.subTest(length=length):
                self.assertEqual(extract_hashes("a" * length), [])

    def test_hex_inside_word_ignored(self):
        self.assertEqual(extract_hashes("x" + MD5), [])
        self.assertEqual(extract_hashes(MD5 + "z"), [])

    def test_blocked_span_skipped(self):
        self.assertEqual(extract_hashes(MD5, [(0, 32)]), [])

    def test_hash_inside_url_skipped_by_engine(self):
        result = extract_text("https://example.com/" + SHA1)
        self.assertEqual([t for t, _v, _c in triples(result)], ["url"])


class CveExtractionTests(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(values(extract_cves("patch CVE-2024-12345 now")), ["CVE-2024-12345"])

    def test_lowercase_normalized(self):
        self.assertEqual(values(extract_cves("cve-2023-23397")), ["CVE-2023-23397"])

    def test_four_digit_rejected(self):
        self.assertEqual(extract_cves("CVE-2024-123"), [])

    def test_seven_digit_accepted(self):
        self.assertEqual(values(extract_cves("CVE-2024-1234567")), ["CVE-2024-1234567"])

    def test_eight_digit_rejected(self):
        self.assertEqual(extract_cves("CVE-2024-12345678"), [])

    def test_embedded_in_word_rejected(self):
        self.assertEqual(extract_cves("xCVE-2024-12345"), [])

    def test_multiple_cves(self):
        found = values(extract_cves("CVE-2021-44228 and cve-2022-22965"))
        self.assertEqual(found, ["CVE-2021-44228", "CVE-2022-22965"])

    def test_cve_inside_url_skipped_by_engine(self):
        result = extract_text("https://example.com/CVE-2024-12345")
        self.assertEqual([t for t, _v, _c in triples(result)], ["url"])


class EngineTests(unittest.TestCase):
    def test_clean_text_has_no_indicators(self):
        result = extract_text("Nothing to see here, just a normal sentence.")
        self.assertEqual(result.indicators, ())
        self.assertEqual(result.findings, ())

    def test_empty_text(self):
        result = extract_text("")
        self.assertEqual(result.summary()["indicators"], 0)

    def test_source_is_stored(self):
        self.assertEqual(extract_text("x", source="log.txt").source, "log.txt")

    def test_dedupe_counts_occurrences(self):
        result = extract_text("evil.com then EVIL.com again")
        self.assertEqual(triples(result), [("domain", "evil.com", 2)])

    def test_dedupe_url_keeps_first_spelling(self):
        result = extract_text("https://Example.com/A and https://example.com/A")
        self.assertEqual(result.indicators[0].count, 2)
        self.assertEqual(result.indicators[0].value, "https://Example.com/A")

    def test_indicator_sort_order_follows_type_order(self):
        text = "CVE-2024-12345 " + MD5 + " " + SHA1 + " " + SHA256 + " a@b.com example.com 8.8.8.8 https://x.org"
        result = extract_text(text)
        types = [ind.type for ind in result.indicators]
        self.assertEqual(types, ["ipv4", "domain", "url", "email", "md5", "sha1", "sha256", "cve"])
        self.assertEqual(tuple(types), TYPES)

    def test_values_sorted_within_type(self):
        result = extract_text("z.com a.com m.com")
        self.assertEqual([i.value for i in result.indicators], ["a.com", "m.com", "z.com"])

    def test_type_filter_only_returns_selected(self):
        result = extract_text("evil.com https://bad.xyz/x.exe 10.0.0.1", types=("url",))
        self.assertEqual([i.type for i in result.indicators], ["url"])

    def test_type_filter_excludes_other_findings(self):
        result = extract_text("evil.xyz https://bad.xyz/x.exe 10.0.0.1", types=("domain",))
        self.assertTrue(result.findings)
        self.assertTrue(all(f.indicator_type == "domain" for f in result.findings))

    def test_type_filter_unknown_raises(self):
        with self.assertRaises(ValueError):
            extract_text("example.com", types=("ipv6",))

    def test_defanged_input_refanged_before_extraction(self):
        result = extract_text("hxxps://bad[.]top/payload[.]exe")
        self.assertEqual(triples(result), [("url", "https://bad.top/payload.exe", 1)])
        self.assertIn("IOC-010", ids(result.findings))
        self.assertIn("IOC-012", ids(result.findings))

    def test_defanged_email_extracted(self):
        result = extract_text("write to billing[@]evil[.]xyz")
        self.assertEqual(triples(result), [("email", "billing@evil.xyz", 1)])

    def test_defanged_ip_extracted(self):
        result = extract_text("source 185[.]220[.]101[.]45")
        self.assertEqual(triples(result), [("ipv4", "185.220.101.45", 1)])

    def test_summary_by_type_has_all_types(self):
        summary = extract_text("example.com").summary()
        self.assertEqual(list(summary["by_type"].keys()), list(TYPES))

    def test_summary_finding_counts(self):
        summary = extract_text("https://bad.xyz/a.exe").summary()
        self.assertEqual(summary["findings"]["total"], 2)
        self.assertEqual(summary["findings"]["high"], 1)
        self.assertEqual(summary["findings"]["medium"], 1)

    def test_mixed_text_extracts_every_type(self):
        text = (
            "CVE-2024-1111 44d88612fea8a8f36de82e1278abb02f "
            + SHA1 + " " + SHA256 + " ops@example.com example.org 203.0.113.9 https://x.dev/a.html"
        )
        types = [ind.type for ind in extract_text(text).indicators]
        self.assertEqual(sorted(types), sorted(TYPES))

    def test_count_shared_across_filtered_and_unfiltered(self):
        result = extract_text("evil.com evil.com", types=("domain",))
        self.assertEqual(result.indicators[0].count, 2)
        self.assertIn("IOC-013", ids(result.findings))


if __name__ == "__main__":
    unittest.main()
