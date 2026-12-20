"""Tests for the annotation rule catalog and each rule."""

import unittest

from iocforge.engine import extract_text
from iocforge.models import SEVERITIES, SEVERITY_RANK
from iocforge.rules import (
    EXECUTABLE_EXTENSIONS,
    RULES,
    RULES_BY_ID,
    SUSPICIOUS_TLDS,
)
from support import ids, url_findings


def domain_findings(domain):
    result = extract_text(domain)
    return [f for f in result.findings if f.indicator_type == "domain"]


def ipv4_findings(address):
    result = extract_text(address)
    return [f for f in result.findings if f.indicator_type == "ipv4"]


class RuleCatalogTests(unittest.TestCase):
    def test_rule_count(self):
        self.assertEqual(len(RULES), 13)

    def test_rule_ids_are_sequential(self):
        self.assertEqual([r.id for r in RULES], [f"IOC-{i:03d}" for i in range(1, 14)])

    def test_rule_ids_unique(self):
        self.assertEqual(len({r.id for r in RULES}), len(RULES))

    def test_rules_by_id_matches_catalog(self):
        self.assertEqual(set(RULES_BY_ID), {r.id for r in RULES})

    def test_severities_valid(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertIn(rule.severity, SEVERITIES)
                self.assertIn(rule.severity, SEVERITY_RANK)

    def test_titles_descriptions_remediations_non_empty(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertTrue(rule.title.strip())
                self.assertTrue(rule.description.strip())
                self.assertTrue(rule.remediation.strip())

    def test_titles_unique(self):
        self.assertEqual(len({r.title for r in RULES}), len(RULES))

    def test_expected_severity_mapping(self):
        expected = {
            "IOC-001": "medium",
            "IOC-002": "low",
            "IOC-003": "low",
            "IOC-004": "medium",
            "IOC-005": "high",
            "IOC-006": "medium",
            "IOC-007": "high",
            "IOC-008": "low",
            "IOC-009": "low",
            "IOC-010": "high",
            "IOC-011": "low",
            "IOC-012": "low",
            "IOC-013": "low",
        }
        self.assertEqual({r.id: r.severity for r in RULES}, expected)

    def test_suspicious_tld_count(self):
        self.assertEqual(len(SUSPICIOUS_TLDS), 13)

    def test_executable_extension_count(self):
        self.assertEqual(len(EXECUTABLE_EXTENSIONS), 15)


class PrivateIpv4RuleTests(unittest.TestCase):
    def test_private_ranges_trigger(self):
        for address in ("10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.254", "192.168.0.1", "192.168.255.254"):
            with self.subTest(address=address):
                self.assertEqual(ids(ipv4_findings(address)), ["IOC-001"])

    def test_public_addresses_do_not_trigger(self):
        for address in ("8.8.8.8", "1.1.1.1", "172.15.0.1", "172.32.0.1", "11.0.0.1", "192.169.0.1"):
            with self.subTest(address=address):
                self.assertNotIn("IOC-001", ids(ipv4_findings(address)))

    def test_detail_names_the_address(self):
        finding = ipv4_findings("10.1.2.3")[0]
        self.assertIn("10.1.2.3", finding.detail)
        self.assertEqual(finding.indicator, "10.1.2.3")


class SpecialIpv4RuleTests(unittest.TestCase):
    def test_special_addresses_trigger(self):
        for address in ("127.0.0.1", "127.255.255.254", "169.254.1.1", "0.0.0.0"):
            with self.subTest(address=address):
                self.assertEqual(ids(ipv4_findings(address)), ["IOC-002"])

    def test_private_address_not_special(self):
        self.assertNotIn("IOC-002", ids(ipv4_findings("10.0.0.1")))

    def test_public_address_not_special(self):
        self.assertNotIn("IOC-002", ids(ipv4_findings("9.9.9.9")))


class DocumentationIpv4RuleTests(unittest.TestCase):
    def test_documentation_ranges_trigger(self):
        for address in ("192.0.2.5", "198.51.100.9", "203.0.113.200"):
            with self.subTest(address=address):
                self.assertEqual(ids(ipv4_findings(address)), ["IOC-003"])

    def test_other_addresses_do_not_trigger(self):
        for address in ("192.0.3.5", "198.51.101.1", "203.0.114.1", "8.8.4.4"):
            with self.subTest(address=address):
                self.assertNotIn("IOC-003", ids(ipv4_findings(address)))


class IpLiteralUrlRuleTests(unittest.TestCase):
    def test_ipv4_url_triggers(self):
        self.assertIn("IOC-004", ids(url_findings("http://192.168.1.1/admin")))

    def test_public_ipv4_url_triggers(self):
        self.assertIn("IOC-004", ids(url_findings("https://8.8.8.8/dns-query")))

    def test_ipv6_literal_url_triggers(self):
        self.assertIn("IOC-004", ids(url_findings("http://[2001:db8::1]/")))

    def test_hostname_url_does_not_trigger(self):
        self.assertNotIn("IOC-004", ids(url_findings("https://example.com/admin")))

    def test_detail_names_host(self):
        finding = [f for f in url_findings("http://185.1.2.3/x") if f.rule_id == "IOC-004"][0]
        self.assertIn("185.1.2.3", finding.detail)


class PunycodeRuleTests(unittest.TestCase):
    def test_punycode_domain_triggers(self):
        self.assertIn("IOC-005", ids(domain_findings("xn--pple-43d.com")))

    def test_punycode_second_level_triggers(self):
        self.assertIn("IOC-005", ids(domain_findings("mail.xn--fiqs8s.com")))

    def test_punycode_in_url_host_triggers(self):
        self.assertIn("IOC-005", ids(url_findings("https://xn--pple-43d.com/login")))

    def test_normal_domain_does_not_trigger(self):
        self.assertNotIn("IOC-005", ids(domain_findings("apple.com")))

    def test_xn_not_at_start_does_not_trigger(self):
        self.assertNotIn("IOC-005", ids(domain_findings("notxn--foo.com")))

    def test_detail_names_label(self):
        finding = [f for f in domain_findings("xn--pple-43d.com") if f.rule_id == "IOC-005"][0]
        self.assertIn("xn--pple-43d.com", finding.detail)


class SuspiciousTldRuleTests(unittest.TestCase):
    def test_each_suspicious_tld_triggers(self):
        for tld in sorted(SUSPICIOUS_TLDS):
            with self.subTest(tld=tld):
                self.assertIn("IOC-006", ids(domain_findings(f"login-verify.{tld}")))

    def test_common_tlds_do_not_trigger(self):
        for domain in ("example.com", "example.org", "github.io", "python.dev", "site.app"):
            with self.subTest(domain=domain):
                self.assertNotIn("IOC-006", ids(domain_findings(domain)))

    def test_suspicious_tld_in_url_triggers(self):
        self.assertIn("IOC-006", ids(url_findings("https://paypa1-verify.top/login")))

    def test_detail_names_tld(self):
        finding = [f for f in domain_findings("evil.top") if f.rule_id == "IOC-006"][0]
        self.assertIn(".top", finding.detail)


class UserinfoUrlRuleTests(unittest.TestCase):
    def test_username_and_password_trigger(self):
        self.assertIn("IOC-007", ids(url_findings("http://user:pass@example.com/")))

    def test_username_only_triggers(self):
        self.assertIn("IOC-007", ids(url_findings("https://user@example.com/")))

    def test_at_trick_triggers(self):
        self.assertIn("IOC-007", ids(url_findings("http://example.com@evil.com/")))

    def test_at_in_path_does_not_trigger(self):
        self.assertNotIn("IOC-007", ids(url_findings("https://example.com/@user/profile")))

    def test_plain_url_does_not_trigger(self):
        self.assertNotIn("IOC-007", ids(url_findings("https://example.com/login")))

    def test_detail_explains_real_host(self):
        finding = [f for f in url_findings("http://user@example.com/") if f.rule_id == "IOC-007"][0]
        self.assertIn("@", finding.detail)


class PlainHttpRuleTests(unittest.TestCase):
    def test_http_url_triggers(self):
        self.assertIn("IOC-008", ids(url_findings("http://example.com/")))

    def test_https_url_does_not_trigger(self):
        self.assertNotIn("IOC-008", ids(url_findings("https://example.com/")))

    def test_ftp_url_does_not_trigger(self):
        self.assertNotIn("IOC-008", ids(url_findings("ftp://example.com/")))

    def test_detail_mentions_http(self):
        finding = [f for f in url_findings("http://example.com/") if f.rule_id == "IOC-008"][0]
        self.assertIn("http://", finding.detail)


class NonStandardPortRuleTests(unittest.TestCase):
    def test_alternate_ports_trigger(self):
        for url in ("http://example.com:8080/", "https://example.com:8443/", "http://example.com:8000/", "https://example.com:444/"):
            with self.subTest(url=url):
                self.assertIn("IOC-009", ids(url_findings(url)))

    def test_standard_ports_do_not_trigger(self):
        for url in ("http://example.com:80/", "https://example.com:443/", "https://example.com/", "http://example.com/"):
            with self.subTest(url=url):
                self.assertNotIn("IOC-009", ids(url_findings(url)))

    def test_detail_names_port(self):
        finding = [f for f in url_findings("http://example.com:8080/") if f.rule_id == "IOC-009"][0]
        self.assertIn("8080", finding.detail)


class ExecutableUrlRuleTests(unittest.TestCase):
    def test_each_extension_triggers(self):
        for ext in sorted(EXECUTABLE_EXTENSIONS):
            with self.subTest(ext=ext):
                self.assertIn("IOC-010", ids(url_findings(f"https://example.com/files/payload.{ext}")))

    def test_uppercase_extension_triggers(self):
        self.assertIn("IOC-010", ids(url_findings("https://example.com/FILE.EXE")))

    def test_archive_extension_triggers(self):
        self.assertIn("IOC-010", ids(url_findings("https://example.com/a.zip")))
        self.assertNotIn("IOC-010", ids(url_findings("https://example.com/download.tar.gz")))

    def test_non_executable_paths_do_not_trigger(self):
        for path in ("/index.html", "/doc.pdf", "/image.png", "/a.exe.html", "/download?file=a.exe", "/"):
            with self.subTest(path=path):
                self.assertNotIn("IOC-010", ids(url_findings("https://example.com" + path)))

    def test_detail_names_extension(self):
        finding = [f for f in url_findings("https://example.com/a.hta") if f.rule_id == "IOC-010"][0]
        self.assertIn(".hta", finding.detail)


class LongDomainRuleTests(unittest.TestCase):
    def test_long_domain_triggers(self):
        long_domain = "a" * 30 + ".example.com"
        self.assertGreater(len(long_domain), 40)
        self.assertIn("IOC-011", ids(domain_findings(long_domain)))

    def test_domain_at_40_chars_does_not_trigger(self):
        domain = "a" * 28 + ".example.com"
        self.assertEqual(len(domain), 40)
        self.assertNotIn("IOC-011", ids(domain_findings(domain)))

    def test_long_url_host_triggers(self):
        self.assertIn("IOC-011", ids(url_findings("https://" + "a" * 30 + ".example.com/")))

    def test_long_path_does_not_trigger(self):
        self.assertNotIn("IOC-011", ids(url_findings("https://example.com/" + "a" * 60)))

    def test_detail_states_length(self):
        long_domain = "a" * 30 + ".example.com"
        finding = [f for f in domain_findings(long_domain) if f.rule_id == "IOC-011"][0]
        self.assertIn(str(len(long_domain)), finding.detail)


class DefangedRuleTests(unittest.TestCase):
    def test_defanged_input_triggers(self):
        result = extract_text("hxxp://evil[.]top")
        self.assertIn("IOC-012", ids(result.findings))

    def test_clean_input_does_not_trigger(self):
        result = extract_text("https://example.com")
        self.assertNotIn("IOC-012", ids(result.findings))

    def test_detail_lists_markers(self):
        finding = [f for f in extract_text("admin[@]evil[.]com").findings if f.rule_id == "IOC-012"][0]
        self.assertIn("[@]", finding.detail)
        self.assertIn("[.]", finding.detail)

    def test_only_one_defang_finding_per_input(self):
        result = extract_text("a[.]com b[.]com c[.]com")
        self.assertEqual(ids(result.findings).count("IOC-012"), 1)

    def test_indicator_type_is_input(self):
        finding = [f for f in extract_text("a[.]com").findings if f.rule_id == "IOC-012"][0]
        self.assertEqual(finding.indicator_type, "input")
        self.assertEqual(finding.indicator, "(input)")


class DuplicateRuleTests(unittest.TestCase):
    def test_duplicate_domain_triggers(self):
        result = extract_text("evil.com then evil.com")
        self.assertIn("IOC-013", ids(result.findings))

    def test_single_domain_does_not_trigger(self):
        self.assertNotIn("IOC-013", ids(domain_findings("evil.com")))

    def test_duplicate_url_triggers(self):
        result = extract_text("https://a.example.com/x https://a.example.com/x")
        self.assertIn("IOC-013", ids(result.findings))

    def test_duplicate_email_triggers(self):
        result = extract_text("a@example.com and A@example.com")
        self.assertIn("IOC-013", ids(result.findings))

    def test_duplicate_detail_has_count(self):
        finding = [f for f in extract_text("a.com a.com a.com").findings if f.rule_id == "IOC-013"][0]
        self.assertIn("3 times", finding.detail)

    def test_case_insensitive_duplicates(self):
        result = extract_text("EVIL.COM evil.com")
        self.assertEqual(result.indicators[0].count, 2)

    def test_duplicates_counted_for_ipv4(self):
        result = extract_text("10.0.0.1 then 10.0.0.1")
        self.assertIn("IOC-013", ids(result.findings))
        self.assertIn("IOC-001", ids(result.findings))


class NoRuleForPlainTypesTests(unittest.TestCase):
    def test_plain_email_has_no_finding(self):
        self.assertEqual(extract_text("admin@example.com").findings, ())

    def test_plain_hashes_have_no_finding(self):
        text = "44d88612fea8a8f36de82e1278abb02f 2fd4e1c67a2d28fced849ee1bb76e7391b93eb12 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertEqual(extract_text(text).findings, ())

    def test_plain_cve_has_no_finding(self):
        self.assertEqual(extract_text("CVE-2024-12345").findings, ())

    def test_public_ip_has_no_finding(self):
        self.assertEqual(extract_text("8.8.8.8").findings, ())

    def test_finding_fields_match_catalog(self):
        finding = url_findings("https://evil.top/a.exe")[0]
        rule = RULES_BY_ID[finding.rule_id]
        self.assertEqual(finding.title, rule.title)
        self.assertEqual(finding.severity, rule.severity)
        self.assertEqual(finding.remediation, rule.remediation)

    def test_findings_sorted_by_severity_then_rule(self):
        result = extract_text("http://10.0.0.1:8080/a.exe")
        self.assertEqual(
            ids(result.findings),
            ["IOC-010", "IOC-004", "IOC-008", "IOC-009"],
        )


if __name__ == "__main__":
    unittest.main()
