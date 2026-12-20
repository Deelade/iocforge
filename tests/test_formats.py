"""Tests for the text, JSON and CSV renderers and the rules listing."""

import csv
import io
import json
import unittest

from iocforge.engine import extract_text
from iocforge.formats import (
    build_report,
    format_csv,
    format_json,
    format_rules_text,
    format_text,
    render,
)
from iocforge.models import SEVERITIES, TYPES
from iocforge.rules import RULES
from support import EXAMPLES

MD5 = "44d88612fea8a8f36de82e1278abb02f"


def example_text(name):
    return (EXAMPLES / name).read_text(encoding="utf-8")


class TextFormatTests(unittest.TestCase):
    def setUp(self):
        self.result = extract_text(example_text("defanged-report.txt"), source="report.txt")

    def test_header_has_tool_and_version(self):
        self.assertIn("iocforge 1.0.0: report.txt - 6 indicators", format_text(self.result))

    def test_header_lists_all_types(self):
        text = format_text(self.result)
        self.assertIn("(ipv4 1, domain 0, url 2, email 1, md5 1, sha1 0, sha256 0, cve 1)", text)

    def test_header_lists_finding_counts(self):
        self.assertIn("7 findings (critical 0, high 1, medium 3, low 3)", format_text(self.result))

    def test_indicator_section_present(self):
        text = format_text(self.result)
        self.assertIn("Indicators:\n", text)
        self.assertIn("  ipv4   10.0.0.5", text)
        self.assertIn("  url    http://185.220.101.45:8080/update.exe", text)
        self.assertIn("  md5    44d88612fea8a8f36de82e1278abb02f", text)
        self.assertIn("  cve    CVE-2024-12345", text)

    def test_finding_block_format(self):
        text = format_text(self.result)
        self.assertIn("[HIGH] IOC-010 Executable or archive in URL path - url http://185.220.101.45:8080/update.exe", text)
        self.assertIn("  Fix: Do not download.", text)

    def test_findings_sorted_high_first(self):
        text = format_text(self.result)
        self.assertLess(text.index("[HIGH] IOC-010"), text.index("[MEDIUM] IOC-001"))
        self.assertLess(text.index("[MEDIUM] IOC-001"), text.index("[LOW] IOC-008"))

    def test_output_ends_with_newline(self):
        self.assertTrue(format_text(self.result).endswith("\n"))

    def test_clean_result_says_no_findings(self):
        result = extract_text("https://example.com", source="clean.txt")
        text = format_text(result)
        self.assertIn("No findings.", text)
        self.assertNotIn("Findings:\n", text)

    def test_empty_result_lists_none(self):
        text = format_text(extract_text("", source="empty.txt"))
        self.assertIn("0 indicators", text)
        self.assertIn("Indicators:\n  (none)", text)
        self.assertIn("No findings.", text)

    def test_singular_indicator_and_finding(self):
        text = format_text(extract_text("https://example.com/a.exe", source="one.txt"))
        self.assertIn("1 indicator (", text)
        self.assertIn("1 finding (critical 0, high 1, medium 0, low 0)", text)

    def test_duplicate_suffix_shown(self):
        text = format_text(extract_text("evil.com evil.com", source="dup.txt"))
        self.assertIn("domain evil.com (x2)", text)

    def test_no_duplicate_suffix_for_single(self):
        text = format_text(extract_text("evil.com", source="one.txt"))
        self.assertIn("domain evil.com\n", text)
        self.assertNotIn("(x1)", text)


class JsonFormatTests(unittest.TestCase):
    def setUp(self):
        self.result = extract_text(example_text("phishing-email.txt"), source="phish.eml")
        self.report = json.loads(format_json(self.result))

    def test_top_level_keys(self):
        self.assertEqual(
            set(self.report),
            {"tool", "version", "source", "summary", "indicators", "findings"},
        )

    def test_tool_and_version(self):
        self.assertEqual(self.report["tool"], "iocforge")
        self.assertEqual(self.report["version"], "1.0.0")
        self.assertEqual(self.report["source"], "phish.eml")

    def test_summary_counts(self):
        self.assertEqual(self.report["summary"]["indicators"], 6)

    def test_by_type_has_all_types(self):
        by_type = self.report["summary"]["by_type"]
        self.assertEqual(list(by_type.keys()), list(TYPES))
        self.assertEqual(sum(by_type.values()), 6)
        self.assertEqual(by_type["url"], 2)
        self.assertEqual(by_type["email"], 2)
        self.assertEqual(by_type["ipv4"], 1)
        self.assertEqual(by_type["domain"], 1)

    def test_finding_summary(self):
        findings = self.report["summary"]["findings"]
        self.assertEqual(findings, {"total": 7, "critical": 0, "high": 1, "medium": 2, "low": 4})

    def test_indicator_dicts(self):
        first = self.report["indicators"][0]
        self.assertEqual(set(first), {"type", "value", "count"})
        self.assertEqual(first, {"type": "ipv4", "value": "203.0.113.50", "count": 1})

    def test_finding_dicts(self):
        finding = self.report["findings"][0]
        self.assertEqual(
            set(finding),
            {"rule_id", "severity", "indicator_type", "indicator", "title", "detail", "remediation"},
        )
        self.assertEqual(finding["rule_id"], "IOC-010")
        self.assertEqual(finding["severity"], "high")

    def test_clean_report_zero_counts(self):
        report = build_report(extract_text("", source="empty.txt"))
        self.assertEqual(report["summary"]["indicators"], 0)
        self.assertEqual(report["summary"]["findings"]["total"], 0)
        self.assertEqual(report["indicators"], [])
        self.assertEqual(report["findings"], [])

    def test_json_is_indented_and_newline_terminated(self):
        text = format_json(self.result)
        self.assertTrue(text.endswith("\n"))
        self.assertIn('\n  "tool": "iocforge"', text)

    def test_roundtrip_json_loads(self):
        self.assertEqual(json.loads(format_json(self.result))["tool"], "iocforge")


class CsvFormatTests(unittest.TestCase):
    def rows(self, result):
        return list(csv.reader(io.StringIO(format_csv(result))))

    def test_header(self):
        rows = self.rows(extract_text("", source="empty.txt"))
        self.assertEqual(rows, [["type", "value", "count"]])

    def test_rows_for_clean_example(self):
        result = extract_text(example_text("clean.txt"), source="clean.txt")
        rows = self.rows(result)
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0], ["type", "value", "count"])
        self.assertIn(["email", "ops@example.com", "1"], rows)
        self.assertEqual([r[0] for r in rows[1:]], ["url", "url", "url", "email"])

    def test_duplicate_count_rendered(self):
        rows = self.rows(extract_text("evil.com evil.com"))
        self.assertEqual(rows[1], ["domain", "evil.com", "2"])

    def test_value_with_comma_is_quoted(self):
        text = format_csv(extract_text("http://example.com/a,b"))
        self.assertIn('"http://example.com/a,b"', text)

    def test_csv_parses_quoted_value(self):
        rows = self.rows(extract_text("http://example.com/a,b"))
        self.assertEqual(rows[1][1], "http://example.com/a,b")

    def test_findings_not_in_csv(self):
        text = format_csv(extract_text("https://bad.xyz/a.exe"))
        self.assertNotIn("IOC-010", text)
        self.assertNotIn("findings", text)


class RenderDispatchTests(unittest.TestCase):
    def setUp(self):
        self.result = extract_text("example.com", source="x.txt")

    def test_render_text(self):
        self.assertEqual(render(self.result, "text"), format_text(self.result))

    def test_render_json(self):
        self.assertEqual(render(self.result, "json"), format_json(self.result))

    def test_render_csv(self):
        self.assertEqual(render(self.result, "csv"), format_csv(self.result))

    def test_render_unknown_raises(self):
        with self.assertRaises(ValueError):
            render(self.result, "xml")


class RulesTextTests(unittest.TestCase):
    def setUp(self):
        self.text = format_rules_text()

    def test_every_rule_id_listed_once(self):
        for rule in RULES:
            self.assertEqual(self.text.count(rule.id), 1, rule.id)

    def test_fix_line_per_rule(self):
        self.assertEqual(self.text.count("Fix: "), len(RULES))

    def test_contains_titles(self):
        self.assertIn("Private IPv4 address (RFC 1918)", self.text)
        self.assertIn("Punycode domain", self.text)
        self.assertIn("Duplicate indicator", self.text)

    def test_contains_severities(self):
        self.assertIn("IOC-005  high      Punycode domain", self.text)
        self.assertIn("IOC-001  medium    Private IPv4 address (RFC 1918)", self.text)

    def test_ends_with_newline(self):
        self.assertTrue(self.text.endswith("\n"))

    def test_each_rule_line_has_valid_severity(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertIn(rule.severity, SEVERITIES)
                self.assertIn(f"{rule.id}  {rule.severity}", self.text)


if __name__ == "__main__":
    unittest.main()
