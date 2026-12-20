"""End-to-end tests for the iocforge command line interface."""

import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from iocforge.rules import RULES
from support import run_cli

ALL_RULE_IDS = [f"IOC-{i:03d}" for i in range(1, 14)]


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "iocforge 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_unknown_command_is_usage_error(self):
        proc = run_cli("frobnicate")
        self.assertEqual(proc.returncode, 2)


class ExtractExitCodeTests(unittest.TestCase):
    def test_defanged_report_exit_one(self):
        proc = run_cli("extract", "examples/defanged-report.txt")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("6 indicators", proc.stdout)
        self.assertIn("7 findings", proc.stdout)
        self.assertIn("[HIGH] IOC-010", proc.stdout)

    def test_defanged_report_critical_threshold_exits_zero(self):
        proc = run_cli("extract", "examples/defanged-report.txt", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("7 findings", proc.stdout)

    def test_defanged_report_low_threshold_exits_one(self):
        proc = run_cli("extract", "examples/defanged-report.txt", "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)

    def test_phishing_email_exit_one(self):
        proc = run_cli("extract", "examples/phishing-email.txt")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("6 indicators", proc.stdout)
        self.assertIn("7 findings", proc.stdout)

    def test_phishing_email_critical_threshold_exits_zero(self):
        proc = run_cli("extract", "examples/phishing-email.txt", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)

    def test_mixed_logs_default_exits_zero(self):
        proc = run_cli("extract", "examples/mixed-logs.txt")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("8 indicators", proc.stdout)
        self.assertIn("6 findings", proc.stdout)

    def test_mixed_logs_medium_threshold_exits_one(self):
        proc = run_cli("extract", "examples/mixed-logs.txt", "--min-severity", "medium")
        self.assertEqual(proc.returncode, 1)

    def test_mixed_logs_low_threshold_exits_one(self):
        proc = run_cli("extract", "examples/mixed-logs.txt", "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)

    def test_clean_example_exits_zero(self):
        proc = run_cli("extract", "examples/clean.txt")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("4 indicators", proc.stdout)
        self.assertIn("No findings.", proc.stdout)

    def test_clean_example_low_threshold_exits_zero(self):
        proc = run_cli("extract", "examples/clean.txt", "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)


class ExtractFormatTests(unittest.TestCase):
    def test_json_format(self):
        proc = run_cli("extract", "examples/defanged-report.txt", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "iocforge")
        self.assertEqual(report["summary"]["indicators"], 6)
        self.assertEqual(report["summary"]["findings"]["total"], 7)
        self.assertEqual(len(report["indicators"]), 6)

    def test_json_clean(self):
        proc = run_cli("extract", "examples/clean.txt", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"]["findings"]["total"], 0)
        self.assertEqual(report["summary"]["by_type"]["url"], 3)

    def test_csv_format(self):
        proc = run_cli("extract", "examples/defanged-report.txt", "--format", "csv")
        self.assertEqual(proc.returncode, 1)
        rows = list(csv.reader(io.StringIO(proc.stdout)))
        self.assertEqual(rows[0], ["type", "value", "count"])
        self.assertEqual(len(rows), 7)
        self.assertIn(["md5", "44d88612fea8a8f36de82e1278abb02f", "1"], rows)

    def test_csv_clean(self):
        proc = run_cli("extract", "examples/clean.txt", "--format", "csv")
        self.assertEqual(proc.returncode, 0)
        rows = list(csv.reader(io.StringIO(proc.stdout)))
        self.assertEqual(rows[0], ["type", "value", "count"])
        self.assertEqual(len(rows), 5)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli("extract", "examples/clean.txt", "--format", "json", "-o", str(out))
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["source"], "examples/clean.txt")

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("extract", "examples/clean.txt", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("extract", "examples/clean.txt", "--format", "xml")
        self.assertEqual(proc.returncode, 2)


class TypeFilterTests(unittest.TestCase):
    def test_type_filter_url_json(self):
        proc = run_cli("extract", "examples/defanged-report.txt", "--type", "url", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual([i["type"] for i in report["indicators"]], ["url", "url"])
        self.assertEqual(report["summary"]["by_type"]["url"], 2)
        self.assertEqual(report["summary"]["by_type"]["ipv4"], 0)

    def test_type_filter_excludes_other_findings(self):
        proc = run_cli("extract", "examples/defanged-report.txt", "--type", "url", "--format", "json")
        report = json.loads(proc.stdout)
        self.assertTrue(report["findings"])
        for finding in report["findings"]:
            self.assertIn(finding["indicator_type"], ("url", "input"))

    def test_type_filter_email_csv(self):
        proc = run_cli("extract", "examples/defanged-report.txt", "--type", "email", "--format", "csv")
        rows = list(csv.reader(io.StringIO(proc.stdout)))
        self.assertEqual(rows[1], ["email", "billing@paypa1-verify.top", "1"])

    def test_type_filter_multiple_types(self):
        proc = run_cli("extract", "examples/defanged-report.txt", "--type", "ipv4,cve", "--format", "json")
        report = json.loads(proc.stdout)
        self.assertEqual([i["type"] for i in report["indicators"]], ["ipv4", "cve"])

    def test_type_filter_ignores_empty_items_and_spaces(self):
        proc = run_cli("extract", "examples/clean.txt", "--type", " url , email ", "--format", "csv")
        rows = list(csv.reader(io.StringIO(proc.stdout)))
        self.assertEqual({r[0] for r in rows[1:]}, {"url", "email"})

    def test_unknown_type_exits_two(self):
        proc = run_cli("extract", "examples/clean.txt", "--type", "ipv6")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown indicator type: ipv6", proc.stderr)

    def test_type_filter_can_clear_all_findings(self):
        proc = run_cli("extract", "examples/mixed-logs.txt", "--type", "cve")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("1 indicator", proc.stdout)


class StdinTests(unittest.TestCase):
    def test_extract_from_stdin(self):
        proc = run_cli("extract", "-", stdin="visit https://evil.xyz/a.exe\n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("<stdin>", proc.stdout)
        self.assertIn("https://evil.xyz/a.exe", proc.stdout)

    def test_extract_from_stdin_json(self):
        proc = run_cli("extract", "-", "--format", "json", stdin="admin@example.com\n")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["source"], "<stdin>")
        self.assertEqual(report["indicators"], [{"type": "email", "value": "admin@example.com", "count": 1}])

    def test_extract_empty_stdin(self):
        proc = run_cli("extract", "-", stdin="")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("0 indicators", proc.stdout)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_file_exits_two(self):
        proc = run_cli("extract", "examples/does-not-exist.txt")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("iocforge: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_directory_input_exits_two(self):
        proc = run_cli("extract", "examples")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("is a directory", proc.stderr)

    def test_empty_file_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.txt"
            path.write_text("", encoding="utf-8")
            proc = run_cli("extract", str(path))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("0 indicators", proc.stdout)
        self.assertIn("(none)", proc.stdout)


class DefangRefangCommandTests(unittest.TestCase):
    def test_defang_literal(self):
        proc = run_cli("defang", "https://example.com/login")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "hxxps://example[.]com/login\n")

    def test_refang_literal(self):
        proc = run_cli("refang", "hxxps://example[.]com/login")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "https://example.com/login\n")

    def test_defang_stdin(self):
        proc = run_cli("defang", "-", stdin="mail admin@example.com")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "mail admin[@]example[.]com\n")

    def test_refang_stdin(self):
        proc = run_cli("refang", "-", stdin="billing[@]evil[.]xyz")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "billing@evil.xyz\n")

    def test_defang_reads_file_path(self):
        proc = run_cli("defang", "examples/clean.txt")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("hxxps://wiki[.]example[.]org/runbook", proc.stdout)

    def test_refang_reads_file_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "notes.txt"
            path.write_text("Payload: hxxp://185[.]220[.]101[.]45/update[.]exe\n", encoding="utf-8")
            proc = run_cli("refang", str(path))
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "Payload: http://185.220.101.45/update.exe\n")

    def test_defang_then_refang_roundtrip(self):
        literal = "https://paypa1-verify.top/login.php"
        defanged = run_cli("defang", literal).stdout.strip()
        self.assertEqual(defanged, "hxxps://paypa1-verify[.]top/login[.]php")
        refanged = run_cli("refang", defanged).stdout.strip()
        self.assertEqual(refanged, literal)

    def test_defang_empty_literal_exits_zero(self):
        proc = run_cli("defang", "")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")


class RulesCommandTests(unittest.TestCase):
    def test_rules_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)

    def test_rules_match_catalog(self):
        proc = run_cli("rules")
        for rule in RULES:
            self.assertIn(rule.title, proc.stdout)
        self.assertEqual(proc.stdout.count("Fix: "), len(RULES))


if __name__ == "__main__":
    unittest.main()
