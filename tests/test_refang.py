"""Tests for defang, refang and defang-marker detection."""

import unittest

from iocforge.refang import defang, defang_markers, refang


class DefangTests(unittest.TestCase):
    def test_defang_https(self):
        self.assertEqual(defang("https://example.com"), "hxxps://example[.]com")

    def test_defang_http(self):
        self.assertEqual(defang("http://example.com/a"), "hxxp://example[.]com/a")

    def test_defang_ftp(self):
        self.assertEqual(defang("ftp://files.example.com"), "fxp://files[.]example[.]com")

    def test_defang_email(self):
        self.assertEqual(defang("admin@example.com"), "admin[@]example[.]com")

    def test_defang_ip(self):
        self.assertEqual(defang("185.220.101.45"), "185[.]220[.]101[.]45")

    def test_defang_path_and_port(self):
        self.assertEqual(
            defang("http://10.0.0.1:8080/update.ps1"),
            "hxxp://10[.]0[.]0[.]1:8080/update[.]ps1",
        )

    def test_defang_leaves_plain_text(self):
        self.assertEqual(defang("no indicators here"), "no indicators here")

    def test_defang_is_case_insensitive_for_scheme(self):
        self.assertEqual(defang("HTTPS://example.com"), "hxxps://example[.]com")

    def test_defang_all_dots(self):
        self.assertEqual(defang("a.b.c"), "a[.]b[.]c")


class RefangTests(unittest.TestCase):
    def test_refang_hxxp(self):
        self.assertEqual(refang("hxxp://example.com"), "http://example.com")

    def test_refang_hxxps(self):
        self.assertEqual(refang("hxxps://example.com"), "https://example.com")

    def test_refang_uppercase_scheme(self):
        self.assertEqual(refang("HXXPS://example.com"), "https://example.com")

    def test_refang_fxp(self):
        self.assertEqual(refang("fxp://example.com"), "ftp://example.com")

    def test_refang_square_brackets(self):
        self.assertEqual(refang("example[.]com"), "example.com")

    def test_refang_round_brackets(self):
        self.assertEqual(refang("example(.)com"), "example.com")

    def test_refang_curly_brackets(self):
        self.assertEqual(refang("example{.}com"), "example.com")

    def test_refang_dot_word(self):
        self.assertEqual(refang("example[dot]com"), "example.com")

    def test_refang_at_bracket(self):
        self.assertEqual(refang("admin[@]example[.]com"), "admin@example.com")

    def test_refang_at_word(self):
        self.assertEqual(refang("admin[at]example[.]com"), "admin@example.com")

    def test_refang_colon_bracket(self):
        self.assertEqual(refang("hxxp[:]//example[.]com"), "http://example.com")

    def test_refang_scheme_bracket(self):
        self.assertEqual(refang("hxxp[://]example[.]com"), "http://example.com")

    def test_refang_slash_bracket(self):
        self.assertEqual(refang("hxxp:[//]example[.]com"), "http://example.com")

    def test_refang_leaves_clean_text(self):
        self.assertEqual(refang("https://example.com/a.b"), "https://example.com/a.b")

    def test_refang_combined(self):
        raw = "hxxps://paypa1-verify[.]top/login[.]php"
        self.assertEqual(refang(raw), "https://paypa1-verify.top/login.php")


class RoundTripTests(unittest.TestCase):
    def test_roundtrip_samples(self):
        samples = [
            "https://example.com",
            "http://example.com:8080/path/file.exe?x=1",
            "https://sub.example.co.uk/login",
            "ftp://files.example.org/pub",
            "admin@example.com",
            "185.220.101.45",
            "CVE-2024-12345",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(refang(defang(sample)), sample)

    def test_roundtrip_paragraph(self):
        text = "Block 185.220.101.45 and evil[.]top; mail admin@example.com about hxxp://x[.]com."
        once = defang(refang(text))
        self.assertEqual(refang(once), refang(text))


class DefangMarkerTests(unittest.TestCase):
    def test_no_markers_in_clean_text(self):
        self.assertEqual(defang_markers("visit https://example.com"), ())

    def test_detects_hxxp(self):
        self.assertEqual(defang_markers("hxxp://x"), ("hxxp",))

    def test_detects_hxxps_once(self):
        self.assertEqual(defang_markers("hxxps://x"), ("hxxp",))

    def test_detects_dot_bracket(self):
        self.assertEqual(defang_markers("example[.]com"), ("[.]",))

    def test_detects_dot_word(self):
        self.assertEqual(defang_markers("example[dot]com"), ("[dot]",))

    def test_detects_at_bracket(self):
        self.assertEqual(defang_markers("a[@]b"), ("[@]",))

    def test_detects_at_word(self):
        self.assertEqual(defang_markers("a[at]b"), ("[@]",))

    def test_detects_round_and_curly_dots(self):
        self.assertEqual(defang_markers("a(.)b"), ("(.)",))
        self.assertEqual(defang_markers("a{.}b"), ("{.}",))

    def test_detects_colon_bracket(self):
        self.assertEqual(defang_markers("hxxp[:]//x"), ("[:]", "hxxp"))

    def test_detects_scheme_bracket(self):
        self.assertEqual(defang_markers("hxxp[://]x"), ("[://]", "hxxp"))

    def test_multiple_markers_sorted_unique(self):
        markers = defang_markers("hxxp://a[.]b[@]c[.]d")
        self.assertEqual(markers, ("[.]", "[@]", "hxxp"))

    def test_markers_are_tuple(self):
        self.assertIsInstance(defang_markers("x[.]y"), tuple)


if __name__ == "__main__":
    unittest.main()
