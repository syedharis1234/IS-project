"""Unit tests for Data Privacy Guardian modules."""

import os
import tempfile
import unittest

from detector import (
    CATEGORY_EMAIL,
    CATEGORY_PASSWORD,
    CATEGORY_PHONE,
    scan_text,
)
from file_handler import read_text_file, save_report_file
from report_generator import generate_report, get_security_suggestions, mask_sensitive_value


class TestDetector(unittest.TestCase):
    def test_empty_input(self):
        result = scan_text("")
        self.assertEqual(result.total, 0)
        self.assertEqual(result.risk_level, "Safe")

    def test_email_detection(self):
        text = "Contact alice.smith@example.com or bob_99@company.org for help."
        result = scan_text(text)
        self.assertEqual(result.counts[CATEGORY_EMAIL], 2)
        self.assertEqual(result.counts[CATEGORY_PHONE], 0)
        self.assertEqual(result.counts[CATEGORY_PASSWORD], 0)

    def test_phone_detection_and_false_positive_filtering(self):
        text = (
            "Call +92 300 1234567 or (555) 867-5309 or 0300-7654321.\n"
            "Ignore date 2026-12-12 and version v2.4.1 and order 12345."
        )
        result = scan_text(text)
        self.assertEqual(result.counts[CATEGORY_PHONE], 3)

    def test_password_detection(self):
        text = (
            'password=MySecret123\n'
            'db_password=Sup3rS3cret!2026\n'
            'pwd: "Admin@2026"\n'
            "pass is LetMeIn99\n"
            "compass: North\n"
            "normal sentence without credentials."
        )
        result = scan_text(text)
        self.assertEqual(result.counts[CATEGORY_PASSWORD], 4)
        self.assertEqual(result.risk_level, "High")

    def test_no_false_positives_on_clean_text(self):
        text = "Meeting at 10 AM on 2026-12-12 to discuss release v1.0.2 and UI design."
        result = scan_text(text)
        self.assertEqual(result.total, 0)
        self.assertEqual(result.risk_level, "Safe")


class TestFileHandler(unittest.TestCase):
    def test_read_and_save_txt_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            src = os.path.join(tmpdir, "test_input.txt")
            with open(src, "w", encoding="utf-8") as f:
                f.write("Email: user@example.com")

            content = read_text_file(src)
            self.assertEqual(content, "Email: user@example.com")

            report_path = os.path.join(tmpdir, "out", "report.txt")
            saved = save_report_file(report_path, "Sample Report")
            self.assertTrue(os.path.exists(saved))

    def test_reject_non_txt_extension(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bad = os.path.join(tmpdir, "data.csv")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("a,b,c")
            with self.assertRaises(ValueError):
                read_text_file(bad)


class TestReportGenerator(unittest.TestCase):
    def test_report_generation_and_masking(self):
        text = "Email: alice@example.com\npassword=SecretPass1"
        result = scan_text(text)

        report_unmasked = generate_report(result, source_name="sample.txt", mask_values=False)
        self.assertIn("alice@example.com", report_unmasked)
        self.assertIn("Total Sensitive Entries : 2", report_unmasked)

        report_masked = generate_report(result, source_name="sample.txt", mask_values=True)
        self.assertNotIn("alice@example.com", report_masked)
        self.assertNotIn("SecretPass1", report_masked)

        suggestions = get_security_suggestions(result)
        self.assertGreaterEqual(len(suggestions), 2)

        masked_email = mask_sensitive_value(result.detections[0])
        self.assertIn("@example.com", masked_email)


if __name__ == "__main__":
    unittest.main()
