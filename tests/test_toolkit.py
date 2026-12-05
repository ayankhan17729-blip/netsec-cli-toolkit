"""Unit tests for the Networking & Cybersecurity Foundations Toolkit."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

from network_header_audit import classify_ipv4, grade_security_headers
from password_auditor import audit_password


class ToolkitTests(unittest.TestCase):
    def test_strong_and_weak_passwords(self) -> None:
        weak = audit_password("abc123")
        self.assertEqual(weak["rating"], "Weak")
        self.assertGreaterEqual(len(weak["warnings"]), 2)

        strong = audit_password("Rizvi#Ecs!2026Net")
        self.assertEqual(strong["rating"], "Strong")
        self.assertGreaterEqual(strong["score"], 80)
        self.assertTrue(strong["character_classes"]["symbols"])

    def test_security_header_grading(self) -> None:
        full_headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        }
        report = grade_security_headers(full_headers)
        self.assertEqual(report["score_percent"], 100)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["missing_headers"], [])

    def test_ipv4_classification_and_validation(self) -> None:
        priv = classify_ipv4("192.168.10.5")
        self.assertTrue(priv["valid"])
        self.assertTrue(priv["is_private"])

        pub = classify_ipv4("8.8.8.8")
        self.assertTrue(pub["valid"])
        self.assertFalse(pub["is_private"])

        bad = classify_ipv4("999.168.1.1")
        self.assertFalse(bad["valid"])


if __name__ == "__main__":
    unittest.main()
