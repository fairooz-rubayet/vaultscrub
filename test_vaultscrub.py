"""Stdlib unittest suite:  python -m unittest discover -v"""

import tempfile
import unittest
from pathlib import Path

import vaultscrub as vs


def types_in(text, **kw):
    return [f.type for f in vs.scan_text(text, **kw)]


class DetectorTests(unittest.TestCase):
    def test_email(self):
        self.assertIn("email", types_in("mail alice@example.com now"))
        redacted, findings = vs.redact_text("mail alice@example.com now")
        self.assertEqual(redacted, "mail [REDACTED_EMAIL] now")
        self.assertEqual(findings[0].masked, "a***@e***.com")

    def test_credit_card_requires_luhn(self):
        self.assertIn("credit_card", types_in("card 4111 1111 1111 1111 ok"))
        self.assertNotIn("credit_card", types_in("card 4111 1111 1111 1112 no"))

    def test_aadhaar_and_pan(self):
        found = types_in("aadhaar 2345 6789 0123 pan ABCDE1234F")
        self.assertIn("aadhaar", found)
        self.assertIn("pan", found)

    def test_ssn(self):
        self.assertIn("ssn", types_in("ssn 123-45-6789"))
        self.assertNotIn("ssn", types_in("ssn 000-45-6789"))

    def test_cloud_and_ai_keys(self):
        text = "AKIAIOSFODNN7EXAMPLE ghp_" + "a" * 36 + " sk-" + "b" * 24
        found = types_in(text)
        for kind in ("aws_access_key", "github_token", "openai_key"):
            self.assertIn(kind, found)

    def test_generic_secret_assignment_keeps_key_name(self):
        text = 'password = "correcthorsebatterystaple"'
        redacted, findings = vs.redact_text(text)
        self.assertEqual(redacted, 'password = "[REDACTED_SECRET]"')
        self.assertEqual([f.type for f in findings], ["generic_secret"])

    def test_specific_key_inside_assignment_redacts_once_and_stays_clean(self):
        text = 'api_key = "AKIAIOSFODNN7EXAMPLE"'
        redacted, _ = vs.redact_text(text)
        self.assertEqual(vs.scan_text(redacted), [])

    def test_private_key_block_removed_entirely(self):
        text = ("before\n-----BEGIN RSA PRIVATE KEY-----\n"
                "SECRETBODY123\n-----END RSA PRIVATE KEY-----\nafter")
        redacted, findings = vs.redact_text(text)
        self.assertNotIn("SECRETBODY123", redacted)
        self.assertEqual([f.type for f in findings], ["private_key"])

    def test_phone_india_and_us(self):
        self.assertIn("phone", types_in("call +91 98765 43210"))
        self.assertIn("phone", types_in("call (555) 010-1234"))

    def test_ips_only_when_requested(self):
        self.assertNotIn("ipv4", types_in("host 192.168.1.1"))
        self.assertIn("ipv4", types_in("host 192.168.1.1", include_ips=True))

    def test_clean_text_has_no_findings(self):
        self.assertEqual(vs.scan_text("just a normal sentence about lunch."), [])

    def test_mask_never_reveals_full_secret(self):
        for value, kind in [("alice@example.com", "email"),
                            ("4111111111111111", "credit_card"),
                            ("AKIAIOSFODNN7EXAMPLE", "aws_access_key")]:
            masked = vs.mask_secret(value, kind)
            self.assertNotIn(value, masked)
            self.assertIn("***", masked)


class FileWalkTests(unittest.TestCase):
    def test_scan_and_redact_folder_skips_binary(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "notes.txt").write_text(
                "email bob@example.com card 4111 1111 1111 1111\n", encoding="utf-8")
            (root / "blob.bin").write_bytes(b"\x00\x01\x02alice@example.com")
            (root / ".git").mkdir()
            (root / ".git" / "hidden.txt").write_text("alice@example.com", encoding="utf-8")

            results, scanned, skipped = vs.scan_path(root)
            self.assertEqual(scanned, 1)
            self.assertEqual(len(results), 2)

            out = root.parent / (root.name + "-redacted")
            removed = vs.redact_path(root, out)
            self.assertEqual(removed, 2)
            remaining, _, _ = vs.scan_path(out)
            self.assertEqual(remaining, [])
            self.assertIn("[REDACTED_EMAIL]",
                          (out / "notes.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
