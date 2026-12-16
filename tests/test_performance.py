"""Synthetic regressions for long non-matches and streaming integrity."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from youtrack_anonymizer.checks import leaked
from youtrack_anonymizer.inventory import FILES, Invalid, check_unchanged, inspect, save
from youtrack_anonymizer.redact import Registry, SECRET, redact_contacts


class Performance(unittest.TestCase):
    def test_scoped_references_and_escaped_contacts(self):
        reg = Registry()
        reg.register({"shortName": "SAMPLE", "id": "0-1"})
        reg.register({"idReadable": "SAMPLE-A-2", "id": "3-2"})
        reg.register({"idReadable": "REMOTE-4", "id": "2-4"})
        reg.compile({})
        self.assertEqual(reg.readable("SAMPLE-A-2"), "PRJ1-A-2")
        self.assertEqual(reg.readable("REMOTE-4"), "PRJ2-4")
        self.assertEqual(reg.text("See REMOTE-4."), "See PRJ2-4.")
        for value in (
            "contact%40example.invalid",
            "custom://",
            "x://sample",
            "abc%40test",
        ):
            self.assertEqual(reg.text(value), "REDACTED")
            self.assertFalse(leaked(reg.text(value), reg))
        self.assertEqual(reg.text("HTTP %20 test"), "HTTP %20 test")

    def test_secret_assignments_in_code(self):
        reg = Registry()
        reg.compile({})
        for name in (
            "client_secret",
            "bot_token",
            "private_key",
            "pwd",
            "refreshToken",
        ):
            text = f'{name} = "synthetic example"'
            self.assertTrue(leaked(text, reg))
            self.assertEqual(reg.text(text), "REDACTED")
        self.assertEqual(reg.text("compass = enabled"), "compass = enabled")

    def test_long_runs(self):
        reg = Registry()
        reg.compile({})
        chain = "a." * 12000
        self.assertFalse(leaked(chain, reg))
        self.assertTrue(leaked(chain + "z://", reg))
        self.assertEqual(redact_contacts(chain + "example/path"), "REDACTED")
        self.assertEqual(redact_contacts(chain + "192.0.2.3"), chain + "REDACTED")
        for start in ("ул.", "23", "-----BEGIN"):
            self.assertIsNone(SECRET.search(start + " " * 12000 + "!"))

    def test_overlapping_spaces(self):
        for value in ("ул.  Я, 42", "23  A St", "23    road", "ул.   \tдом 7"):
            self.assertIsNotNone(SECRET.fullmatch(value))

    def test_revalidate_bytes_without_reparsing(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for name in FILES.values():
                (folder / name).touch()
            path = folder / FILES["article"]
            path.write_bytes(
                b'{"entity":"article","exported_at":"now","payload":'
                b'{"article":{"id":"a"},"attachments":[]}}\r\n'
            )
            stats = inspect(folder, original=False)
            save(
                folder / "export_manifest.json",
                dict(
                    stats, schema="youtrack-export/1", complete=True, field_fallbacks=[]
                ),
            )
            original = inspect(folder, original=True)
            with patch(
                "youtrack_anonymizer.inventory.records", side_effect=AssertionError
            ):
                check_unchanged(folder, stats, original=False)
                check_unchanged(folder, original, original=True)
            path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n"))
            with self.assertRaisesRegex(Invalid, "output_changed"):
                check_unchanged(folder, stats, original=False)
            with self.assertRaisesRegex(Invalid, "input_changed"):
                check_unchanged(folder, original, original=True)
