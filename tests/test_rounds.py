import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_pipeline import fixture
from youtrack_anonymizer.__main__ import run_round
from youtrack_anonymizer.inventory import FILES, Invalid, read, save


class Rounds(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.raw = self.root / "raw"
        fixture(self.raw)

    def test_cli_prints_only_directory_and_stops_at_three(self):
        base = [
            sys.executable,
            "-m",
            "youtrack_anonymizer",
            "round",
            "--raw",
            str(self.raw),
        ]
        rules = {}
        for number in range(1, 5):
            args = base + ["--number", str(number)]
            if number > 1:
                rules[f"Example Place {number}"] = f"City{number}"
                path = self.root / f"corrections-{number}.json"
                save(path, rules)
                args += ["--rules", str(path)]
            result = subprocess.run(args, capture_output=True, text=True)
            out = self.root / f"candidate{number}"
            if number == 4:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(out.exists())
                break
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, str((out / "data").resolve()) + "\n")
            self.assertEqual(result.stderr, "")
            self.assertEqual({p.name for p in out.iterdir()}, {"data", "private"})
            self.assertEqual(
                {p.name for p in (out / "data").iterdir()}, set(FILES.values())
            )
            self.assertEqual(
                set(read(out / "private" / "round.json")),
                {"source", "residual_strings", "sha256"},
            )

    def test_no_review_or_rule_drift(self):
        with patch("youtrack_anonymizer.__main__.verify", side_effect=AssertionError):
            run_round(self.raw, 1)
            with self.assertRaisesRegex(Invalid, "already_started"):
                run_round(self.raw, 1)
            rules = self.root / "rules.json"
            save(rules, {"Example Place": "City1"})
            run_round(self.raw, 2, rules)
            with self.assertRaisesRegex(Invalid, "no_new_rules"):
                run_round(self.raw, 3, rules)
            changed = self.root / "changed.json"
            save(changed, {"Example Place": "City2", "Example Place Two": "City3"})
            with self.assertRaisesRegex(Invalid, "changed_rule"):
                run_round(self.raw, 3, changed)

    def test_tampering_is_not_completion(self):
        with (self.raw / FILES["issue"]).open("ab") as stream:
            stream.write(b" ")
        with self.assertRaises(ValueError):
            run_round(self.raw, 1)
        self.assertFalse((self.root / "candidate1").exists())
