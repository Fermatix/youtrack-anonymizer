import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mock_api import MockYouTrack, _resources

from youtrack_anonymizer.__main__ import build, export, recheck
from youtrack_anonymizer.checks import leaked
from youtrack_anonymizer.inventory import FILES, Invalid, inspect, read, records, save
from youtrack_anonymizer.redact import Registry


class PermanentTokens(unittest.TestCase):
    def test_https_passes_both_formats_unchanged(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cfg = root / "secrets" / ".env"
            cfg.parent.mkdir()
            cfg.touch(mode=0o600)
            exe = root / ".venv" / "bin" / "youtrack-parser"
            exe.parent.mkdir(parents=True)
            exe.touch()
            for token in (
                "perm-synthetic.a_b-c",
                "perm:synthetic.a_b-c",
                "perm-",
                "perm:",
                "wrong",
            ):
                cfg.write_text(
                    "YOUTRACK_BASE_URL=https://tracker.example.invalid\nYOUTRACK_TOKEN="
                    + token
                    + "\n"
                )
                with patch("subprocess.run") as run:
                    run.return_value.returncode = 0
                    if len(token) <= 5:
                        with self.assertRaisesRegex(Invalid, "token_required"):
                            export(root, cfg, root / "raw")
                        run.assert_not_called()
                    else:
                        export(root, cfg, root / "raw")
                        self.assertEqual(
                            run.call_args.kwargs["env"]["YOUTRACK_TOKEN"], token
                        )
                        self.assertNotIn(token, str(run.call_args.args))

    def test_plain_token_in_free_text(self):
        reg = Registry()
        reg.compile({})
        for prefix in ("perm-", "perm:"):
            value = "Example: " + prefix + "synthetic.part_A-b.123"
            self.assertTrue(leaked(value, reg))
            self.assertEqual(reg.text(value), "Example: REDACTED")
            self.assertFalse(leaked(reg.text(value), reg))


def fixture(folder):
    api = _resources(False)
    folder.mkdir()
    for kind, filename in FILES.items():
        path = {"project": "admin/projects", "issue": "issues", "article": "articles"}[
            kind
        ]
        with (folder / filename).open("x") as out:
            for obj in api["/api/" + path]:
                if kind == "project":
                    p = obj
                else:
                    endpoint = "/api/" + path + "/" + obj["id"]
                    p = {kind: obj, "attachments": api[endpoint + "/attachments"]}
                    if kind == "issue":
                        p["comments"] = api[endpoint + "/comments"]
                print(
                    json.dumps(
                        {
                            "entity": kind,
                            "payload": p,
                            "exported_at": "2025-01-01T00:00:00Z",
                        }
                    ),
                    file=out,
                )
    manifest = inspect(folder, original=False)
    save(
        folder / "export_manifest.json",
        dict(manifest, schema="youtrack-export/1", complete=True, field_fallbacks=[]),
    )


def clean_audit(folder, report):
    # Synthetic test only. Production verdicts must come from an independent review.
    path = folder / "review.json"
    save(
        path,
        dict(
            sha256=report["sha256"], review="independent", verdict="clean", unresolved=0
        ),
    )
    return path


def checks(test, raw, out, report):
    test.assertEqual(report["reasons"], ["independent_review_required"])
    test.assertEqual(
        report["counts"],
        dict(issues=2, projects=2, comments=3, articles=1, attachments=2),
    )
    data = out / "data"
    all_text = "\n".join(path.read_text().lower() for path in data.iterdir())
    for mark in (
        "mockson",
        "zylomock",
        "example.invalid",
        "synthetic-only",
        "555-0142",
    ):
        test.assertTrue(
            any(mark in (raw / name).read_text().lower() for name in FILES.values())
        )
        test.assertNotIn(mark, all_text)
    first, second = [row["payload"] for row in records(data, "issue")]
    user = first["issue"]["reporter"]["login"]
    test.assertNotEqual(user, second["issue"]["reporter"]["login"])
    test.assertEqual(user, second["issue"]["customFields"][0]["value"]["fullName"])
    test.assertIn("@" + user, first["comments"][0]["text"])
    test.assertEqual(first["issue"]["idReadable"], "DEV-1")
    test.assertEqual(first["issue"]["customFields"][1]["value"]["name"], "Open")
    test.assertIn("UTF-8", first["issue"]["summary"])
    ref = first["issue"]["links"][0]["issues"][0]
    test.assertEqual(ref["id"], second["issue"]["id"])
    test.assertIn(ref["idReadable"], first["comments"][0]["text"])
    test.assertIn(ref["idReadable"], first["issue"]["description"])
    test.assertEqual(
        recheck(raw, out, clean_audit(out, report))["status"], "checks_passed"
    )


class Pipeline(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.raw = self.root / "raw"
        self.out = self.root / "candidate"
        fixture(self.raw)
        self.report = build(self.raw, self.out)

    def test_quality(self):
        checks(self, self.raw, self.out, self.report)
        repeat = build(self.raw, self.root / "repeat")
        self.assertEqual(self.report, repeat)
        with self.assertRaises(Invalid):
            build(self.raw, self.out)

    def test_bad_rows(self):
        with (self.raw / FILES["issue"]).open("a") as f:
            f.write("{oops\n")
        with self.assertRaises(ValueError):
            recheck(self.raw, self.out)

    def test_missing_comment(self):
        path = self.out / "data" / FILES["issue"]
        lines = path.read_text().splitlines()
        row = json.loads(lines[0])
        row["payload"]["comments"].pop()
        path.write_text(json.dumps(row) + "\n" + lines[1] + "\n")
        with self.assertRaisesRegex(Invalid, "comment_count"):
            recheck(self.raw, self.out)

    def test_broken_link(self):
        path = self.out / "data" / FILES["issue"]
        lines = path.read_text().splitlines()
        row = json.loads(lines[0])
        row["payload"]["issue"]["links"][0]["issues"][0]["idReadable"] = "BAD-9"
        path.write_text(json.dumps(row) + "\n" + lines[1] + "\n")
        with self.assertRaisesRegex(Invalid, "modified_output"):
            recheck(self.raw, self.out)

    def test_leak_after_review(self):
        path = self.out / "data" / FILES["article"]
        audit = clean_audit(self.out, self.report)
        doc = read(path)
        doc["payload"]["article"]["content"] = "leak@example.invalid"
        path.write_text(json.dumps(doc) + "\n")
        with self.assertRaisesRegex(Invalid, "modified_output"):
            recheck(self.raw, self.out, audit)

    def test_fix_requires_fresh_review(self):
        audit = clean_audit(self.out, self.report)
        fixed = self.root / "fixed"
        build(self.raw, fixed, {"Synthetic import": "Acme22"})
        self.assertIn("Acme22", (fixed / "data" / FILES["article"]).read_text())
        with self.assertRaisesRegex(Invalid, "stale_review"):
            recheck(self.raw, fixed, audit)

    def test_no_private_extras(self):
        save(self.out / "data" / "private.json", {})
        with self.assertRaisesRegex(Invalid, "unsafe_output"):
            recheck(self.raw, self.out)


@unittest.skipUnless(
    os.getenv("PARSER_DIR"), "set PARSER_DIR to the installed parser checkout"
)
class Integration(unittest.TestCase):
    def run_export(self, **flags):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        cfg = root / "secrets" / ".env"
        cfg.parent.mkdir()
        raw = root / "raw"
        out = root / "candidate"
        with MockYouTrack(**flags) as api:
            api.write_env(cfg)
            cmd = [
                sys.executable,
                "-m",
                "youtrack_anonymizer",
                "run",
                "--mock",
                "--parser",
                os.environ["PARSER_DIR"],
                "--env-file",
                str(cfg),
                "--raw",
                str(raw),
                "--out",
                str(out),
            ]
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotIn(api.token, result.stdout + result.stderr)
            self.assertEqual(result.returncode, 2)
            return raw, out, json.loads(result.stdout)

    def test_export(self):
        checks(self, *self.run_export())

    def test_denied(self):
        _, out, report = self.run_export(deny=True)
        self.assertFalse(out.exists())
        self.assertEqual(report["reasons"], ["export_failed_check_access_and_counts"])

    def test_truncated(self):
        _, out, report = self.run_export(omit_comment=True)
        self.assertFalse(out.exists())
        self.assertEqual(report["reasons"], ["export_failed_check_access_and_counts"])
