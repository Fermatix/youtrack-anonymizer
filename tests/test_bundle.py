import importlib.util
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from youtrack_anonymizer.__main__ import run_round
from youtrack_anonymizer.inventory import FILES, Invalid, inspect, records, save
from youtrack_anonymizer.bundle import (
    fetch,
    pack,
    inventory,
    filename,
    check_issue_key,
    add_project,
)


@unittest.skipUnless(importlib.util.find_spec("youtrack_parser"), "requires parser")
class Bundle(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.w = Path(temp.name).resolve()
        self.raw = self.w / "raw"
        self.raw.mkdir()
        self.cfg = self.w / ".env"
        self.cfg.touch(mode=0o600)
        self.cfg.write_text(
            "YOUTRACK_BASE_URL=https://tracker.example.invalid\nYOUTRACK_TOKEN=perm-synthetic\nYOUTRACK_PROJECT=DEV\n"
        )
        self.file = {
            "id": "4-1",
            "size": 3,
            "name": "EXAMPLE.png",
            "url": "/api/files/abc?sig=example",
        }

    def snapshot(self):
        ref = {"id": "0-1", "shortName": "DEV", "name": "Example Project"}
        files = [self.file] if self.file else []
        rows = {
            "project": ref,
            "issue": {
                "issue": {
                    "id": "2-1",
                    "project": ref,
                    "idReadable": "DEV-1",
                    "commentsCount": 1,
                    "summary": "Example.png",
                    "description": "First Second",
                },
                "attachments": files,
                "comments": [{"id": "3-1", "attachments": files}],
            },
        }
        for k, name in FILES.items():
            if k not in rows:
                (self.raw / name).touch()
                continue
            save(
                self.raw / name,
                {
                    "entity": k,
                    "payload": rows[k],
                    "exported_at": "2025-01-01T00:00:00Z",
                },
            )
        save(
            self.raw / "export_manifest.json",
            dict(
                inspect(self.raw, original=False),
                schema="youtrack-export/1",
                complete=True,
                field_fallbacks=[],
            ),
        )

    def download(self):
        import httpx

        with patch.object(
            httpx.HTTPTransport,
            "handle_request",
            return_value=httpx.Response(200, content=b"abc"),
        ) as get:
            count = fetch(self.raw, self.cfg, True)
            self.assertEqual(get.call_count, count)
            return count

    def test_roundtrip(self):
        self.snapshot()
        self.assertEqual(self.download(), 1)
        data = run_round(self.raw, 1)
        out = self.w / "delivery"
        folder = pack(self.raw, data, out)
        issue = next(records(folder, "issue"))["payload"]
        link = issue["attachments"][0]["relative_path"]
        self.assertEqual(link, issue["comments"][0]["attachments"][0]["relative_path"])
        self.assertEqual(issue["issue"]["summary"], link)
        with zipfile.ZipFile(out / "youtrack.zip") as archive:
            self.assertEqual(
                set(archive.namelist()),
                set(FILES.values()) | {"attachments/", link, "project_map.json"},
            )
            alias = next(records(folder, "project"))["payload"]["shortName"]
            self.assertEqual(
                json.loads(archive.read("project_map.json")),
                {alias: {"name": "Example Project", "shortName": "DEV"}},
            )
            self.assertFalse((folder / "project_map.json").exists())
            self.assertEqual(archive.read(link), b"abc")
        (folder.parent.parent / "original-files" / Path(link).name).write_bytes(b"xyz")
        with self.assertRaisesRegex(Invalid, "file_changed"):
            pack(self.raw, data, self.w / "again")

    def test_project_map_with_repeated_names_and_hyphenated_keys(self):
        self.file = None
        self.snapshot()
        keys = ["Dev-One", "Dev-Two"]
        self.cfg.write_text(
            "YOUTRACK_BASE_URL=https://tracker.example.invalid\nYOUTRACK_TOKEN=perm-synthetic\n"
        )
        for kind in ("project", "issue"):
            row = next(records(self.raw, kind))
            with (self.raw / FILES[kind]).open("w", encoding="utf-8") as f:
                for i, key in enumerate(keys, 1):
                    ref = {"id": f"0-{i}", "shortName": key, "name": "Пример"}
                    if kind == "project":
                        row["payload"] = dict(ref, description="Internal description")
                    else:
                        row["payload"]["issue"].update(
                            id=f"2-{i}", project=ref, idReadable=f"{key}-007"
                        )
                        row["payload"]["comments"][0]["id"] = f"3-{i}"
                    f.write(json.dumps(row) + "\n")
        manifest = self.raw / "export_manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    **json.loads(manifest.read_text()),
                    **inspect(self.raw, original=False),
                }
            )
        )
        self.assertEqual(fetch(self.raw, self.cfg, False), 0)
        folder = pack(self.raw, run_round(self.raw, 1), self.w / "delivery")
        with zipfile.ZipFile(folder.parent / "youtrack.zip") as z:
            mapping = json.loads(z.read("project_map.json"))
            aliases = [p["payload"]["shortName"] for p in records(folder, "project")]
            self.assertEqual(
                mapping,
                {
                    a: {"name": "Пример", "shortName": k}
                    for a, k in zip(aliases, keys, strict=True)
                },
            )
            for row, key in zip(records(folder, "issue"), keys, strict=True):
                alias, _, number = row["payload"]["issue"]["idReadable"].rpartition("-")
                self.assertEqual(
                    mapping[alias]["shortName"] + "-" + number, key + "-007"
                )

    def test_project_map_rejects_conflicts(self):
        source = {"shortName": "Dev-One", "name": "Project"}
        masked = {"shortName": "PRJ1"}
        mapping = {}
        add_project(mapping, source, masked)
        with self.assertRaisesRegex(Invalid, "duplicate_project_alias"):
            add_project(mapping, source, masked)
        with self.assertRaisesRegex(Invalid, "issue_key_mismatch"):
            check_issue_key(
                mapping,
                {"project": source, "idReadable": "Dev-One-34"},
                {"project": masked, "idReadable": "PRJ1-35"},
            )

    def test_package_each_completed_round(self):
        self.snapshot()
        self.assertEqual(self.download(), 1)
        rules = {}
        for number, expected in enumerate(
            ("First Second", "City1 Second", "City1 City2"), 1
        ):
            with self.subTest(number=number):
                path = None
                if number > 1:
                    rules["First" if number == 2 else "Second"] = f"City{number - 1}"
                    path = self.w / f"rules-{number}.json"
                    save(path, rules)
                data = run_round(self.raw, number, path)
                out = self.w / f"delivery-{number}"
                folder = pack(self.raw, data, out)
                issue = next(records(folder, "issue"))["payload"]
                self.assertEqual(issue["issue"]["description"], expected)
                with zipfile.ZipFile(out / "youtrack.zip") as archive:
                    self.assertEqual(
                        archive.read(FILES["issue"]),
                        (folder / FILES["issue"]).read_bytes(),
                    )
                    self.assertEqual(
                        archive.read(issue["attachments"][0]["relative_path"]), b"abc"
                    )

    def test_wrong_project(self):
        self.snapshot()
        with self.assertRaisesRegex(Invalid, "scope_mismatch"):
            inventory(self.raw, "OTHER")

    def test_empty(self):
        self.file = None
        self.snapshot()
        self.assertEqual(self.download(), 0)
        folder = pack(self.raw, run_round(self.raw, 1), self.w / "delivery")
        self.assertEqual(list((folder / "attachments").iterdir()), [])

    def test_other_origin(self):
        from youtrack_parser.client import YouTrackApiError

        self.file["url"] = "https://other.invalid/api/files/abc"
        self.snapshot()
        with patch("httpx.HTTPTransport.handle_request") as request:
            with self.assertRaises(YouTrackApiError):
                fetch(self.raw, self.cfg, True)
            request.assert_not_called()

    def test_bad_path_and_size(self):
        self.assertEqual(filename(1, {"extension": "../escape"}), "file-00000001.bin")
        self.file["size"] = 5
        self.snapshot()
        with self.assertRaisesRegex(Invalid, "size_mismatch"):
            self.download()
        self.assertFalse((self.w / "original-files" / "index.json").exists())
