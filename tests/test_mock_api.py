"""Exercise the synthetic exporter API using only the Python standard library."""

import io
import json
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode, urlsplit

if __package__:
    from . import mock_api
else:
    import mock_api


def get(api, path, *, token=None, **params):
    url = urlsplit(api.base_url)
    conn = HTTPConnection(url.hostname, url.port, timeout=3)
    try:
        auth = api.token if token is None else token
        target = path + ("?" + urlencode(params) if params else "")
        conn.request("GET", target, headers={"Authorization": f"Bearer {auth}"})
        response = conn.getresponse()
        return response.status, json.load(response)
    finally:
        conn.close()


class MockApiTests(unittest.TestCase):
    def test_loopback_auth_and_denial(self):
        with mock_api.MockYouTrack() as api, mock_api.MockYouTrack(deny=True) as denied:
            self.assertRegex(api.base_url, r"^http://127\.0\.0\.1:[1-9]\d*$")
            self.assertNotEqual(api.base_url, denied.base_url)
            self.assertEqual(
                get(api, "/api/admin/projects", token=denied.token)[0], 401
            )
            self.assertEqual(get(denied, "/api/admin/projects")[0], 403)
            self.assertEqual(get(api, "/api/unknown")[0], 404)

    def test_probe_filter_and_pagination(self):
        with mock_api.MockYouTrack() as api:
            path = "/api/admin/projects"
            query = {"fields": "id,leader(id,login)", "$top": 1, "$skip": 0}
            status, first = get(api, path, **query)
            self.assertEqual(status, 200)
            self.assertEqual([p["shortName"] for p in first], ["DEV"])
            self.assertEqual(get(api, path, **query), (200, first))
            query["$skip"] = 1
            self.assertEqual(get(api, path, **query)[1][0]["shortName"], "ZYLOMOCK")
            query["$skip"] = 2
            self.assertEqual(get(api, path, **query), (200, []))
            for invalid in ("-1", "bad"):
                self.assertEqual(get(api, path, **{"$skip": invalid})[0], 400)
            for key, issue in (("DEV", "DEV-1"), ("ZYLOMOCK", "ZYLOMOCK-2")):
                status, rows = get(api, "/api/issues", query=f"project: {{{key}}}")
                self.assertEqual(status, 200)
                self.assertEqual([item["idReadable"] for item in rows], [issue])
            self.assertEqual(
                get(api, "/api/issues", query="project: {NONE}"), (200, [])
            )

    def test_cross_references_and_synthetic_markers(self):
        with mock_api.MockYouTrack() as api:
            _, (first, second) = get(api, "/api/issues")
            ava, bo = first["reporter"], second["reporter"]
            self.assertNotEqual(ava["id"], bo["id"])
            self.assertEqual(ava["fullName"].split()[-1], bo["fullName"].split()[-1])
            for issue, linked in ((first, second), (second, first)):
                ref = issue["links"][0]["issues"][0]
                self.assertEqual(ref["id"], linked["id"])
                self.assertIn(ref["idReadable"], issue["description"])
                self.assertEqual(issue["customFields"][0]["value"], ava)
                status, comments = get(api, f"/api/issues/{issue['id']}/comments")
                self.assertEqual(status, 200)
                self.assertEqual(len(comments), issue["commentsCount"])
            _, comments = get(api, "/api/issues/2-1/comments")
            self.assertIn("@" + ava["login"], comments[0]["text"])
            self.assertEqual(comments[1]["author"], ava)
            self.assertIn("password=", comments[1]["text"])
            _, (article,) = get(api, "/api/articles")
            self.assertEqual(article["reporter"], ava)
            self.assertIn("token=", article["content"])
            for parent in ("issues/2-1", "articles/3-1"):
                status, (attachment,) = get(api, f"/api/{parent}/attachments")
                self.assertEqual(status, 200)
                self.assertNotIn("base64Content", attachment)
                self.assertEqual(get(api, attachment["url"])[0], 404)
            self.assertEqual(get(api, "/api/issues/2-2/attachments"), (200, []))

    def test_missing_comment_survives_pagination(self):
        with mock_api.MockYouTrack(omit_comment=True) as api:
            _, (first,) = get(api, "/api/issues", query="project: {DEV}")
            path = f"/api/issues/{first['id']}/comments"
            self.assertEqual(first["commentsCount"], 2)
            self.assertEqual(len(get(api, path, **{"$top": 1, "$skip": 0})[1]), 1)
            self.assertEqual(get(api, path, **{"$top": 1, "$skip": 1}), (200, []))

    def test_cli_writes_new_private_test_config_only(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "synthetic-config"
            out, err = io.StringIO(), io.StringIO()
            with (
                patch.object(sys, "argv", ["mock_api", "--env-file", str(path)]),
                redirect_stdout(out),
                redirect_stderr(err),
                patch.object(mock_api, "Event"),
            ):
                mock_api.main()
                original = path.read_bytes()
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                config = dict(
                    line.split("=", 1) for line in original.decode().splitlines()
                )
                self.assertEqual(
                    out.getvalue(), f"READY {config['YOUTRACK_BASE_URL']}\n"
                )
                self.assertEqual(config["YOUTRACK_PAGE_SIZE"], "1")
                with self.assertRaises(SystemExit) as failure:
                    mock_api.main()
                self.assertEqual(failure.exception.code, 2)
                self.assertIn("refusing to overwrite", err.getvalue())
                self.assertNotIn(
                    config["YOUTRACK_TOKEN"], out.getvalue() + err.getvalue()
                )
                self.assertEqual(path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
