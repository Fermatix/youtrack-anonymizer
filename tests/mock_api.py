"""Synthetic, loopback-only subset of the YouTrack API used by the exporter.

Run `python3 tests/mock_api.py --env-file PATH` and stop with Ctrl+C.
PATH must not exist. The mock never reads configuration or serves files.
"""

import argparse
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from urllib.parse import parse_qs, urlsplit


def _resources(omit_comment: bool) -> dict[str, list[dict]]:
    # All identities, contact details, links and secret markers are fictional.
    ava = {
        "$type": "User",
        "id": "1-1",
        "login": "ava.mockson",
        "fullName": "Ava Mockson",
        "email": "ava.mockson@example.invalid",
    }
    bo = {
        "$type": "User",
        "id": "1-2",
        "login": "bo.mockson",
        "fullName": "Bo Mockson",
        "email": "bo.mockson@example.invalid",
    }
    dev = {"$type": "Project", "id": "0-1", "shortName": "DEV", "name": "Development"}
    brand = {
        "$type": "Project",
        "id": "0-2",
        "shortName": "ZYLOMOCK",
        "name": "Zylomock",
    }
    first = {
        "$type": "Issue",
        "id": "2-1",
        "idReadable": "DEV-1",
        "numberInProject": 1,
        "summary": "Check UTF-8 encoding",
        "project": dev,
    }
    second = {
        "$type": "Issue",
        "id": "2-2",
        "idReadable": "ZYLOMOCK-2",
        "numberInProject": 2,
        "summary": "Test Zylomock import",
        "project": brand,
    }

    def issue(ref, related, reporter, description, count):
        return {
            **ref,
            "created": 1700000000000,
            "updated": 1700000060000,
            "description": description,
            "reporter": reporter,
            "commentsCount": count,
            "customFields": [
                {
                    "$type": "SingleUserIssueCustomField",
                    "name": "Assignee",
                    "value": ava,
                },
                {
                    "$type": "StateIssueCustomField",
                    "name": "State",
                    "value": {
                        "$type": "StateBundleElement",
                        "name": "Open",
                        "isResolved": False,
                    },
                },
            ],
            "links": [
                {
                    "$type": "IssueLink",
                    "direction": "BOTH",
                    "linkType": {"name": "Relates", "directed": False},
                    "issues": [related],
                }
            ],
        }

    def attachment(kind, identifier):
        return {
            "$type": kind,
            "id": identifier,
            "author": ava,
            "size": 42,
            "name": "Zylomock-ava.mockson.txt",
            "mimeType": "text/plain",
            "url": f"/api/files/{identifier}?signature=synthetic-only-signature",
        }

    comments = [
        {
            "$type": "IssueComment",
            "id": "4-1",
            "author": bo,
            "created": 1700000010000,
            "text": "@ava.mockson please check ZYLOMOCK-2. Call +1-202-555-0142.",
        },
        {
            "$type": "IssueComment",
            "id": "4-2",
            "author": ava,
            "created": 1700000020000,
            "text": "Test only: password=synthetic-only-password",
        },
    ]
    return {
        "/api/admin/projects": [
            {**dev, "leader": ava, "description": "Synthetic development project"},
            {**brand, "leader": bo, "description": "Synthetic client: Zylomock"},
        ],
        "/api/issues": [
            issue(
                first,
                second,
                ava,
                "See [ZYLOMOCK-2](https://tracker.example.invalid/issue/ZYLOMOCK-2).",
                2,
            ),
            issue(
                second,
                first,
                bo,
                "See DEV-1. Contact Ava Mockson at ava.mockson@example.invalid.",
                1,
            ),
        ],
        # The issue still declares two comments in the incomplete-export scenario.
        "/api/issues/2-1/comments": comments[:1] if omit_comment else comments,
        "/api/issues/2-2/comments": [
            {
                "$type": "IssueComment",
                "id": "4-3",
                "author": ava,
                "created": 1700000030000,
                "text": "Reproduce with DEV-1 and UTF-8.",
            },
        ],
        "/api/issues/2-1/attachments": [attachment("IssueAttachment", "5-1")],
        "/api/issues/2-2/attachments": [],
        "/api/articles": [
            {
                "$type": "Article",
                "id": "3-1",
                "idReadable": "DEV-A-1",
                "project": dev,
                "reporter": ava,
                "updatedBy": bo,
                "created": 1700000040000,
                "summary": "Synthetic import guide",
                "content": "@ava.mockson: DEV-1 and ZYLOMOCK-2. Test only: token=synthetic-only-token",
            }
        ],
        "/api/articles/3-1/attachments": [attachment("ArticleAttachment", "5-2")],
    }


def _handler(token: str, deny: bool, omit_comment: bool):
    resources = _resources(omit_comment)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            # Never log requests, headers or query strings.
            pass

        def reply(self, status, data):
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("Authorization") != f"Bearer {token}":
                return self.reply(401, {"error": "unauthorized"})
            if deny:
                return self.reply(403, {"error": "synthetic access denied"})
            url = urlsplit(self.path)
            rows = resources.get(url.path)
            if rows is None:
                return self.reply(404, {"error": "unknown resource"})
            # Field probes and regular page requests use the same immutable dataset.
            params = parse_qs(url.query, keep_blank_values=True)
            if url.path == "/api/issues" and "query" in params:
                query = params["query"][0]
                rows = [
                    row
                    for row in rows
                    if query == "project: {%s}" % row["project"]["shortName"]
                ]
            try:
                skip = int(params.get("$skip", ["0"])[0])
                top = int(params.get("$top", ["100"])[0])
            except ValueError:
                return self.reply(400, {"error": "invalid pagination"})
            if skip < 0 or top < 0:
                return self.reply(400, {"error": "invalid pagination"})
            self.reply(200, rows[skip : skip + top])

    return Handler


class MockYouTrack:
    """Use `with MockYouTrack() as api:` and pass api.base_url and api.token to the parser."""

    def __init__(self, *, deny: bool = False, omit_comment: bool = False):
        self.deny = deny
        self.omit_comment = omit_comment

    def __enter__(self):
        self.token = "perm:mock-" + secrets.token_urlsafe(24)
        handler = _handler(self.token, self.deny, self.omit_comment)
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = Thread(
            target=self._server.serve_forever, args=(0.05,), daemon=True
        )
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self._server.shutdown()
        self._thread.join()
        self._server.server_close()

    def write_env(self, path: str | Path) -> None:
        """Create a private, test-only configuration; never follow or replace an existing file."""
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(
                f"YOUTRACK_BASE_URL={self.base_url}\nYOUTRACK_TOKEN={self.token}\n"
            )
            output.write("YOUTRACK_PAGE_SIZE=1\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--env-file", type=Path, required=True, help="New test-only configuration file"
    )
    parser.add_argument(
        "--deny", action="store_true", help="Return HTTP 403 for authenticated requests"
    )
    parser.add_argument(
        "--omit-comment",
        action="store_true",
        help="Return fewer comments than declared",
    )
    args = parser.parse_args()
    with MockYouTrack(deny=args.deny, omit_comment=args.omit_comment) as api:
        try:
            api.write_env(args.env_file)
        except FileExistsError:
            parser.error("refusing to overwrite an existing file")
        except OSError as exc:
            parser.error(f"cannot create test configuration: {exc.strerror}")
        print(f"READY {api.base_url}", flush=True)
        try:
            Event().wait()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
