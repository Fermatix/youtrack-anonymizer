"""Strict, streaming reader for youtrack-parser snapshots. No values in errors."""

import hashlib
import json
from pathlib import Path

FILES = {
    "project": "projects.jsonl",
    "issue": "issues.jsonl",
    "article": "knowledge_base_articles.jsonl",
}


class Invalid(Exception):
    """Only constant, non-sensitive error codes may be used here."""


def require(condition, code):
    if not condition:
        raise Invalid(code)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_json_field")
        result[key] = value
    return result


def load(text):
    def invalid(_value):
        raise Invalid("invalid_number")

    return json.loads(text, object_pairs_hook=unique, parse_constant=invalid)


def encode(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    )


def read(path):
    require(path.is_file() and not path.is_symlink(), "missing_or_unsafe_file")
    return load(path.read_text(encoding="utf-8"))


def save(path, obj):
    with path.open("x", encoding="utf-8") as f:
        f.write(encode(obj) + "\n")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _lines(stream, hasher):
    for chunk in stream:
        if hasher is not None:
            hasher.update(chunk)
        line = chunk.decode("utf-8")
        # Preserve text-mode universal newlines, including lone CR records.
        if "\r" in line:
            from io import StringIO

            yield from StringIO(line, newline=None)
        else:
            yield line


def records(folder: Path, kind, *, hasher=None):
    path = folder / FILES[kind]
    require(path.is_file() and not path.is_symlink(), "missing_or_unsafe_jsonl")
    with path.open("rb") as stream:
        for line in _lines(stream, hasher):
            record = load(line)
            require(
                isinstance(record, dict) and record.get("entity") == kind,
                "wrong_entity",
            )
            require(
                set(record) == {"entity", "payload", "exported_at"},
                "unexpected_envelope",
            )
            require(isinstance(record["payload"], dict), "bad_payload")
            yield record


def main_object(row):
    p = row["payload"]
    return p if row["entity"] == "project" else p[row["entity"]]


def inspect(folder, *, original):
    counts = dict.fromkeys(
        ("projects", "issues", "comments", "articles", "attachments"), 0
    )
    files = {}
    checked = 0
    projects = set()
    issue_keys = set()
    article_comments = 0
    missing_projects = 0
    for kind, filename in FILES.items():
        ids = set()
        hasher = hashlib.sha256()
        for row in records(folder, kind, hasher=hasher):
            p = row["payload"]
            obj = main_object(row)
            require(
                isinstance(obj, dict) and isinstance(obj.get("id"), str) and obj["id"],
                "missing_id",
            )
            require(obj["id"] not in ids, "duplicate_id")
            ids.add(obj["id"])
            counts[kind + "s"] += 1
            if kind == "project":
                require(
                    isinstance(obj.get("shortName"), str) and obj["shortName"],
                    "missing_prefix",
                )
                projects.add(obj["id"])
                continue
            require(isinstance(p["attachments"], list), "bad_attachments")
            counts["attachments"] += len(p["attachments"])
            if obj.get("project") and obj["project"].get("id") not in projects:
                missing_projects += 1
            if kind == "article":
                article_comments += len(obj.get("comments") or [])
                continue
            key = obj.get("idReadable")
            require(key and key not in issue_keys, "missing_or_duplicate_key")
            issue_keys.add(key)
            require(isinstance(p["comments"], list), "bad_comments")
            comment_ids = [c["id"] for c in p["comments"]]
            require(
                all(comment_ids) and len(set(comment_ids)) == len(comment_ids),
                "bad_comment_ids",
            )
            counts["comments"] += len(comment_ids)
            if obj.get("commentsCount") is not None:
                require(
                    obj["commentsCount"] == len(comment_ids), "comment_count_mismatch"
                )
                checked += 1
        files[filename] = {"rows": len(ids), "sha256": hasher.hexdigest()}
    require(counts["issues"] or counts["articles"], "empty_export")
    stats = {
        "counts": counts,
        "files": files,
        "article_comments": article_comments,
        "missing_project_refs": missing_projects,
        "issues_with_comments_count": checked,
    }
    if original:
        stats["field_fallback_count"] = _manifest_fallbacks(folder, stats)
    return stats


def _manifest_fallbacks(folder, stats):
    manifest = read(folder / "export_manifest.json")
    require(
        manifest.get("schema") == "youtrack-export/1"
        and manifest.get("complete") is True,
        "incomplete_export",
    )
    for field in ("files", "counts", "issues_with_comments_count"):
        require(stats[field] == manifest[field], "manifest_mismatch")
    require(isinstance(manifest["field_fallbacks"], list), "invalid_fallbacks")
    return len(manifest["field_fallbacks"])


def check_unchanged(folder, stats, *, original):
    # The validated rows were hashed as parsed. Byte equality therefore also
    # proves equality of all derived counts and schema checks.
    code = "input_changed" if original else "output_changed"
    for filename in FILES.values():
        path = folder / filename
        require(path.is_file() and not path.is_symlink(), "missing_or_unsafe_jsonl")
        require(digest(path) == stats["files"][filename]["sha256"], code)
    if original:
        require(_manifest_fallbacks(folder, stats) == stats["field_fallback_count"], code)
