"""Re-read all three files. Compare to the original and a separate residual scan."""

import hashlib
import re
from itertools import zip_longest
from urllib.parse import unquote

from .inventory import FILES, encode, inspect, read, records, require
from .redact import CONTACT, EMAIL, SECRET, URL, objects

SUSPECT = re.compile(
    r"(?i)\b(?:[a-z][a-z0-9+.-]*://|www\.|perm[:-])|(?<!\S)[^\s@]{1,120}@[^\s@]{1,200}\.[a-z]+|\b(?:[a-f0-9]{1,4}:){5,7}[a-f0-9]{1,4}\b|\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b"
)


def strings(value):
    if isinstance(value, dict):
        for k, item in value.items():
            yield k
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, str):
        yield value


def leaked(value, reg):
    text = unquote(value)
    if text == "REDACTED" or re.fullmatch(r"(?:user|ref|Acme|City)\d+", text):
        return False
    if (
        SUSPECT.search(text)
        or EMAIL.search(text)
        or URL.search(text)
        or SECRET.search(text)
    ):
        return True
    if CONTACT.search(re.sub(r"@user\d+\b", "", text)):
        return True
    return reg.replace_terms(text) != text


def verify(raw, output, reg, original, audit=None):
    require(
        not output.is_symlink()
        and {p.name for p in output.iterdir()} == set(FILES.values()),
        "unsafe_output",
    )
    current = inspect(output, original=False)
    for key in (
        "counts",
        "article_comments",
        "issues_with_comments_count",
        "missing_project_refs",
    ):
        require(current[key] == original[key], "output_coverage_mismatch")
    reasons = set(reg.errors)
    if original["field_fallback_count"]:
        reasons.add("api_field_fallback")
    if current["missing_project_refs"]:
        reasons.add("missing_project_reference")
    if current["counts"]["issues"] != current["issues_with_comments_count"]:
        reasons.add("comment_count_unavailable")
    issues = {}
    links = set()
    residuals = 0
    for kind in FILES:
        for source, target in zip_longest(records(raw, kind), records(output, kind)):
            require(source is not None and target is not None, "row_count_changed")
            require(encode(reg.transform(source)) == encode(target), "modified_output")
            if kind == "issue":
                issue = target["payload"]["issue"]
                issues[issue["id"]] = issue["idReadable"]
            for d in objects(target["payload"]):
                if "idReadable" in d and "id" in d and kind == "issue":
                    links.add((d["id"], d["idReadable"]))
            residuals += sum(leaked(s, reg) for s in strings(target))
    if any(issues.get(i) != k for i, k in links):
        reasons.add("unresolved_issue_link")
    if residuals:
        reasons.add("residuals")
    require(inspect(raw, original=True) == original, "input_changed")
    require(inspect(output, original=False) == current, "output_changed")
    fingerprint = hashlib.sha256(encode(current["files"]).encode()).hexdigest()
    audit_count = 0
    if audit is None:
        reasons.add("independent_review_required")
    else:
        verdict = read(audit)
        require(
            set(verdict) == {"sha256", "review", "verdict", "unresolved"}
            and verdict["sha256"] == fingerprint,
            "invalid_or_stale_review",
        )
        require(
            verdict["review"] == "independent"
            and verdict["verdict"] in ("clean", "findings")
            and type(verdict["unresolved"]) is int
            and verdict["unresolved"] >= 0,
            "bad_review",
        )
        audit_count = 1
        if verdict["verdict"] != "clean" or verdict["unresolved"]:
            reasons.add("review_findings")
    return {
        "status": "needs_review" if reasons else "checks_passed",
        "reasons": sorted(reasons),
        "sha256": fingerprint,
        "counts": current["counts"],
        "article_comments": current["article_comments"],
        "api_field_fallbacks": original["field_fallback_count"],
        "residual_strings": residuals,
        "independent_reviews_for_snapshot": audit_count,
        "attachments_downloaded": False,
        "prefixes_changed": sum(k != v for k, v in reg.prefixes.items()),
        "checks": [
            "manifest",
            "schema",
            "counts",
            "source_replay",
            "links",
            "residual_scan",
        ],
        "scope": "API-visible data only; no attachment bodies; not a guarantee of anonymity",
    }
