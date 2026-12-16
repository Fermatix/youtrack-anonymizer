"""Download YouTrack attachments and package them with the anonymized records."""

import argparse
import hashlib
import os
import re
import shutil
import sys
import zipfile
from itertools import zip_longest
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

from .redact import Registry

from .inventory import (
    FILES,
    Invalid,
    check_unchanged,
    digest,
    encode,
    inspect,
    read,
    records,
    require,
    save,
)

EXTENSIONS = set(
    "jpg jpeg png gif webp bmp heic tiff svg mp4 mov mkv webm avi wav mp3 ogg m4a pdf txt csv doc docx xls xlsx ppt pptx odt ods odp rtf md json xml log zip gz tar rar 7z psd fig sketch".split()
)


def attachments(obj):
    if isinstance(obj, dict):
        for k in sorted(obj):
            v = obj[k]
            if k == "attachments":
                require(isinstance(v, list), "bad_attachment_list")
                for item in v:
                    require(isinstance(item, dict), "bad_attachment")
                    yield item
            yield from attachments(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from attachments(item)


def inventory(raw, code=None):
    projects = {
        row["payload"]["id"]: row["payload"]["shortName"]
        for row in records(raw, "project")
    }
    require(
        projects and (code is None or list(projects.values()) == [code]),
        "scope_mismatch",
    )
    items = {}
    for kind in ("issue", "article"):
        for row in records(raw, kind):
            p = row["payload"]
            ref = p[kind]["project"]
            require(
                ref["id"] in projects and projects[ref["id"]] == ref["shortName"],
                "scope_mismatch",
            )
            for a in attachments(p):
                if a.get("removed") is True:
                    continue
                key = a["id"]
                require(
                    re.fullmatch(r"[0-9]+-[0-9]+", key) and not a.get("draft"),
                    "invalid_attachment",
                )
                size = a.get("size")
                require(type(size) is int and size >= 0, "invalid_size")
                if key in items:
                    require(items[key]["size"] == size, "inconsistent_size")
                    if items[key].get("url"):
                        continue
                items[key] = a
    return items


def filename(index, item):
    ext = (
        str(item.get("extension") or Path(item.get("name") or "").suffix)
        .lower()
        .lstrip(".")
    )
    return f"file-{index:08d}." + (ext if ext in EXTENSIONS else "bin")


def fetch(raw, env_file, one):
    from youtrack_parser.snapshot import configure
    from youtrack_parser.client import YouTrackClient

    cache = raw.parent / "original-files"
    config, code = configure(env_file, cache, one)
    stats = inspect(raw, original=True)
    items = inventory(raw, code)
    base = config.normalized_base_url
    paths = {urlsplit(base).path.rstrip("/") + "/api/files/", "/api/files/"}
    cache.mkdir(mode=0o700)
    require(
        shutil.disk_usage(cache).free > sum(a["size"] for a in items.values()),
        "insufficient_space",
    )
    files = {}
    with YouTrackClient(config) as client:
        for index, (key, item) in enumerate(items.items(), 1):
            url = item.get("url")
            require(isinstance(url, str) and url, "missing_attachment_url")
            parsed = urlsplit(urljoin(base + "/", url))
            require(
                not parsed.fragment
                and any(
                    parsed.path.startswith(prefix)
                    and re.fullmatch(
                        r"[A-Za-z0-9_-][A-Za-z0-9._~-]*", parsed.path[len(prefix) :]
                    )
                    for prefix in paths
                ),
                "invalid_file_route",
            )
            name = filename(index, item)
            # The parser checks the normalized origin before authorizing a request,
            # verifies TLS, refuses redirects and streams to a private destination.
            size, sha = client.download_to_path(url, cache / name)
            require(size == item["size"], "attachment_size_mismatch")
            files[key] = {"file": name, "size": size, "sha256": sha}
    check_unchanged(raw, stats, original=True)
    save(cache / "index.json", {"source": stats, "files": files})
    return len(files)


def inline_names(items, index):
    aliases = {}
    for key, item in items.items():
        name = (item.get("name") or "").strip()
        if len(name) < 3 or "." not in name:
            continue
        for text in (name, quote(name, safe="")):
            term = text.lower()
            path = "attachments/" + index[key]["file"]
            if aliases.setdefault(term, path) != path:
                aliases[term] = "REDACTED"
    matcher = Registry()
    matcher.compile(dict.fromkeys(aliases, "REDACTED"))
    matcher.terms.update(aliases)
    return matcher


def rewrite(value, matcher):
    if isinstance(value, dict):
        for k, v in value.items():
            if (
                isinstance(v, str)
                and k
                not in (
                    "id",
                    "idReadable",
                    "shortName",
                    "$type",
                    "sha256",
                    "relative_path",
                )
                and ("." in v or "%" in v)
            ):
                value[k] = matcher.replace_terms(v)
            else:
                rewrite(v, matcher)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            if isinstance(v, str):
                value[i] = matcher.replace_terms(v)
            else:
                rewrite(v, matcher)


def link(source, target, index, seen):
    for item, masked in zip_longest(attachments(source), attachments(target)):
        require(
            item is not None and masked is not None and "relative_path" not in masked,
            "attachment_structure_changed",
        )
        if item.get("removed") is True:
            continue
        key = item["id"]
        entry = index[key]
        require(masked.get("size") == entry["size"], "attachment_size_mismatch")
        masked["name"] = entry["file"]
        masked["relative_path"] = "attachments/" + entry["file"]
        masked["sha256"] = entry["sha256"]
        seen.add(key)


PROJECT_MAP = "project_map.json"


def add_project(projects, source, masked):
    alias = masked["shortName"]
    require(alias not in projects, "duplicate_project_alias")
    name = source.get("name")
    require(isinstance(name, str) and name.strip(), "missing_project_name")
    projects[alias] = {"name": name, "shortName": source["shortName"]}


def check_issue_key(projects, source, masked):
    alias, _, number = masked["idReadable"].rpartition("-")
    require(
        alias in projects
        and alias == masked["project"]["shortName"]
        and number.isdecimal()
        and projects[alias]["shortName"] == source["project"]["shortName"]
        and projects[alias]["shortName"] + "-" + number == source["idReadable"],
        "issue_key_mismatch",
    )


def archive(folder, path, expected, projects):
    mapping = (encode(projects) + "\n").encode("utf-8")
    with zipfile.ZipFile(
        path, "x", compression=zipfile.ZIP_DEFLATED, allowZip64=True
    ) as z:
        z.mkdir("attachments/")
        for name in sorted(expected):
            z.write(
                folder / name,
                name,
                compress_type=zipfile.ZIP_STORED
                if name.startswith("attachments/")
                else zipfile.ZIP_DEFLATED,
            )
        z.writestr(PROJECT_MAP, mapping)
    with zipfile.ZipFile(path) as z:
        require(
            len(z.namelist()) == len(expected) + 2
            and set(z.namelist()) == set(expected) | {"attachments/", PROJECT_MAP},
            "bad_zip_layout",
        )
        require(z.read(PROJECT_MAP) == mapping, "bad_project_map")
        for name, sha in expected.items():
            with z.open(name) as f:
                require(
                    hashlib.file_digest(f, "sha256").hexdigest()
                    == sha
                    == digest(folder / name),
                    "bad_zip_hash",
                )


def pack(raw, data, out):
    require(
        data in [raw.parent / f"candidate{i}" / "data" for i in range(1, 4)]
        and not data.parent.is_symlink()
        and not data.is_symlink(),
        "invalid_candidate",
    )
    cache = raw.parent / "original-files"
    require(cache.is_dir() and not cache.is_symlink(), "invalid_cache")
    state = read(data.parent / "private" / "round.json")
    idx = read(cache / "index.json")
    stats = inspect(raw, original=True)
    require(state["source"] == idx["source"] == stats, "input_changed")
    current = inspect(data, original=False)
    require(
        hashlib.sha256(encode(current["files"]).encode()).hexdigest()
        == state["sha256"],
        "candidate_changed",
    )
    index = idx["files"]
    items = inventory(raw)
    require(items.keys() == index.keys(), "incomplete_cache")
    out.mkdir(mode=0o700)
    folder = out / "youtrack"
    folder.mkdir(mode=0o700)
    dest = folder / "attachments"
    dest.mkdir(mode=0o700)
    expected = {}
    seen = set()
    for i, (key, item) in enumerate(items.items(), 1):
        name = filename(i, item)
        entry = index[key]
        src = cache / name
        require(
            entry["file"] == name
            and src.is_file()
            and not src.is_symlink()
            and src.stat().st_size == entry["size"] == item["size"],
            "invalid_cached_file",
        )
        shutil.copyfile(src, dest / name)
        require(digest(dest / name) == entry["sha256"], "file_changed")
        expected["attachments/" + name] = entry["sha256"]
    matcher = inline_names(items, index)
    projects = {}
    for kind, name in FILES.items():
        with (folder / name).open("x", encoding="utf-8") as stream:
            for a, b in zip_longest(records(raw, kind), records(data, kind)):
                require(a is not None and b is not None, "row_count_changed")
                rewrite(b["payload"], matcher)
                if kind == "project":
                    add_project(projects, a["payload"], b["payload"])
                else:
                    if kind == "issue":
                        check_issue_key(
                            projects, a["payload"][kind], b["payload"][kind]
                        )
                    link(a["payload"], b["payload"], index, seen)
                stream.write(encode(b) + "\n")
        expected[name] = digest(folder / name)
    require(seen == set(index), "orphan_attachment")
    check_unchanged(data, current, original=False)
    check_unchanged(raw, stats, original=True)
    require(
        inspect(folder, original=False)["counts"] == stats["counts"],
        "output_coverage_mismatch",
    )
    archive(folder, out / "youtrack.zip", expected, projects)
    return folder


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    download = sub.add_parser("fetch")
    group = download.add_mutually_exclusive_group(required=True)
    group.add_argument("--one", action="store_true")
    group.add_argument("--all", action="store_true")
    download.add_argument("--env-file", type=Path, required=True)
    package = sub.add_parser("pack")
    package.add_argument("--data", type=Path, required=True)
    package.add_argument("--out", type=Path, required=True)
    for cmd in (download, package):
        cmd.add_argument("--raw", type=Path, required=True)
    args = parser.parse_args()
    try:
        require(not args.raw.is_symlink(), "unsafe_source")
        if args.operation == "fetch":
            print(fetch(args.raw.resolve(), args.env_file, args.one))
        else:
            folder = pack(
                args.raw.resolve(),
                args.data.parent.parent.resolve()
                / args.data.parent.name
                / args.data.name,
                args.out.absolute(),
            )
            print(folder)
            print(folder.parent / "youtrack.zip")
        return 0
    except Invalid as exc:
        print(str(exc), file=sys.stderr)
    except Exception as exc:
        status = re.fullmatch(r"Attachment HTTP status (\d{3})", str(exc))
        print(
            "attachment_http_" + status[1]
            if status
            else "bundle_failed: " + type(exc).__name__,
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
