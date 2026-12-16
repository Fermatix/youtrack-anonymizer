"""Anonymize YouTrack records in up to three rounds using a shared identity map."""

import argparse
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from .checks import measure, verify
from .inventory import FILES, Invalid, encode, inspect, read, records, require, save
from .redact import discover


def export(parser, env_file, raw, *, simulate=False):
    require(not raw.exists() and not raw.is_symlink(), "use_fresh_raw_directory")
    require(
        env_file.is_file()
        and not env_file.is_symlink()
        and not env_file.stat().st_mode & 0o077,
        "private_env_required",
    )
    cfg = {}
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        require(
            sep
            and key in ("YOUTRACK_BASE_URL", "YOUTRACK_TOKEN", "YOUTRACK_PAGE_SIZE")
            and key not in cfg,
            "invalid_env",
        )
        cfg[key] = value.strip()
    endpoint = urlsplit(cfg.get("YOUTRACK_BASE_URL", ""))
    require(
        endpoint.hostname
        and not (
            endpoint.username
            or endpoint.password
            or endpoint.query
            or endpoint.fragment
        ),
        "invalid_endpoint",
    )
    if simulate:
        require(
            endpoint.scheme == "http"
            and endpoint.hostname == "127.0.0.1"
            and cfg.get("YOUTRACK_TOKEN", "").startswith("perm:mock-"),
            "test_only",
        )
    else:
        require(endpoint.scheme == "https", "https_required")
    require(
        cfg.get("YOUTRACK_TOKEN", "").startswith(("perm-", "perm:"))
        and len(cfg["YOUTRACK_TOKEN"]) > 5,
        "token_required",
    )
    require(0 < int(cfg.get("YOUTRACK_PAGE_SIZE", "100")) <= 1000, "invalid_page_size")
    env = {
        k: os.environ[k]
        for k in ("PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT")
        if k in os.environ
    }
    env.update(cfg)
    exe = parser / ".venv" / "bin" / "youtrack-parser"
    require(exe.is_file(), "parser_not_installed")
    result = subprocess.run(
        [
            str(exe.resolve()),
            "export",
            "--no-download-attachments",
            "--verify-tls",
            "--fail-fast",
            "--output-dir",
            str(raw.resolve()),
        ],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    require(result.returncode == 0, "export_failed_check_access_and_counts")


def write_candidate(raw, out, rules):
    require(not out.exists() and not out.is_symlink(), "use_fresh_output_directory")
    out.mkdir(mode=0o700)
    reg = discover(raw, rules or {})
    private = out / "private"
    private.mkdir(mode=0o700)
    save(private / "rules.json", rules or {})
    data = out / "data"
    data.mkdir(mode=0o700)
    for kind, filename in FILES.items():
        with (data / filename).open("x", encoding="utf-8") as stream:
            for row in records(raw, kind):
                stream.write(encode(reg.transform(row)) + "\n")
    save(
        private / "map.json",
        {
            "terms": reg.terms,
            "users": reg.users,
            "ids": reg.ids,
            "projects": reg.projects,
            "prefixes": reg.prefixes,
        },
    )
    return reg


def run_round(raw, number, rules_path=None):
    """One baseline or one cumulative correction. Output is always local."""
    require(number in (1, 2, 3), "round_limit")
    require(raw.is_dir() and not raw.is_symlink(), "invalid_raw_directory")
    raw = raw.resolve()
    out = raw.parent / f"candidate{number}"
    require(not out.exists() and not out.is_symlink(), "round_already_started")
    require((number == 1) == (rules_path is None), "wrong_rules_for_round")
    rules = read(rules_path) if rules_path is not None else {}
    require(isinstance(rules, dict), "bad_rules")
    normalized = {k.strip().lower(): v for k, v in rules.items()}
    require(len(normalized) == len(rules), "duplicate_rule")
    stats = inspect(raw, original=True)
    if number > 1:
        previous = raw.parent / f"candidate{number - 1}"
        require(not previous.is_symlink(), "invalid_previous_round")
        private = previous / "private"
        require(not private.is_symlink(), "invalid_previous_round")
        state = read(private / "round.json")
        require(state["source"] == stats, "input_changed")
        prior = read(private / "rules.json")
        require(len(normalized) > len(prior), "no_new_rules")
        for k, v in prior.items():
            require(normalized.get(k.strip().lower()) == v, "changed_rule")
    reg = write_candidate(raw, out, normalized)
    data = out / "data"
    _, _, residuals, fingerprint = measure(raw, data, reg, stats)
    save(
        out / "private" / "round.json",
        {
            "source": stats,
            "sha256": fingerprint,
            "residual_strings": residuals,
        },
    )
    return data


def build(raw, out, rules=None):
    stats = inspect(raw, original=True)
    reg = write_candidate(raw, out, rules)
    report = verify(raw, out / "data", reg, stats)
    save(out / "precheck.json", report)
    return report


def recheck(raw, out, audit=None):
    stats = inspect(raw, original=True)
    reg = discover(raw, read(out / "private" / "rules.json"))
    return verify(raw, out / "data", reg, stats, audit)


def cli():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="operation", required=True)
    init = sub.add_parser("init")
    init.add_argument("--env-file", required=True, type=Path)
    iteration = sub.add_parser(
        "round", help="Run an anonymization round on the complete snapshot"
    )
    iteration.add_argument("--raw", required=True, type=Path)
    iteration.add_argument("--number", required=True, type=int, choices=(1, 2, 3))
    iteration.add_argument("--rules", type=Path)
    for op in ("run", "build", "verify"):
        cmd = sub.add_parser(op)
        cmd.add_argument("--raw", type=Path, required=True)
        cmd.add_argument("--out", type=Path, required=True)
        if op == "run":
            cmd.add_argument("--parser", type=Path, required=True)
            cmd.add_argument("--env-file", type=Path, required=True)
            cmd.add_argument("--mock", action="store_true", help="Loopback test only")
        if op == "verify":
            cmd.add_argument("--audit", type=Path)
            cmd.add_argument("--report", type=Path, required=True)
        else:
            cmd.add_argument("--rules", type=Path)
    args = ap.parse_args()
    if args.operation == "round":
        try:
            path = run_round(args.raw, args.number, args.rules)
        except Invalid as exc:
            ap.exit(1, f"round: {exc}\n")
        except Exception:
            ap.exit(1, "round: invalid_input_or_io\n")
        print(path)
        ap.exit(0)
    if args.operation == "init":
        args.env_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with args.env_file.open("x", encoding="utf-8") as f:
            f.write("YOUTRACK_BASE_URL=\nYOUTRACK_TOKEN=\n")
        return {"status": "waiting_for_configuration"}
    if args.operation == "verify":
        require(
            not args.report.resolve().is_relative_to((args.out / "data").resolve()),
            "report_inside_data",
        )
        report = recheck(args.raw, args.out, args.audit)
        save(args.report, report)
        return report
    if args.operation == "run":
        require(not args.out.exists(), "use_fresh_output_directory")
        export(args.parser, args.env_file, args.raw, simulate=args.mock)
    return build(args.raw, args.out, read(args.rules) if args.rules else {})


def main():
    os.umask(0o077)
    try:
        report = cli()
    except Invalid as exc:
        report = {"status": "needs_review", "reasons": [str(exc)]}
    except Exception as exc:
        # Never interpolate parser errors, paths, values or credentials into a report.
        report = {
            "status": "needs_review",
            "reasons": ["invalid_input_or_io", type(exc).__name__],
        }
    print(encode(report))
    return 2 if report["status"] == "needs_review" else 0


if __name__ == "__main__":
    sys.exit(main())
