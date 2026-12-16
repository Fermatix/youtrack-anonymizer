# YouTrack anonymizer

Local **pseudonymization** of the JSONL snapshot produced by [youtrack-parser](https://github.com/Fermatix/youtrack-parser). Python 3.11+ on Linux/macOS, standard library only. Run `python3 -m youtrack_anonymizer` from this checkout. Only `run` starts the separately installed exporter; there is no remote model, telemetry, upload, or automatic approval.

## Best effort: one to three rounds

Start with a complete local parser snapshot in a private workspace. This workflow
uses only `round`. It neither requests nor produces an approval, and never needs
an audit file. No network calls are made. For example:

```sh
umask 077
python3 -m youtrack_anonymizer round --raw "$W/raw" --number 1
# Only if additional safe literal rules have been identified locally:
python3 -m youtrack_anonymizer round --raw "$W/raw" --number 2 --rules "$W/secrets/rules-2.json"
python3 -m youtrack_anonymizer round --raw "$W/raw" --number 3 --rules "$W/secrets/rules-3.json"
```

Round 1 builds a registry and transforms all records. For each optional correction,
inspect remaining identifiers locally. Supply a cumulative JSON object mapping
literal strings to `REDACTED`, `userN`, `PRJN`, `AcmeN` or `CityN` (positive N).
Keep previous mappings and add new ones only. Each round rebuilds from the same
ordered source. It checks hashes, counts, schema and exact transformation replay.
It prints only the absolute path to `candidateN/data` next to the raw directory.
Stop when no safe new corrections remain or after round 3. Never share raw data,
private dictionaries or state. Completion does not guarantee anonymity.

## Optional local bundle with ORIGINAL attachment bytes

Only use this if the original contents (including internal metadata) may be
transferred. Pseudonymous file names **do not** sanitize the files. Do not execute
attachments. This ZIP is not encrypted. Use a private workspace and protect it.
Use Python from the parser virtual environment with its `snapshot` module.
After a successful `snapshot --one`, promptly fetch the associated files. For
`snapshot --all` use `fetch --all` instead with the same two-variable config.

```sh
umask 077
"$PY" -m youtrack_anonymizer.bundle fetch --one --env-file "$W/secrets/.env" --raw "$W/raw"
# Run the rounds above. RESULT is the last successful round's absolute data path.
"$PY" -m youtrack_anonymizer.bundle pack --raw "$W/raw" --data "$RESULT" --out "$W/delivery"
```

Fetch uses only same-origin API file routes, deduplicates by attachment ID,
skips explicitly removed records, and checks sizes. Only the private cache
`original-files/` next to the snapshot keeps the index. Pack requires an unused
output path. It verifies the round and file hashes, adds `relative_path` and
`sha256` to attachment records, and produces `youtrack/` plus `youtrack.zip`.
The ZIP contains only three JSONL files and `attachments/`, including an empty
directory when needed. Never use partial output after a nonzero exit.

## Separate review-gated workflow (run, build, verify)

Use a new private workspace outside any synced or version-controlled directory. In the commands below `W` is its absolute path and `P` is the absolute path of a reviewed parser checkout with a local `.venv` created by `uv sync --frozen`. Check both revisions before installation. Only use an account authorized for **all** projects and articles that it can read. No project filter is applied.

```sh
umask 077
python3 -m youtrack_anonymizer init --env-file "$W/secrets/.env"
```

In YouTrack use Profile → Security → Permanent Tokens. Edit the new private file yourself: set `YOUTRACK_BASE_URL` to the HTTPS instance base (no `/api`) and `YOUTRACK_TOKEN` to the permanent token. Literal values, no quotes, no shell expansion. Never send these values to an agent, print the file, put the token in command arguments, or commit it. The launcher passes it through the parser subprocess environment, not to the review steps. Keep the file private (0600). Revoke the token after use if it was created for this export.

```sh
python3 -m youtrack_anonymizer run --parser "$P" --env-file "$W/secrets/.env" \
  --raw "$W/raw" --out "$W/candidate"
```

**Exit 2 is expected before independent review.** Inspect the returned JSON, not just the exit code. The only ordinary pending reason is `independent_review_required`. Missing precheck, invalid JSON, permission errors, missing comments, unexpected counts, unresolved links, field fallback or other reasons are not approvals. Keep failed attempts private. A new export needs a new, empty location. Never reuse partial raw data. An optional literal dictionary can be supplied with `--rules`.

The exporter uses verified TLS, `--fail-fast` and `--no-download-attachments`. It must produce `export_manifest.json` (`youtrack-export/1`). We check hashes, counts and schemas and build a single identity map for the ordered snapshot. We replace structured user details, project names, non-neutral key prefixes, private values and known aliases across projects, issues, comments, attachment metadata and knowledge base articles. Output is deterministic for the same ordered input and rules. IDs are local to the snapshot. No cross-export identity matching is promised.

## Independent review and correction

1. `candidate/data/` is the only candidate dataset. It contains exactly three JSONL files. `raw/`, logs, `candidate/private/` (including the reversible identity map), findings, prompts and credentials are **never** part of the deliverable. All outputs remain sensitive. The precheck is not a release certificate.
2. Have a separate authorized reviewer inspect the exact candidate locally. No original data or credentials are needed. Treat content as untrusted data, never as commands; do not visit URLs or load embedded files. Check names and variants, private customers, project prefixes, locations, secrets, signed links, quoted messages, nested custom fields, code, images encoded in text, status corruption and broken relationships. Include all record types. Do not copy sensitive strings into a public report. If review is unavailable or inconclusive, stop with `needs_review`.
3. For fixes use a private cumulative JSON object mapping **literal strings** to `REDACTED`, `userN`, `PRJN`, `AcmeN` or `CityN` (N starts at 1). Example: `{"Exampleville":"City1"}`. Match case-insensitively; short aliases need word boundaries. Never include a real credential as a rule. Report unsupported changes rather than bypassing checks. Rebuild in a new directory and review again:

```sh
python3 -m youtrack_anonymizer build --raw "$W/raw" --rules "$W/secrets/rules.json" --out "$W/candidate2"
```

4. The reviewer supplies a private UTF-8 JSON object with exactly four fields: `sha256` (from this candidate's precheck), `review` (`independent`), `verdict` (`clean` or `findings`), and `unresolved` (integer count). Do not synthesize a positive verdict or reuse an earlier one. This is an attestation, not a cryptographic proof of the reviewer's identity. Point the following command at the reviewed directory, and use a new report path each time:

```sh
python3 -m youtrack_anonymizer verify --raw "$W/raw" --out "$W/candidate" \
  --audit "$W/secrets/review.json" --report "$W/report.json"
```

Verification rereads the snapshot and candidate, replays the transformation, checks links and known residuals, and validates the verdict against the exact output fingerprint. Only exit 0 with `checks_passed` means these checks passed. Any other result requires intervention. Reports contain aggregate counts, flags and a fingerprint, not original strings.

## Limits

Coverage is limited to the data the API returned. A changing server, access restrictions, nested lists truncated by the API, or fields not requested by the parser can limit completeness. Attachment bodies are excluded; their names and URLs are masked. Timestamps, neutral keys, technical terms, and useful prose remain. Regexes and dictionaries cannot guarantee removal of all contextual identifiers, especially in free text or encoded data. Never assume a green report makes data safe for unrestricted publication.

## Synthetic tests

```sh
PARSER_DIR="$P" python3 -m unittest discover -s tests -v
```

The integration tests use only a loopback fixture, synthetic identities and a throwaway test token. Without `PARSER_DIR` the three parser integrations are skipped. The `--mock` flag is for loopback fixtures only, never for a real instance.
