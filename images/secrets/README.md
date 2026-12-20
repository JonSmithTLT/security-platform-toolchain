# secrets

Detects secrets and credentials with **Gitleaks**. It scans the folder, and its
git history when the folder holds a `.git`. Reports never contain secret values.

TruffleHog is still installed, but it is not qualified for offline use. Selecting
it gives "did not scan" (see below). It never runs.

## Run

```bash
mkdir -p artifacts/secrets
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD/src:/workspace:ro" \
    -v "$PWD/artifacts/secrets:/artifacts" \
    registry.internal/security-platform/spt-secrets:latest
echo "exit code: $?"
```

Create the artifacts folder first, so that it belongs to you and not to root.

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `TARGET_REPO` | `/workspace` | Folder to scan |
| `SECRETS_TOOLS` | `gitleaks` | Comma-separated list of tools. `trufflehog` is accepted but not qualified. |
| `SECRETS_CONFIG` | `/usr/local/share/spt/secrets/gitleaks.toml` | Gitleaks policy. The image's file uses the built-in rules with no exceptions. |
| `SECRETS_MAX_ARCHIVE_DEPTH` | `4` | How deep gitleaks reads into nested archives (0 to 99) |
| `ARTIFACTS_DIR` | `/artifacts` | Output directory |

## Exit codes

| Code | Job report `status` | Meaning |
|------|---------------------|---------|
| `0` | `success` | Scanned; no findings |
| `10` | `failure` | Scanned; secrets found |
| `20` | `error` | Did not scan, or the scan is incomplete. `reason` says why. |

Gate on the exit code. Treat any other non-zero code, such as Docker's 125, as
"did not scan".

The image gives 20 when:

- the folder is missing, empty, not readable, or nothing is mounted;
- `SECRETS_TOOLS` names an unknown tool or no tool;
- `trufflehog` is selected (gitleaks still runs if it is also selected);
- git cannot read the checkout;
- gitleaks fails, reports an error, or writes no readable report;
- the job report cannot be written.

## Outputs

```
$ARTIFACTS_DIR/
├── job-report.json        # status, exit_code, reason and the state of each engine
├── logs/secrets.log       # gitleaks log and finding locations, values redacted
└── results/secrets/
    └── raw/
        └── gitleaks.json  # Gitleaks JSON report, values redacted
```

`raw/gitleaks.json` is one list for the folder and the history. History
findings have a `Commit` value. A secret in a committed file can appear twice:
once from the folder and once from the commit that added it.

The job report records:

- `exit_code` and, when the status is `error`, `reason`;
- `tools_requested`, and `gitleaks_state` and `trufflehog_state`, each `ran`,
  `skipped`, `error` or `not-qualified`;
- `gitleaks_dir_state` and `gitleaks_git_state`, each `ran`, `skipped` or `error`;
- `finding_count`, `gitleaks_dir_findings` and `gitleaks_git_findings`;
- `unreadable_files`: files gitleaks could not read and skipped. Run with
  `--user` as the owner of the files, or check them another way;
- `gitleaks_version`, `gitleaks_config` and `gitleaks_config_sha256`;
- `source_gitleaksignore` and its entry count, when the folder has one.

The image writes no `tool-result.json`. The result normalizer creates one from
`raw/gitleaks.json`.

## What the scan trusts

- The image passes its own policy, so a `.gitleaks.toml` in the folder has no
  effect. `gitleaks:allow` comments are ignored.
- Gitleaks still applies a `.gitleaksignore` in the folder, and no option turns
  it off. The job report and the log name it. Review it before you accept a
  clean result.
- Git trusts the checkout whoever owns it, so a checkout owned by another user
  is scanned. Git then reads the checkout's own configuration. The image turns
  off text filters, external diff programs and signature checks while it reads
  history. The container also runs offline, read-only and without root. Scan
  only checkouts you would run git in.
- A clean result means no recognised keys or tokens. Ordinary passwords are
  often missed.

## Changes since 0.1.2

This is a breaking change for anyone who reads the result of this image.

| | 0.1.2 | Now |
|---|---|---|
| Gitleaks | 8.18.4, not verified | 8.30.1, checked against its sha256 |
| Default `SECRETS_TOOLS` | `gitleaks,trufflehog` | `gitleaks` |
| Exit code | Always 0 | 0 clean, 10 findings, 20 did not scan |
| Did not scan | `success`, 0 findings | `error`, a `reason`, exit 20 |
| Git history | Instead of the folder | Together with the folder |
| Secret values | In `raw/gitleaks.json` | Redacted everywhere |
| `raw/trufflehog.jsonl` | Written, often holding log lines only | Never written |
| Source `.gitleaks.toml` and `gitleaks:allow` | Honoured | Ignored |

**Old invocation:**

```bash
docker run --rm -v "$PWD/src:/workspace:ro" -v "$PWD/artifacts:/artifacts" spt-secrets
jq -r .status artifacts/job-report.json
```

**New invocation:** see [Run](#run). Read the exit code instead of ignoring it.

**Migration:**

- Remove `|| true` and other code that ignores the exit code. Handle 10 and 20
  separately.
- If you set `SECRETS_TOOLS=gitleaks,trufflehog`, change it to `gitleaks` or
  remove it. The old value now exits 20, although gitleaks still runs.
- Pass `--user` and `--network none`.
- Expect more findings: the folder and history are both scanned, newer rules
  apply, and suppressions from the scanned code are ignored.
- Data compatibility: `raw/gitleaks.json` keeps its format, with `Secret` and
  `Match` redacted. Finding IDs from the result normalizer change, because they
  include the redacted value. A folder finding and the history finding for the
  same file, line and rule now share one ID.

**Rollback:** run the 0.1.2 image. Its results are not comparable with these.
