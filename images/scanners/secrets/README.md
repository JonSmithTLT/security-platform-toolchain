# run-secrets

A command of the [scanners image](../README.md).
Detects secrets and credentials with **Gitleaks**. It scans the folder, and its
git history when the folder holds a `.git`. Reports never contain secret values.

Gitleaks is the only secret scanner in the image. TruffleHog was removed; see
[Changes](#changes).

## Run

```bash
mkdir -p artifacts/secrets
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD/src:/workspace:ro" \
    -v "$PWD/artifacts/secrets:/artifacts" \
    registry.internal/security-platform/spt-scanners:latest run-secrets
echo "exit code: $?"
```

Create the artifacts folder first, so that it belongs to you and not to root.

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `TARGET_REPO` | `/workspace` | Folder to scan |
| `SECRETS_TOOLS` | `gitleaks` | Comma-separated list of tools. `gitleaks` is the only one. |
| `SECRETS_CONFIG` | `/usr/local/share/spt/secrets/gitleaks.toml` | Gitleaks policy. The image's file uses the built-in rules and their built-in exclusions, plus one narrow exception. See [Policy](#policy). |
| `SECRETS_MAX_ARCHIVE_DEPTH` | `4` | How deep gitleaks reads into nested archives (0 to 99). 0 reads no archives, and the result says so |
| `ARTIFACTS_DIR` | `/artifacts` | Output directory |

## Exit codes

| Code | `status` in the job report | Meaning |
|------|---------------------|---------|
| `0` | `ok` or `partial` | Scanned; no findings |
| `10` | `ok` or `partial` | Scanned; secrets found |
| `30` | `partial` | Scanned; nothing found, but [not everything could be scanned](../README.md#what-a-scan-could-not-read). `gaps` says what. |
| `20` | `error` | Did not scan, or the scan is incomplete. `error.message` says why. |

`partial` means that something was left out, and `gaps` names it.
Gate on the exit code. Treat any other non-zero code, such as Docker's 125, as
"did not scan".

The [scanners qualification](../../../docs/ci.md#scanners-qualification) builds this
image and checks these codes on each relevant pull request and every night.

The image gives 20 when:

- the folder is missing, empty, not readable, or nothing is mounted;
- there is nothing to read: only symbolic links, empty files or empty folders;
- `SECRETS_TOOLS` names an unknown tool, such as `trufflehog`, or no tool.
  Nothing is scanned, even if `gitleaks` is also named;
- git cannot read the checkout;
- gitleaks fails, reports an error, or writes no readable report;
- the job report cannot be written, or `/tmp` is not writable (with
  `--read-only`, mount a tmpfs at `/tmp`).

## Outputs

```
$ARTIFACTS_DIR/
├── job-report.json        # the answer: status, gaps, error, and data with the state of each engine
├── logs/secrets.log       # gitleaks log and finding locations, values redacted
└── results/secrets/
    ├── not-scanned.jsonl  # what could not be scanned, only when there is something
    └── raw/
        └── gitleaks.json  # Gitleaks JSON report, values redacted
```

`raw/gitleaks.json` is one list for the folder and the history. History
findings have a `Commit` value. A secret in a committed file can appear twice:
once from the folder and once from the commit that added it. Gitleaks does not
redact commit messages, so the image blanks `Message`, `Author` and `Email`.
Look the commit up in git when you need them.

The `data` of the job report records:

- `job.exit_code`;
- `not_scanned_count`, when something [was not scanned](../README.md#what-a-scan-could-not-read). `gaps` of the answer says what;
- `tools_requested`, and `gitleaks_state`: `ran`, `skipped` or `error`;
- `gitleaks_dir_state` and `gitleaks_git_state`, each `ran`, `skipped` or `error`;
- `finding_count`, `gitleaks_dir_findings` and `gitleaks_git_findings`;
- `unreadable_paths`: how many files and folders your user cannot read;
- `unchecked_archives`: how many archives of a kind that the image cannot verify;
- `gitleaks_dir_bytes` and `gitleaks_git_bytes`: how much each mode read;
- `gitleaks_version`, `gitleaks_config` and `gitleaks_config_sha256`;
- `source_gitleaksignore` and its entry count, when the folder has one. Its entries are also
  the gap `FINDINGS_IGNORED`, a shallow checkout is
  `HISTORY_SHALLOW`, and with `SECRETS_MAX_ARCHIVE_DEPTH=0` it is `ARCHIVES_NOT_OPENED`.

The image writes no `tool-result.json`. The
[`convert` file job](../../../docs/tasks/file-conversion.md) creates one from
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
- Archives are read, four deep, if the name has an ending such as `.zip`, `.tar.gz` or
  `.7z`. Files named `.tgz`, `.tbz2`, `.txz`, `.jar` and `.whl` are not read. The result names them (`NOT_OPENED`), and
  the exit code stays 0 if that is all. Unpack them to scan them.
- Zip files packed with LZMA, Deflate64 or PPMd can't be read. The result names them.
- Gitleaks goes by the name alone, so `main.browser.js` (`.br`) or `app.tar.gz.sig` is an
  archive for it. The image scans a copy of each such file under another name. In a
  zip or tar file, gitleaks can stop at such a file, or at a link with such a name.
- The image opens each `.zip`, `.tar` and `.gz` file itself too, also within
  another archive and in the git history. It names those that gitleaks could not read to
  their end: damaged, cut off, or with a password. Small damage in a rare place, such as the
  extended header of a tar file, can stay unseen. Archives of other kinds, such as `.7z`, `.rar` and
  `.tar.zst`, are scanned, but it cannot tell whether they were read to the end, so
  they are named as `ARCHIVE_NOT_CHECKED`.
- A `.gitattributes` and the checkout's own git settings cannot hide a file from the scan of the
  history. The image searches it through an empty repository of its own, which has only the
  commits of the checkout.
- The history of a shallow checkout (`git clone --depth`) is not whole. The log says so, and
  the job report has `gitleaks_git_shallow`. Lines that only a merge commit added, and the history of a checkout in
  a subfolder, are not scanned.
- Gitleaks skips a file that starts like a program or a picture.
- A tar file in a compressed file without `.tar` in its name is read if it is a `.gz`, `.bz2` or `.xz` file
  of the folder, such as `backup.gz`. In an archive or in the history it is named, and in a file such as
  `backup.zst` it is not read.
- A zip or other archive in a compressed file, such as `x.zip.gz`, is not read, and the result does not say so. Unpack it first.
- A rule of your own policy that matches the whole path, or such an ending, does not match
  the copy. Its path is `0/docs/notes-zip.md` for `docs/notes.zip.md`.

## Policy

The image's policy is gitleaks' built-in configuration. Its rules apply, and so
do its built-in exclusions: for example `node_modules`, lock files such as
`package-lock.json`, and some `vendor` folders are not scanned. Files inside
`.git` and commit messages are not scanned either; history is scanned as the
changes each commit made.

The policy adds one exception. The Linux kernel header `include/linux/nl80211.h`
holds constant names that the `generic-api-key` rule reports as keys, so a clean
build image would otherwise fail. Only that rule is skipped, and only in that
file; every other rule still scans it.

To use your own policy, mount it and point `SECRETS_CONFIG` at it:

```bash
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD/src:/workspace:ro" \
    -v "$PWD/artifacts/secrets:/artifacts" \
    -v "$PWD/policy/gitleaks.toml:/policy/gitleaks.toml:ro" \
    -e SECRETS_CONFIG=/policy/gitleaks.toml \
    registry.internal/security-platform/spt-scanners:latest run-secrets
```

Start it with `[extend]` and `useDefault = true` to keep the built-in rules.
To let a file that gitleaks cannot read pass, such as a zip with an unusual compression, add its path as below. It
is then not scanned, in the git history too, and the result does not name it.

```toml
[[allowlists]]
description = "Built by the vendor. Checked by hand"
paths = ['''^lib/vendor\.zip''']
```

Keep each exception narrow: one path and one rule. The job report records the
policy's path and sha256.

## Changes

### TruffleHog removed

The image no longer contains TruffleHog. It was downloaded without a checksum,
and the image had already stopped running it. Gitleaks is the only secret
scanner.

- `SECRETS_TOOLS=trufflehog` or `gitleaks,trufflehog` is now an unknown tool:
  the image scans nothing and exits 20. Set `SECRETS_TOOLS=gitleaks`, or leave
  it unset.
- The job report no longer has `trufflehog_state`, and no state is
  `not-qualified`. In that case `tools_requested` no longer lists
  `trufflehog` (it is empty, or `gitleaks`). With `gitleaks,trufflehog`,
  `gitleaks_state` is `skipped`. There is no `finding_count`.
- The `TRUFFLEHOG_VERSION` build argument is gone. Passing it has no effect.
- If you need TruffleHog, run it outside SPT. The result normalizer and the
  [`report-convert` file job](../../../docs/tasks/file-conversion.md) still
  convert its JSONL output into SPT results.

### Since 0.1.2

This is a breaking change for anyone who reads the result of this image.

| | 0.1.2 | Now |
|---|---|---|
| Gitleaks | 8.18.4, not verified | 8.30.1, checked against its sha256 |
| TruffleHog | 3.79.0, not verified, run by default | Not in the image |
| Default `SECRETS_TOOLS` | `gitleaks,trufflehog` | `gitleaks` |
| Exit code | Always 0 | 0 clean, 10 findings, 30 not everything scanned, 20 did not scan |
| Did not scan | `success`, 0 findings | `error` with a message, exit 20 |
| Files it cannot read | Skipped silently | Named in `not-scanned.jsonl`, exit 30 or 10 |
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

- Remove `|| true` and other code that ignores the exit code. Handle 10, 20
  and 30 separately.
- If you set `SECRETS_TOOLS=gitleaks,trufflehog`, change it to `gitleaks` or
  remove it. The old value now exits 20 without scanning.
- Pass `--user` and `--network none`.
- Expect more findings: the folder and history are both scanned, newer rules
  apply, and suppressions from the scanned code are ignored.
- Run with `--user` as the owner of the files. The scan names the files and folders
  that it cannot read, and exits 30 if it finds nothing in the rest.
- Data compatibility: `raw/gitleaks.json` keeps its format, with `Secret` and
  `Match` redacted and `Message`, `Author` and `Email` blank. Finding IDs from the result normalizer change, because they
  include the redacted value. A folder finding and the history finding for the
  same file, line and rule now share one ID.

**Rollback:** run the 0.1.2 image. Its results are not comparable with these.
