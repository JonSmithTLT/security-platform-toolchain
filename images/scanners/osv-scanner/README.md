# run-osv-scanner

A command of the [scanners image](../README.md).
Checks a folder's dependency lockfiles for known vulnerabilities with
**OSV Scanner**. It works offline only, against an OSV database that you mount
at `/osv-db`.

## Run

```bash
mkdir -p artifacts/osv-scanner
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD/src:/workspace:ro" \
    -v /opt/spt-data/sources/osv:/osv-db:ro \
    -v "$PWD/artifacts/osv-scanner:/artifacts" \
    registry.internal/security-platform/spt-scanners:latest run-osv-scanner
echo "exit code: $?"
```

Create the artifacts folder first, so that it belongs to you and not to root.

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `TARGET_REPO` | `/workspace` | Folder to scan |
| `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` | `/osv-db` | OSV database folder. See [Database](#database). |
| `OSV_OFFLINE` | `1` | Kept for old callers. Values other than `1`, `true` or `yes` (any case) give 20. |
| `OSV_LOCKFILES` | (none) | Optional, comma-separated. Extra files to read as `[parser:]path`, for files OSV Scanner does not recognise by name. See [Extra lockfiles](#extra-lockfiles). |
| `OSV_EXCLUDE` | (none) | Optional, comma-separated. Folders to skip, passed to OSV Scanner's `--x-exclude`. |
| `ARTIFACTS_DIR` | `/artifacts` | Output directory |

### Extra lockfiles

OSV Scanner finds lockfiles by name. To read a file with another name, give
the parser and the path in `OSV_LOCKFILES`. A relative path is read from
`TARGET_REPO`. For example, pip-compile output named `*.lock`:

```bash
-e OSV_LOCKFILES=requirements.txt:requirements/app.lock,requirements.txt:requirements/dev.lock
```

Each file must be inside `TARGET_REPO`. A missing, unreadable or outside file
gives 20. Paths cannot contain commas.

`OSV_EXCLUDE` takes folder paths relative to `TARGET_REPO` (`examples` skips
the top-level `examples/` only), `g:` globs (`g:**/fixtures` skips every
`fixtures/`) or `r:` regular expressions. The image runs OSV Scanner from
`TARGET_REPO` for this.

## Exit codes

| Code | `status` in the job report | Meaning |
|------|---------------------|---------|
| `0` | `ok` or `partial` | Scanned; no known vulnerabilities |
| `10` | `ok` or `partial` | Scanned; vulnerabilities found |
| `30` | `partial` | Scanned; nothing found, but [not everything could be scanned](../README.md#what-a-scan-could-not-read). `gaps` says what. |
| `20` | `error` | Did not scan, or the scan is incomplete. `error.message` says why. |

`partial` means that some packages or folders were not checked, and `gaps` names them.
Gate on the exit code. Treat any other non-zero code, such as Docker's 125, as
"did not scan".

The [scanners qualification](../../../docs/ci.md#scanners-qualification) builds this
image and checks these codes on each relevant pull request and every night.

The image gives 20 when:

- the folder is missing, empty, not readable, or nothing is mounted;
- no database is mounted, or it has no `<ecosystem>/all.zip` in either layout;
- the database has no usable data for an ecosystem that the folder uses, for
  example an npm lockfile with a PyPI-only database. The other ecosystems are
  still checked, but the result is incomplete;
- OSV Scanner finds no package sources (its own exit code 128). This includes a
  C or C++ folder without a `conan.lock`;
- none of the packages that it finds can be compared, for example when the only
  one is a `pkg:generic` entry of an SBOM, or the Go version in a `go.mod`;
- an `OSV_LOCKFILES` entry is missing, unreadable, not a file or outside the
  folder, or has a name that OSV Scanner does not know and no parser before it;
- OSV Scanner fails, or writes no readable report;
- OSV Scanner's exit code disagrees with its report;
- `OSV_OFFLINE` asks for online mode;
- the job report cannot be written, or `/tmp` is not writable (with
  `--read-only`, mount a tmpfs at `/tmp`).

It names these and scans the rest. It then gives 10 with findings and 30 without:

- a folder that cannot be listed, even one that `OSV_EXCLUDE` skips;
- a folder whose name is not valid UTF-8. Rename it;
- a lockfile that cannot be read or understood.

## Database

OSV Scanner 2.8 reads `<cache>/osv-scalibr/<ecosystem>/all.zip`. SPT's
[`fetch-osv-db.sh`](../../../data-bundles/README.md#the-osv-database) writes the older `osv-scanner/<ecosystem>/all.zip` layout. The
image reads either layout from `/osv-db`:

```text
/osv-db/osv-scalibr/<ecosystem>/all.zip   # read directly
/osv-db/osv-scanner/<ecosystem>/all.zip   # read through a link in /tmp
```

When both exist, `osv-scalibr/` is used. Mount the database read-only. The
job report records the layout, the ecosystems and, when the fetcher's
`metadata.json` is present, `db_fetched_at`.

The image does not check the age of the data. Check `db_fetched_at`.

Your own advisories can go in the same `all.zip` files as OSV JSON records.
A zip of your own replaces the public one for that ecosystem, so merge the
records into one zip. The ecosystem name must be one OSV Scanner reports, for
example `ConanCenter` for a `conan.lock`.

## Outputs

```
$ARTIFACTS_DIR/
├── job-report.json            # the answer: status, gaps, error, and data with the counts and the database
├── logs/osv-scanner.log       # OSV Scanner's log and the findings
└── results/osv-scanner/
    ├── tool-result.json       # one finding per lockfile, package and vulnerability
    └── raw/
        └── osv-scanner.json   # OSV Scanner JSON report
```

`not-scanned.jsonl` is there when something could not be scanned.
`tool-result.json` is written only when the scan completed (0, 10 or 30). On 20,
`raw/osv-scanner.json` may hold a partial report. Do not read it as a result.

The `data` of the job report records:

- `job.exit_code`;
- `not_scanned_count`, when something [was not scanned](../README.md#what-a-scan-could-not-read). `gaps` of the answer says what;
- `osv_scanner_exit_code` and `osv_scanner_version`;
- `package_count`: packages compared with the database;
- `not_compared_count`: packages found but not compared, also the gap `PACKAGES_NOT_COMPARED`. They have no version or
  no package manager that OSV Scanner knows, or are local Go modules. The Go
  version that a `go.mod` names counts here too. A package that a
  `package-lock.json` takes from a local file isn't compared either, but OSV
  Scanner doesn't say so: it counts in `package_count`, unless nothing else was
  compared. On 20, both counts can be wrong;
- `extra_lockfile_count` and `excluded`, when `OSV_LOCKFILES` or `OSV_EXCLUDE`
  is set. What `OSV_EXCLUDE` leaves out is also the gap `FOLDERS_LEFT_OUT`.
  OSV Scanner still reads a single lockfile that [your list](../README.md#leave-files-out-on-purpose)
  names, so the database must have its kind. If it doesn't, name the folder;
- `affected_package_count` and `vulnerability_count`. A vulnerability and its
  aliases count once per package;
- `offline_db_cache`, `db_layout`, `db_ecosystem_count`, `db_ecosystems` and
  `db_fetched_at`.

In `tool-result.json`, the severity comes from the highest CVSS score of the
vulnerability: 9.0 and up is critical, 7.0 high, 4.0 medium, below 4.0 low. A
vulnerability without a CVSS score is `medium`, with `severity_known: false`.
A finding's `id` is `osv-scanner:<file>:<ecosystem>/<name>@<version>:<vulnerability>`,
with the file relative to `TARGET_REPO`, so the same package in two lockfiles
gives two findings.

## What the scan trusts

- The image passes its own empty OSV Scanner configuration, so an
  `osv-scanner.toml` in the folder cannot hide vulnerabilities.
- Files that a `.gitignore` in the folder ignores are scanned too. Use
  `OSV_EXCLUDE` to skip folders.
- Only files that OSV Scanner recognises are read, mostly lockfiles. Other
  names are not scanned, even if they hold pinned versions. Name them in
  `OSV_LOCKFILES`.
- In a `requirements.txt`, `requests>=2.0` is compared as version 2.0. Entries
  such as `requests`, `requests<3` and `requests>2.0` are not compared, and the
  last one isn't counted. Pin them or scan a lockfile.
- With `--offline`, OSV Scanner does not use deps.dev, so it cannot resolve
  manifests to their transitive dependencies. Scan lockfiles.
- For C and C++, only `conan.lock` is read. `conanfile.txt` is ignored.

## Changes since 0.1.2

This is a breaking change for anyone who reads the result of this image. The
0.1.2 image never scanned: OSV Scanner 2.3.0 rejected the `--output-file`
option that its wrapper passed.

| | 0.1.2 | Now |
|---|---|---|
| OSV Scanner | 2.3.0, not verified | 2.8.1, checked against its sha256 |
| Scan | Never ran | Runs offline with `--offline` |
| Exit code | Always 0 | 0 clean, 10 findings, 20 did not scan |
| Did not scan | `failure`, 0 vulnerabilities | `error` with a message, exit 20 |
| Database layout | `osv-scanner/` only, which 2.8 cannot read | `osv-scalibr/` or `osv-scanner/` |
| `vulnerability_count` | Each alias counted | Each vulnerability once per package |
| `tool-result.json` | No findings; every count "high" | One finding per lockfile, package and vulnerability, severity from CVSS |
| `raw/osv-scanner.json` | `{"results":[]}` when nothing ran | Only what OSV Scanner wrote |
| `offline` in the job report | `1` | `true` |
| Source `osv-scanner.toml` | Would have been honoured | Ignored |
| Files a `.gitignore` ignores | Would have been skipped | Scanned; skip folders with `OSV_EXCLUDE` |

**Old invocation:**

```bash
docker run --rm -v "$PWD/src:/workspace:ro" -v /opt/spt-data/sources/osv:/osv-db:ro \
    -v "$PWD/artifacts:/artifacts" spt-osv-scanner
jq -r .status artifacts/job-report.json
```

**New invocation:** see [Run](#run). Read the exit code instead of ignoring it.

**Migration:**

- Remove `|| true` and other code that ignores the exit code. Handle 10 and 20
  separately.
- Pass `--user` and `--network none`.
- Remove `OSV_OFFLINE=0` if you set it. The image never scans online.
- Mount a database that covers every ecosystem in the folder. A missing one
  now gives 20.
- Set `OSV_EXCLUDE` for folders to skip. A `.gitignore` does not skip them.
- Data compatibility: `raw/osv-scanner.json` is OSV Scanner's own JSON report.
  It lists affected packages only.

**Rollback:** none that scans. The 0.1.2 image does not scan.
