# run-image-scanner

A command of the [scanners image](../README.md). Runs Grype against a
folder, a package list or an image. The image has no vulnerability database:
mount one at `/grype-db`. Grype never updates it. Before each scan the command
checks how old the database is.

To fetch the database every month and check the build image for fixes, follow [Check a build image for fixes offline](../../../docs/tasks/vulnerability-check.md).
The wrapper exits 10 on any match. Run `grype` directly, as that guide does,
when only fixable or high rows should fail.

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `IMAGE_SCAN_TARGET` | `/workspace` | What Grype scans: a folder, or a Grype source such as `docker-archive:/target/native.tar` or `sbom:/target/packages.syft.json` |
| `IMAGE_SCAN_DB_WARN_DAYS` | `35` | Warn when the database is older than this many days |
| `IMAGE_SCAN_DB_MAX_AGE_DAYS` | `90` | Do not scan when the database is older than this many days |
| `GRYPE_DB_CACHE_DIR` | `/grype-db` | The database folder |
| `ARTIFACTS_DIR` | `/artifacts` | Output directory |

Both day limits take a whole number from 0 to 99999. Any other value gives 20.

## Database age

The wrapper reads the database's build date with `grype db status` before it
scans.

| Database age | Result |
|---|---|
| Up to `IMAGE_SCAN_DB_WARN_DAYS` (35) | Scans. |
| Over 35 days | Scans. The job report gets the gap `DATA_OLD`, and the warning is also printed and written to the log. Request the next database. |
| Over `IMAGE_SCAN_DB_MAX_AGE_DAYS` (90) | Exit 20. `error.message` gives the build date and the limit. Grype does not run. |
| Date missing or unreadable, no database, or a date more than a day in the future | Exit 20. |

The wrapper sets Grype's own limit, `GRYPE_DB_MAX_ALLOWED_BUILT_AGE`, to one day
more than `IMAGE_SCAN_DB_MAX_AGE_DAYS`, so Grype's default of 120 hours no
longer applies. It overrides `GRYPE_DB_VALIDATE_AGE` and
`GRYPE_DB_MAX_ALLOWED_BUILT_AGE` from the caller: use the two `IMAGE_SCAN_DB_`
variables instead. Grype run directly in the image, with `--entrypoint grype`,
accepts a database up to 90 days old and gives no warning.

Import the monthly database with `import-grype-db` into a folder of your own,
and mount that folder read-only at `/grype-db`.
[Import it on the offline side](../../../docs/tasks/vulnerability-check.md#import-it-on-the-offline-side)
gives the commands.

## Exit codes

| Code | `status` in the job report | Meaning |
|------|---------------------|---------|
| `0` | `ok` or `partial` | Scanned; no matches |
| `10` | `ok` or `partial` | Scanned; at least one match. `finding_count` says how many. |
| `30` | `partial` | Scanned; nothing found, but [not everything could be scanned](../README.md#what-a-scan-could-not-read). `gaps` says what. |
| `20` | `error` | Did not scan. `error.message` says why. |

`partial` means that something may be missing, and `gaps` names it: a database over the warning limit
(`DATA_OLD`), a warning of Grype itself, such as a distribution without support (`TOOL_WARNED`), or a
`.grype.yaml` in the folder that Grype runs in, normally the target (`SETTINGS_IN_TARGET`). Grype applies
that file, and it can leave out packages and matches. The job report has the same code in `data.job.exit_code`. Gate on the exit code, as for
`run-secrets` and `run-osv-scanner`.

Every match counts, whatever its severity and whether it has a fix: a single
`Negligible` row, or one with no fix yet, gives 10. To act only on some rows,
read `data.results.summary` and `data.results.fixable`, or run Grype directly with
`--only-fixed --fail-on high` as the
[guide](../../../docs/tasks/vulnerability-check.md#run-the-check) does.
`GRYPE_FAIL_ON_SEVERITY` does not change the exit code or the status.

An empty target folder, as when nothing is mounted, gives 20.

A file or folder that the user cannot read does not stop the scan. The result
names it, and the exit code is 10 with findings and 30 without. The same goes for a
package file that Grype cannot understand, such as a damaged `.jar`
(`PACKAGES_NOT_READ`). Grype does not say so itself, so the image also asks Syft,
which finds the packages for Grype. A damaged `.jar` inside another archive is not named.
Grype does not open `.whl`, `.tar.gz` and other archives, and looks only for `.jar` files in
a `.zip`. The result names [each](../README.md#what-a-scan-could-not-read) (`NOT_OPENED`),
unless it came with an installed Linux package, which is compared as a whole. That alone
does not change the exit code. An empty `.jar` or lockfile
is named too. To leave such a file out, use `.spt-scan-exclude`, because Syft does not
read the `.grype.yaml` of the target.

Grype reads a `.grype.yaml` in the folder that you scan, and it can leave out matches.
Review it before you accept a clean result.

A target in which Grype finds no packages gives 0, for example files with static
libraries only. Grype reports no matches, and the wrapper
cannot tell that from a clean scan.

The image gives 20 when the database is too old, missing or has no readable
date, when Grype fails, for example because the target cannot be read, and when
`raw/grype.json` is missing, empty or not a Grype report. For a Grype failure,
`error.message` starts with the problem and quotes Grype's own error, cut to 300
characters. The full output is in `logs/image-scanner.log`. On 20 there is no
`finding_count` and no `raw/grype.json`, and `tool-result.json` has
`"status": "error"` and the same text as `reason`. An unexpected stop of the wrapper
also gives 20, never 0 or 10.

Treat any other non-zero code, such as Docker's 125, as "did not scan".

The [scanners qualification](../../../docs/ci.md#scanners-qualification) builds this
image and checks these codes on each relevant pull request and every night.

## Job report

The `data` of every job report names the database, once its date could be read, also on 20:

| Field | Example | Meaning |
|---|---|---|
| `grype_db_built` | `2026-12-20T06:18:31Z` | When the database was built |
| `grype_db_age_days` | `12` | Whole days since then |
| `grype_db_freshness` | `ok`, `warn`, `too_old`, `future` | The age check's result |
| `grype_db_schema` | `v6.1.11` | The database schema |
| `grype_db_checksum` | `xxh64:31d98b27c9394067` | The checksum Grype recorded when it imported the database. The wrapper does not check it again. |
| `grype_db_archive_sha256` | `62f8dd...` | The sha256 of the archive it came from, when it was imported with `import-grype-db` |
| `job.exit_code` | `10` | The wrapper's exit code: 0, 10, 20 or 30 |
| `not_scanned_count` | | Only when something [was not scanned](../README.md#what-a-scan-could-not-read). `gaps` of the answer says what |
| `finding_count`, `fixable_count` | `976`, `0` | All matches, and those with a fix. Only when Grype scanned. |

`results` (also in `results/image-scanner/tool-result.json`) holds the same
facts:

- `database`: the fields above, with both limits;
- `summary`: the matches by Grype's own severity. Grype's `Negligible` and
  `Unknown` count as `info`;
- `severity_counts`: the matches by all six Grype severities;
- `fixable`: the matches that have a fix, by severity, with a `total`.

`findings` stays empty. The full result is in
`results/image-scanner/raw/grype.json`, and the database status in
`raw/grype-db-status.json`.

## Changes for callers

### No database in the image

In v0.1.2 the `image-scanner` image had a database from the day it was built.
The scanners image has none, so a scan without a mounted database now exits 20.
Mount one at `/grype-db`, see [Database age](#database-age).

### Exit 10 on findings

This is a breaking change for anyone who runs the wrapper and reads its exit
code.

| | Before | Now |
|---|---|---|
| Scanned, no matches | 0, `success` | 0, `ok` |
| Scanned, matches | 0, `success` | 10, `ok` |
| Matches over a `GRYPE_FAIL_ON_SEVERITY` threshold | 0, `failure` | 10, `ok` |
| Did not scan | 20, `error` | 20, `error` |
| `exit_code` in the job report | Only on 20 | Always |
| The wrapper stops unexpectedly | Usually 1, no report | 20, `error` with a message |

Migration:

- A caller that treats any non-zero code as a failure now fails when Grype
  finds anything. Handle 10 and 20 separately: 10 is a result, 20 is not.
  For example, `case $? in 0|10) ;; *) exit 1 ;; esac`.
- A caller that read `status` to find matches must read the exit code or
  `data.finding_count` instead.
- Remove `GRYPE_FAIL_ON_SEVERITY` if you set it for the wrapper: it no longer
  changes the result.

### Database age check

These changed with the database age check:

- `results.summary.high` is no longer the total of all matches. `summary`
  now follows Grype's own severities, with `Negligible` and `Unknown` counted
  as `info`. Use `summary.total` or `finding_count` for the total.
- New fields: `severity_counts`, `fixable` and `database` in `results`, and
  `fixable_count` and the `grype_db_*` fields in the job report.
- The wrapper now sets `GRYPE_DB_VALIDATE_AGE` and
  `GRYPE_DB_MAX_ALLOWED_BUILT_AGE` itself, so a caller's values are ignored.
  `-e GRYPE_DB_VALIDATE_AGE=false` no longer lets an old database through: set
  `IMAGE_SCAN_DB_MAX_AGE_DAYS` instead.
- A database over 90 days old, or one with no readable date, now gives 20
  before Grype runs. Before, Grype itself refused any database older than 120
  hours, and the wrapper gave 20 then.

## Import a database

`import-grype-db` takes a folder written by
[`fetch-grype-db.sh`](../../../data-bundles/fetch/fetch-grype-db.sh). It checks the
archive's sha256 against the folder's `grype-db-manifest.json` and the schema
against the image's Grype, imports into `GRYPE_DB_CACHE_DIR`, and copies the
manifest next to the database. It exits 0 when Grype reports the manifest's
build date, and 1 on any problem.

## What to know before relying on it

- **Every match fails.** `run-image-scanner` exits 10 on any match, also on
  rows with no fix and on `Negligible` rows. A build image nearly always has
  such rows, so expect 10. For a pass or fail answer on fixable rows, read
  `data.results.fixable`, or run Grype directly with `--only-fixed --fail-on` as the
  guide does.
- **Static libraries are not seen.** A library linked into your own files has
  no package record, and Grype prints `No vulnerabilities found`. Check a
  [hand-kept list](../../../docs/tasks/package-list.md#keep-a-list-of-the-static-libraries)
  of the libraries instead.
- **Package lists.** An SBOM target works, but use Syft's JSON or an RPM package
  URL list. A CycloneDX list reports fixes that the image already has.
