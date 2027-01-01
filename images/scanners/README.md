# scanners

To use the image, start with [its page](../../docs/images/scanners.md). This is the
reference for its recipe.

One Rocky Linux 8 image with four checks. Each is a command of its own, with its
own settings, exit codes and report. They all run offline.

| Command | Tool | Finds | Mount besides `/workspace` and `/artifacts` |
|---|---|---|---|
| [`run-secrets`](secrets/README.md) | Gitleaks | Secrets in a folder and its git history | |
| [`run-osv-scanner`](osv-scanner/README.md) | OSV Scanner | Known vulnerabilities in lockfiles | The OSV data at `/osv-db` |
| [`run-image-scanner`](image-scanner/README.md) | Grype | Known vulnerabilities in an image or folder | A Grype database at `/grype-db` |
| [`run-sbom`](sbom/README.md) | Syft | The packages in an image or folder | |

Name the command after the image:

```bash
mkdir -p artifacts/secrets
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD/src:/workspace:ro" \
    -v "$PWD/artifacts/secrets:/artifacts" \
    registry.internal/security-platform/spt-scanners:latest run-secrets
echo "exit code: $?"
```

With `docker run -t`, a person sees each step while it works, and then a summary
that [`scan_screen.py`](scan_screen.py) draws from the result files. It runs the same
command, so the files and the exit code are the same. `LOG_LEVEL=debug` gives the plain
lines in a terminal too.

Give each command its own artifacts folder, because each writes a
`job-report.json`. It has the [form of every SPT answer](../../docs/tasks/answers.md), and
standard output has the same as one line, if it is no terminal. What a scan could not check is in `gaps`.
Without a command the image lists its commands and exits 20. Each has a `--help`, which
[`scan_help.py`](scan_help.py) writes.

| Exit | Meaning |
|---|---|
| 0 | Scanned, and nothing found. For `run-sbom`: the list was written. |
| 10 | Scanned, with findings. `run-sbom` never gives 10. |
| 30 | Finished, and nothing found, but [not everything could be scanned](#what-a-scan-could-not-read). |
| 20 | Did not scan. `error.message` in the job report says why. So does a scan that gets an option: it takes settings only, with `-e NAME=value`. |

## What a scan could not read

A file or folder that a check can't read does not stop it. It scans the rest and
names what is missing: a zip with a password, a damaged archive, a folder of
another user, a package file that it doesn't understand. There is nothing to
switch on.

- The last lines name the first 20. `not-scanned.jsonl` names all of them, one
  per line, with `path`, `why` and `code`, and with `commit` for a file in the git
  history.
- `gaps` in `job-report.json` has the same in short: each `code` with its count and first places.
- With findings the exit code is still 10. So look at `gaps` there too.
- Exit code 30 means that nothing was found in what was scanned.

To see the list of a secret scan:

```bash
spt=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)
jq -r '"\(.path): \(.why)"' $spt/results/secrets/results/secrets/not-scanned.jsonl
```

| `code` | What it is | What helps |
|---|---|---|
| `NOT_READABLE` | A file or folder that your user can't open | Run `sudo chown` on it, or remove it if it is left over |
| `ARCHIVE_NOT_READ` | A damaged archive, or one with a password | Unpack it and scan the folder |
| `ARCHIVE_NOT_CHECKED` | A kind of archive that the check can't verify, such as `.7z` | The same |
| `ARCHIVE_TOO_DEEP` | An archive in an archive, deeper than the limit | Raise `SECRETS_MAX_ARCHIVE_DEPTH` |
| `FILE_NOT_READ` | A file that the tool gave up on | Look at `why` |
| `PACKAGES_NOT_READ` | A lockfile, `.jar` or other package file that isn't understood | Repair it, or list its packages by hand |
| `NOT_OPENED` | A `.whl`, `.tar.gz`, `.zip` or similar file, which the scan does not open. The exit code stays 0 if this is all | Unpack it and scan the folder |
| `LEFT_OUT` | What your own list leaves out | See below |

`NOT_OPENED` goes by the ending of a file. For `run-sbom` and `run-image-scanner` it is `.tar` and what is compressed after it, such as
`.tar.gz` and `.tgz`, `.zip`, `.7z`, `.cpio`, `.whl`, `.egg`, `.pyz`, `.pex`, `.gem`, `.crate`,
`.nupkg`, `.conda`, `.apk`, `.aar`, `.vsix`, `.xpi`, and disk images and installers such as `.iso`, `.img`, `.dmg`, `.cab` and `.msi`. `run-secrets` opens
`.zip`, `.7z`, `.tar` and most kinds of `.tar.*`. It names the rest of these, and `.jar`, `.war` and `.ear`,
but not `.gem`, which its policy skips. `run-osv-scanner` reads lockfiles only and names no archives.
An ending that is on neither list is not named, and damage in a file that a scan does not open is not noticed.

A file in an archive has a `!` in its path, such as `tools.zip!lib/parser.jar`. `run-sbom` and `run-image-scanner` name what they
pass over in a `.zip` or `.jar` of a folder. In a container image they name only files that lie in no archive.

A check that could read nothing at all exits 20.

### Leave files out on purpose

Write a file `.spt-scan-exclude` at the top of the folder that you scan, for example
to pass with a zip that can't be read:

```text
# Built by the vendor. We checked it by hand
lib/vendor/tools.zip
third_party/
**/*.pdb
```

- Each line is a path from the top of the folder. `*` and `?` stand for characters in a
  name, `**/` for any folders. A folder is left out with all that is in it.
- All four checks use the list, and so does the scan of the git history.
- The result still names what was left out, and by which line, as `LEFT_OUT`. If nothing
  else is missing and nothing is found, the exit code is 0. A new file that can't be read
  gives 30 again.
- To use a list from another place, mount it and set `-e SCAN_EXCLUDE_FILE=/list`. For
  code that you don't trust, set `SCAN_EXCLUDE_FILE=none`: then its own list is not used.
- A line can't have `!` or `\`. For the secret scan, a name ends at a `!`: `conf` also
  leaves out `conf!old`, and says so.

## Vulnerability data

The image has none, so it stays the same when the data changes. Fetch the data
on a connected machine with `make data-fetch`, or only the Grype database, about
244 MB a month, with `make data-fetch-grype-db`. Import the Grype database once
with the image's `import-grype-db`, as
[Check a build image for fixes offline](../../docs/tasks/vulnerability-check.md)
shows.

## Build

```bash
make scanners
```

The [recipe](Dockerfile) starts from [`tools-base`](../tools-base/README.md) and
checks each tool against a pinned sha256. The scripts stay in the folder of each
check. The [scanners qualification](../../docs/ci.md#scanners-qualification)
builds the image and checks every command on each relevant pull request and
every night.
