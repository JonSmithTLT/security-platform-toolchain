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
Without a command the image lists its commands and exits 20.

| Exit | Meaning |
|---|---|
| 0 | Scanned, and nothing found. For `run-sbom`: the list was written. |
| 10 | Scanned, with findings. `run-sbom` never gives 10. |
| 20 | Did not scan. `error.message` in the job report says why. So does a scan that gets an option: it takes settings only, with `-e NAME=value`. |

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
