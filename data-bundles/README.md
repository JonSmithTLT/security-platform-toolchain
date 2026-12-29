# Data for the scanners

The [scanners image](../images/scanners/README.md) holds programs, not data. It
finds known vulnerabilities with two databases that you fetch on a connected
machine and mount read-only. This folder has the scripts that fetch them, and
the script that fills the package cache for the web app build image.

| Data | Script | Used by | Size |
|---|---|---|---|
| Grype database | `fetch/fetch-grype-db.sh` | `run-image-scanner` and [the monthly check](../docs/tasks/vulnerability-check.md) | About 244 MB |
| OSV database | `fetch/fetch-osv-db.sh` | [`run-osv-scanner`](../images/scanners/osv-scanner/README.md) | Depends on the ecosystems |
| npm packages | `fetch/fetch-frontend-npm-cache.sh` | [The build of `frontend-node-toolchain`](../docs/tasks/frontend-packages.md) | Part of the image |

`fetch/fetch-lib.sh` has what the scripts share: downloads, retries, checksums
and the cache, with `fetch/artifact-cache.sh`.

## Fetch the databases

```bash
make data-fetch-grype-db
make data-fetch-osv OSV_ECOSYSTEMS="Rocky Linux,PyPI,npm"
```

`make data-fetch` does both, with every OSV ecosystem. The data goes to
`data-bundles/sources/`, which Git ignores. `DATA_DIR` names another folder. A
[SPT pack](../docs/tasks/testing-pack.md#make-a-pack) carries both to an
offline machine, apart from the rest because they can alarm antivirus programs.
See the [security notes](../SECURITY_NOTES.md).

Use the data:

```bash
mkdir -p artifacts
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/data-bundles/sources/osv:/osv-db:ro" \
  -v "$PWD/project:/workspace:ro" \
  -v "$PWD/artifacts:/artifacts" \
  registry.internal/security-platform/spt-scanners:latest run-osv-scanner
```

`run-osv-scanner` exits 0 clean, 10 with findings, 30 when it could not read
everything and 20 when it did not scan.

## Settings

| Variable | Purpose |
|---|---|
| `OSV_ECOSYSTEMS` | Comma-separated ecosystems, for example `PyPI,npm`. Names can contain spaces, such as `Rocky Linux`. Default: all |
| `OSV_FETCH_MODE` | Default: `direct`. `scanner` uses a local OSV Scanner 2.3 or earlier with the lockfiles in the current folder. With `run-osv-scanner`, use the default |
| `GRYPE_DB_GRYPE_VERSION` | The Grype version the database is for. Default: `GRYPE_VERSION` in `images/scanners/Dockerfile` |
| `GRYPE_DB_BASE_URL` | Another address for the Grype database. Default: `https://grype.anchore.io/databases/v6`. It is written into the data and the log, so the script refuses one with a user name or password |
| `FORCE_FETCH=1` | Fetch the Grype database or the npm packages again, and do not use the cache. The OSV data has no cache |

## The Grype database

`run-image-scanner` needs a database that is less than 90 days old, and warns
after 35 days. So fetch a new one once a month. The script reads Grype's schema
6 list, downloads the newest archive and checks the sha256 that the list
publishes. It writes:

```text
data-bundles/sources/grype-db/
├── vulnerability-db.tar.zst
├── latest.json
├── grype-db-manifest.json
├── metadata.json
└── SHA256SUMS
```

`grype-db-manifest.json` gives the `archive_sha256`, the `built` date, the
`schema_version`, the `grype_version` it pairs with and `fetched_at`. The cache
key holds the listed build, its checksum and the day, so an older database is
never restored from the cache, and the cache keeps only one. A failed run keeps
the last good folder. `docker build` leaves `grype-db/` out of the build context.

On the offline side, import the folder with the image's `import-grype-db` and
mount the result read-only at `/grype-db`. See
[Check a build image for fixes offline](../docs/tasks/vulnerability-check.md).

## The OSV database

The script writes one zip file for each ecosystem, in a layout that
`run-osv-scanner` reads:

```text
data-bundles/sources/osv/osv-scanner/<ecosystem>/all.zip
```

Every run downloads today's data and replaces the folder, so it holds only the
ecosystems of the last run. If one of them does not arrive or is not a zip file,
the script names it, fails and keeps the last good folder. `fetched_at` in
`metadata.json` says when the data was fetched. All ecosystems together were
3.9 GB in December 2026.
