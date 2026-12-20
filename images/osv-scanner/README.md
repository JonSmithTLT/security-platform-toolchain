# osv-scanner

Runs OSV Scanner. For offline runs, mount the OSV local DB cache at `/osv-db`
or set `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`.

## Not working: the wrapper never scans

With the pinned OSV Scanner 2.3.0, `run-osv-scanner` checks nothing. It passes
`--output-file`, which 2.3.0 does not have (it has `--output`). Every run prints:

```text
Incorrect Usage: flag provided but not defined: -output-file
```

The container still exits 0. The job report says `"status": "failure"` with
`"vulnerability_count": 0`, and the raw result is `{"results":[]}`, whatever
the target and the database. A missing `/osv-db` gives the same report. Do not
read a 0 count as clean.

What this means for release evidence: `make release-evidence` records each step
by its exit code. When the OSV data directory exists, it runs this image on the
repository and records the `osv scan repository` event as `success`, although
nothing was scanned. Treat that event as missing until the image is fixed. For
the build image, use the [Grype check](../../docs/tasks/vulnerability-check.md)
instead.

## Intended use

The wrapper maps:

```text
OSV_OFFLINE=1
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db
```

to this OSV Scanner command, which 2.3.0 rejects as described above:

```text
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db \
osv-scanner scan source \
  --recursive \
  --offline-vulnerabilities \
  --format json \
  --output-file /artifacts/results/osv-scanner/raw/osv-scanner.json \
  /workspace
```

The DB cache is meant to be prepared on a connected machine with OSV Scanner's
`--download-offline-databases` workflow. That workflow has not been checked
with this image. Some richer dependency resolution paths may be unavailable in
offline mode.
