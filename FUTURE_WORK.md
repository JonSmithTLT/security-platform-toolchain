# Future Work

What is not built yet, and what is built but does not work or was never shown
to work. Nothing here is promised or scheduled. What SPT can't do today is in
[Known Limitations](KNOWN_LIMITATIONS.md).

Remove an item only when a test or a real run shows that it works. Code that
exists is not enough. Git history keeps the record.

SPT produces evidence: artifacts, normalized results and candidates. Which
finding is real, which ones are the same, and what each is called belongs to
the platform that imports them, not here.

## Release and data commands that need a fix

Found on 2026-12-24 by running the [Make targets](docs/contributing/make-targets.md)
on a Linux clone with small sample data. The
[testing pack](docs/tasks/testing-pack.md) does not use these commands.
Decide first which ones stay, because a command that goes needs no fix.

- **`make data-fetch`** stops with `Permission denied`: it starts scripts that
  Git stores as not executable. The verify steps of `make release-smoke`,
  `make release-restore` and `make comprehensive-smoke` do the same.
- **`make data-bundle-smoke`** needs the GitHub advisories, which
  `make data-fetch` leaves out by default.
- **`NVD_INCREMENTAL=1`** never helps. It skips the fetch while the old files
  are intact, and `make cve-index` does not read the files it writes.
- **Fetched data stays old.** The cache for OSV and the GitHub advisories does
  not notice new data. Only `FORCE_FETCH=1` gets it.
- **`make data-check-freshness`** looks for `osv-db`, but the folder is `osv`,
  so OSV data counts as fresh for 30 days instead of 8.
- **`make data-delta-bundle`** lists unchanged data as changed or removed,
  unless both bundles were made with `DATA_MANIFEST_CHECKSUM_MODE=full`.
- **`make data-bundle-sanitized`** leaves the `summary` of an advisory as it
  was, exploit text included.
- **`make data-bundle-sign`** signs a manifest that does not hold the checksum
  of the archive, so the signature does not protect the archive.
- **`make tool-drift-check`** always fails, because it asks for the old
  base image, which is no longer built. `make release-policy-check` then fails
  too. It has no rule for smoke tests or licenses.
- **`make license-inventory`** gives `UNKNOWN` for most entries, and has none
  for single Python packages.
- **`make container-structure-test`** fails on the frontend build image, which
  runs as root. It does not check files or their permissions.
- **`make vulnerability-enrichments`** always leaves `fix_versions` empty.
- **`make doctor`** checks that `gh` is there, not that it is signed in.
- **The release ledger** does not record what a step made, its checksums or
  its logs.
- **The pipeline playbooks** name the image tag `p7-rocky8`, which nothing
  builds. There is none for reverse engineering.

Never shown to work: signing images and `make release-attest-images` (needs
`cosign`), a real `make release-upload`, Renovate, the
`make clean-…` commands, and a build that gives the
same image twice. Before anyone signs, check whether `cosign` would write to
its public log.

These run correctly with sample data, but have no test: candidate
correlations, the CVE API, the pipeline runner, the platform handoff bundle,
the caches, `make native-worktree`, the build report, the image size table,
the release summary and the release screen (`make release-tui`).

## Analysis

- **Source tracing:** show the impact of a change and the tests it affects,
  rank the sites of a whole counter dump, and read C++. See
  [Trace a C field](docs/tasks/source-trace.md#what-it-cannot-tell-you).
- **Harness templates:** in [the template folder](images/harness-builder/templates/),
  `parser-file`, `packet-replay`, `boofuzz-protocol` and `honggfuzz-c` hold
  only a placeholder. `package-fixture` refuses `afl-c` and `libfuzzer-c`.
- **Ghidra:** check a site's own Ghidra Server and projects, and record how a
  fresh analysis differs from a program that analysts have worked on. See
  [acceptance before switching](docs/contributing/ghidra-reader.md#acceptance-before-switching).
- **Package candidates:** let the [candidates job](docs/tasks/file-candidates.md)
  read `package-lock.json`, `go.sum`, `Cargo.lock` and `pom.xml` directly.
- **CVE index:** look up a package by version, not only by name, and add a
  Python library for queries. Serve normalized findings through the CVE API.
- **Candidate correlations:** use stack hashes and crash signatures too.

## Data and packages

- **Source versions:** record the commit of the GitHub advisories, and the
  version that a feed gives itself. `metadata.json` has only the name, the
  address and the time.
- **Bundle variants:** make a small data bundle for the core sources and a
  full one. Today only the fetch differs.
- **OSV with full data:** scan a known vulnerable project against the full
  OSV data and expect a match. CI uses a database with one advisory.
- **Python packages:** download only the groups whose lock changed, and add a
  command that uploads the archive to an internal package index.

## Checks

- **Schemas:** `ghidra-export.json`, `stacktrace.json`, `crash-signature.json`
  and `corpus-delta.json` have none.
- **Smoke tests:** `make functional-smoke` and `make data-bundle-smoke` run only
  by hand. CI starts neither.
- **Image labels:** give every image labels for its tool versions and its
  Python package group.

## Only when someone needs it

- **linux/arm64 images.**
- **Trivy,** for configuration mistakes in containers and infrastructure
  files. It needs a plan for its offline database first.
- **Nuclei,** for scanning web applications and APIs. It needs a bundle of
  offline templates.
- **Bandit,** for security bugs in Python source. It is in the package
  archive, but no image runs it.
- **An offline language model,** to summarize findings for a person to
  review. First decide how model weights travel in a data bundle.
