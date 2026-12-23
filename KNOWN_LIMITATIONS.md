# Known Limitations

This file records limitations for `v0.1.2` and for the changes made since then
on the way to 1.0. These are not blockers for the offline bundle release, but
they should be understood before treating the bundle as a polished production
distribution.

## Version Pinning

- Several tools installed through Ubuntu packages are pinned only by the Ubuntu
  base image and package repository state at build time.
- `HONGGFUZZ_REF` defaults to `master`; a release candidate should pin it to a
  commit SHA or release tag.
- Some data sources are time-sensitive and should be represented in generated
  bundle manifests and checksums.

## No call graph

- GitNexus was removed. Its licence is noncommercial, and the LadybugDB search
  extensions it needs can no longer be fetched.
- Removed with it: the `spt-gitnexus` image and its Make targets, the call
  checks `source_calls`, `source_readiness` and `source_prepared`, the
  `--smoke gitnexus` option of `validate`, and the LadybugDB extensions in
  data bundles.
- For exact text, use [source-search](docs/tasks/source-search.md).
- For C code, [source tracing](docs/tasks/source-trace.md) lists the callers
  of a function, the calls that lead to a line and every use of a field. It
  reads the text of one commit, so it does not prove that a call ran.
- Nothing replaces it for other languages, C++ included, or for the impact of
  a change. Search names with the `search_source` agent tool, follow a
  function with `git log -L`, and compare two commits with the `diff` command
  of the [`source-diff`](docs/tasks/file-diff.md) file job.

## honggfuzz

- honggfuzz is installed in the fuzzing image and `FUZZ_ENGINE=honggfuzz` is
  accepted.
- It is still experimental and non-gating in `v0.1.2`.
- AFL++ and libFuzzer are the first-class fuzzing engines for this release.
- Promotion to first-class should require real campaign execution, crash
  collection, replay metadata, normalized output parity, and release-gating
  smoke coverage.

## Ghidra

- `ghidra-exporter` supports mode-based wrappers for headless and MCP-scripted
  workflows, but slow/full binary analysis is not part of the default functional
  smoke.
- Superseded for saved-program reads: `ghidra-mcp` smoke validates runtime and
  installed MCP metadata. It does not validate a full analyst session against a
  production Ghidra server.
  - The opt-in [Ghidra reader](docs/tasks/ghidra-reader.md) replaces it for
    reading saved programs.
  - The [reader qualification job](docs/ci.md#reader-qualification) loads the
    image into an empty store and imports a local example. It opens no MCP
    session and connects to no Ghidra Server.
  - Offline tests use a simulated upstream, not a real Ghidra Server. Server
    compatibility needs [separate acceptance](docs/contributing/ghidra-reader.md#acceptance-before-switching).
- Ghidra version changes require rebuilding/tagging the affected Ghidra images.

## OSV Offline Matching

- The osv-scanner image scans offline only, against the OSV database mounted
  at `/osv-db`. It exits 0 clean, 10 with findings and 20 when it did not scan.
  See the [image README](images/osv-scanner/README.md).
- An ecosystem missing from the database gives 20, even when the other
  ecosystems were checked.
- OSV Scanner reads lockfiles and some manifests by name. Files with other
  names are not scanned. For example, pip-compile output named `*.lock` is
  not recognised: name such files in `OSV_LOCKFILES`.
- Manifest entries without an exact version, such as `requests>=2.0`, are
  counted as read but cannot be matched.
- For C and C++, only `conan.lock` is read. A folder with only C or C++
  sources gives 20 (no package sources). Public OSV data had no `ConanCenter`
  ecosystem when checked in December 2026.
- Offline, OSV Scanner does not use deps.dev, so manifests are not resolved to
  their transitive dependencies. Scan lockfiles.
- The image does not check the age of the database. The job report shows the
  fetch date when the fetcher's `metadata.json` is present.
- The [`convert` file job](docs/tasks/file-conversion.md) reads both the flat
  and the OSV Scanner 2 report shapes. Run over this image's results, it
  writes its own `results/osv-scanner/tool-result.json` in its new artifacts
  folder, and leaves the image's file alone. It gives one finding per OSV
  record, not per group of aliases, so two records that alias each other give
  two findings where the image gives one. Its ids are hashes, its
  `location.file` is the absolute path in the scanner's container, and it has
  no `severity_known`. Use the image's file if you need those.

## Browser Image

- Playwright does not support Rocky Linux 8. The [browser image](images/frontend-browser/README.md)
  runs its Ubuntu builds of Chromium and Firefox. A later Playwright version
  can need a newer glibc, and then the image build stops.
- There is no WebKit, so nothing checks Safari's engine.

## Rocky 8 Build Images

- The Rocky 8 recipes (`images/base`, `images/c-cpp-analysis`, `images/fuzzing`
  and `images/protocol-fuzzing`, file `Dockerfile.rocky8`), the
  [base for tool images](images/tools-base/README.md), the
  [frontend image](images/frontend-node-toolchain/README.md), the
  [browser image](images/frontend-browser/README.md) and the
  [project image template](examples/native-project-image/Dockerfile) need
  BuildKit (Docker 23 or later) or `podman build`. The legacy builder
  (`DOCKER_BUILDKIT=0`) cannot read their `RUN --mount` lines, which take the
  site's repository files when building
  [without internet](docs/tasks/offline-image-maintenance.md).

## Package Lists and Vulnerability Scans

- The sbom wrapper exits 0 even when Syft fails. Read `status` in
  `job-report.json`.
- The image-scanner wrapper exits 10 on any Grype match, whatever its severity
  and whether it has a fix. A build image nearly always gives 10. For an
  answer on fixable rows only, read `results.fixable`, or run Grype directly
  with `--only-fixed --fail-on` as in
  [Check a build image for fixes offline](docs/tasks/vulnerability-check.md).
- The image-scanner wrapper exits 0 when Grype finds no packages, for example
  in an empty folder. It cannot tell that from a clean scan.
- The Grype database must come across once a month. The image-scanner wrapper
  warns when it is over 35 days old and does not scan (exit 20) when it is over
  90 days old, including the database baked into the image. The warning is the
  only reminder: nothing fetches a new database by itself. Grype run directly
  in the image accepts up to 90 days and does not warn.
- Static libraries linked into your own files are invisible to Syft and Grype.
  Both report success with nothing found. Keep a
  [hand-kept list](docs/tasks/package-list.md#keep-a-list-of-the-static-libraries)
  of these libraries.

## Data Bundle Sensitivity

- Full data bundles may trigger AV, EDR, DLP, mail gateway, or repository
  scanning tools.
- Public advisory and rule datasets can contain PoC strings, exploit commands,
  suspicious indicators, RCE snippets, webshell examples, or scanner fixtures.
- The bundle is not intended to contain live malware samples, real credentials,
  proprietary target data, or private incident data.

## Crash keys

- A crash key is a hint, never proof. One bug can get two keys, and two bugs
  can get one. The known cases are listed in
  [Compare two crashes](docs/tasks/crash-key.md#known-misses).
- AFL++ keeps no output of the program, so its crashes have no crash key and
  errors that did not stop the campaign are not counted. Replay the inputs
  against a build with sanitizers to get both.
- `fixed` in a replay means "did not crash this time". It is no proof that
  the bug is fixed.
- The conversion of Valgrind text reports uses no crash keys.

## CI Scope

- The current strongest validation is local Docker smoke testing.
- A polished release candidate should add automated CI for schemas, shell
  syntax, Makefile targets, documentation links, and generated manifest checks.
- Full Docker image build and functional smoke may be too heavy for hosted CI,
  but should be run on a controlled connected build host before release.

## Restore Validation

- Publishing is not complete until release assets are reassembled, checksummed,
  loaded with `docker load`, and verified with `make verify-offline`.
- A stronger release candidate should run at least one functional smoke from
  the reloaded image bundle.
