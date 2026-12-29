# Known Limitations

What SPT on `main` can't do, or does differently than you may expect. What isn't
built yet is in [Future Work](FUTURE_WORK.md).

## Version Pinning

- Tools installed with `dnf` are pinned only by the state of the package
  repositories at build time. Each image lists what it installed.
- The Grype and OSV databases change every day. The same scan can find more a
  week later.

## No call graph

- No tool gives a call graph of a whole project, or the impact of a change.
- For exact text, use [source-search](docs/tasks/source-search.md).
  One call searches for 15 seconds at most. That is enough for all of PostgreSQL or FFmpeg, but
  not always for a project like the Linux kernel. The answer then says `NOT COMPLETE` and
  [where to go on](docs/tasks/source-search.md#how-large-a-project-can-be).
- For C code, [source tracing](docs/tasks/source-trace.md) lists the callers
  of a function, the calls that lead to a line and the uses of a field. It
  names the lines that it could not follow. It reads the text of one commit, so
  it does not prove that a call ran. The first question about a project like FFmpeg takes
  about 5 minutes, and the Linux kernel only works one directory at a time. Two projects as large as
  FFmpeg and PostgreSQL need 13 GB together. With the usual 8 GB they take turns of about 10 minutes, and each is
  read again for its turn:
  [how large a project can be](docs/tasks/source-trace.md#how-large-a-project-can-be).
- There is no tracing for other languages, C++ included. Search names with the `search_source` agent tool, follow a
  function with `git log -L`, and compare two commits with the `diff` command
  of the [`source-diff`](docs/tasks/file-diff.md) file job.

## No general source scan, YARA or symbolic execution

- For C and C++, `native-rocky8` runs cppcheck and clang-tidy. No image checks the
  source of other languages.
- No image has Semgrep, YARA, CodeQL or angr. v0.1.2 did, and
  [nothing replaces them](MIGRATING-1.0.md#semgrep-yara-codeql-and-angr).

## Test coverage

- The percentage leaves out files that no test ran. The report counts those that
  were compiled for coverage in `objects_never_run`. A coverage reader such as
  Jenkins or GitLab does not see them. See [the coverage rules](docs/tasks/native-ci.md#analysis-coverage-and-fixture-packaging).

## Fuzzing

- [`qa-native`](docs/tasks/qa-rocky8.md) fuzzes with AFL++ and libFuzzer. There is
  no Honggfuzz. If you used the fuzzing image of v0.1.2, see
  [the migration guide](MIGRATING-1.0.md#images-that-qa-native-replaces).

## Ghidra

- In a Ghidra export of a program that the linker of Rocky 8 made, a function's
  `memory.addresses` leaves out the texts and constants that the function passes on.
  Its `strings`, the references of each text and the search have them.
- `field_accesses` can still name a function that does not write the field. For
  "who writes this field?", [an export is the better source](docs/tasks/ghidra-globals.md#who-uses-a-field-field_accesses).
- Ghidra sometimes names a function `lexical_block_0`, when the compiler split it
  into parts. `find_function` then does not find its real name. Look it up by its
  address, for example from `nm`, with `at_address` or `read_function`. The comment
  in the answer of `read_function` often has the real name.
- Python scripts do not run. They need PyGhidra, which the image does not have.
- The [reader qualification job](docs/ci.md#reader-qualification) loads the
  image into an empty store, imports a local example and reads and exports a
  program of a real Ghidra Server. That server is of the same version, runs
  with its default options and has a few small programs. The job also asks for
  those programs through MCP, from an always-running reader and from one that
  a client starts.
- The unit tests use a simulated upstream. Compatibility with your own server
  needs [separate acceptance](docs/contributing/ghidra-reader.md#acceptance-before-switching).

## Always-running servers

- When Docker says that it runs rootless, the setup runs the servers as user 0,
  which is then your own user. On a machine where Docker says so but keeps the
  user numbers as they are, `spt-source` cannot read its token and `spt-search`
  cannot open its index, so the setup stops there. No option
  changes this yet.

## OSV Offline Matching

- `run-osv-scanner` scans offline only, against the OSV database mounted
  at `/osv-db`. It exits 0 clean, 10 with findings, 30 when it could not
  read everything and 20 when it did not scan.
  See its [README](images/scanners/osv-scanner/README.md).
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

- The Rocky 8 recipes (`images/ghidra-reader`, `images/native-rocky8`, `images/qa-native`
  and `images/qa-protocol`), the
  [base for tool images](images/tools-base/README.md), the
  [frontend image](images/frontend-node-toolchain/README.md), the
  [browser image](images/frontend-browser/README.md) and the
  [project image template](examples/native-project-image/Dockerfile) need
  BuildKit (Docker 23 or later) or `podman build`. The legacy builder
  (`DOCKER_BUILDKIT=0`) cannot read their `RUN --mount` lines, which take the
  site's repository files when building
  [without internet](docs/tasks/offline-image-maintenance.md).

## Package Lists and Vulnerability Scans

- `run-image-scanner` exits 10 on any Grype match, whatever its severity
  and whether it has a fix. A build image nearly always gives 10. For an
  answer on fixable rows only, read `results.fixable`, or run Grype directly
  with `--only-fixed --fail-on` as in
  [Check a build image for fixes offline](docs/tasks/vulnerability-check.md).
- `run-image-scanner` exits 0 when Grype finds no packages, for example
  in a folder with only source files. It cannot tell that from a clean scan.
- `run-image-scanner` does not say when Grype cannot understand a package
  file, such as a damaged `.jar`. `run-sbom` names those, except in other archives.
- Grype and Syft read a `.grype.yaml` or `.syft.yaml` in the folder that you
  scan, and it can leave things out. Review it before you accept a clean result.
- The Grype database must come across once a month. `run-image-scanner`
  warns when it is over 35 days old and does not scan (exit 20) when it is over
  90 days old. The scanners image has no database of its own. The warning is the
  only reminder: nothing fetches a new database by itself. Grype run directly
  in the image accepts up to 90 days and does not warn.
- Static libraries linked into your own files are invisible to Syft and Grype.
  Both report success with nothing found. Keep a
  [hand-kept list](docs/tasks/package-list.md#keep-a-list-of-the-static-libraries)
  of these libraries.

## The vulnerability databases can alarm antivirus programs

- Public advisories can contain proof-of-concept strings and exploit commands.
  The SPT pack keeps the databases in a folder of their own. See the
  [security notes](SECURITY_NOTES.md).

## Crash keys

- A crash key is a hint, never proof. One bug can get two keys, and two bugs
  can get one. The known cases are listed in
  [Compare two crashes](docs/tasks/crash-key.md#known-misses).
- AFL++ keeps no output of the program, so its crashes have no crash key and
  errors that did not stop the campaign are not counted. Replay the inputs
  against a build with sanitizers to get both.
- `not_reproduced` in a replay means "did not crash this time". It is no proof that
  the bug is fixed.
- The conversion of Valgrind text reports uses no crash keys.

## What the checks don't cover

- CI builds all nine images and runs jobs in each, on Docker. A merge to `main`
  needs only the tests without an image. The image checks run on a pull request
  that changes their files, and every night. See [what CI checks](docs/ci.md).
- CI installs the SPT pack on a bare Rocky Linux 8 container without a
  network. Podman, SELinux in enforcing mode and a real transfer were not tried.
- Images are not signed.

## A newer SPT pack

- The setup does not upgrade in place. It stops until you move `~/spt` and
  `~/spt-pack` away. It does not notice an old vulnerability database in
  `~/grype-db`, so move that too. See [the guide](docs/tasks/testing-pack.md#move-to-a-newer-pack).
- A pack that is made again on the same day from the same commit has the same
  image versions, so the setup keeps the images that are already loaded.
  `spt-pack.sh load` replaces them.
