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
- `list_changes` finds the callers of a changed function by its name. Calls through a pointer are missing, and a function
  with the same name elsewhere counts too. A trace of a branch or of uncommitted work reads the whole project again.
- Each checkout of a project takes the full space in the search index, also if another one has the same files. That is
  so for each `git worktree` in the projects folder too. Branches that you only name with `commit` share the files.
- If your projects are on a slow network drive, about 2 ms or more for each request, a search or trace can answer
  without your uncommitted edits. The answer says so with `EDITS_NOT_READ`. A copy on a local disk has them.
- On a branch that is far from the checked-out one, `search` can give the hits in a slightly different order than an index
  of that branch alone, so one can fall just behind the first 20. It is on the next page.
- There is no tracing for other languages, C++ included. Search names with the `search_source` agent tool, follow a
  function with `git log -L`, and compare two commits with the `diff` command
  of the [`source-diff`](docs/tasks/file-diff.md) file job.

## No general source scan, YARA or symbolic execution

- For C and C++, `native-rocky8` runs cppcheck and clang-tidy. No image checks the
  source of other languages.
- No image has Semgrep, YARA, CodeQL or angr. v0.1.2 did, and
  [nothing replaces them](MIGRATING-1.0.md#semgrep-yara-codeql-and-angr).

## Scans

- A new scan removes the results of the last one from its result folder, and doesn't say so first. Give each scan a
  folder of its own.

## Test coverage

- The percentage leaves out files that no test ran. The report counts those that
  were compiled for coverage in `objects_never_run`. A coverage reader such as
  Jenkins or GitLab does not see them. See [the coverage rules](docs/tasks/native-ci.md#analysis-coverage-and-fixture-packaging).

## Fuzzing

- [`qa-native`](docs/tasks/qa-rocky8.md) fuzzes with AFL++ and libFuzzer. There is
  no Honggfuzz. If you used the fuzzing image of v0.1.2, see
  [the migration guide](MIGRATING-1.0.md#images-that-qa-native-replaces).
- `spt run fuzz` can fail in a checkout that somebody configured on a newer Linux than Rocky 8. [Two ways out](docs/tasks/runs.md#limits).

## Ghidra

- `field_accesses` can still name a function that does not write the field. For
  "who writes this field?", [an export is the better source](docs/tasks/ghidra-globals.md#who-uses-a-field-field_accesses).
  This is for fields of globals. For a structure that comes in as a parameter, neither
  has all functions. Search the C of the export for the name of the field too.
- In a large program, `field_accesses` can stop its search for the functions that use
  a type. The limit is 20 seconds and can't be changed. The answer then has the gap
  `TIMED_OUT`. Search the C of an export for the name of the field instead.
- In an export, a function that is only one jump to another function can have the
  reads and writes of that function as its own, without `possible`. It also lists
  no callee.
  The live tools `calls` and `references` show the jump.
- Ghidra sometimes names a function `lexical_block_0`, when the compiler split it
  into parts. `find_function` then does not find its real name. Look it up by its
  address, for example from `nm`, with `at_address` or `read_function`. The comment
  in the answer of `read_function` often has the real name.
- In a program with debug data, Ghidra can shift the names and types of all parameters
  of a function by one, mostly in C++ functions that return an object. No grade or
  warning says so. [How to recognise it and what to do](docs/tasks/ghidra-verbose-export.md#parameters-that-are-shifted-by-one).
  A repair is planned.
- Calls of virtual functions in C++, and through function pointers in C, have
  [no target](docs/tasks/ghidra-verbose-export.md#calls-through-a-table-of-functions). So a function without callers can still be called.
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

- When Docker says that it runs rootless, the setup tries which user of a
  container may read a file that only you may read, user 0 or your own number, and
  runs the servers as that one. This was tried with a Docker that only says so,
  and not with a rootless Docker.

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

- The recipes of [the images](images/README.md) and the
  [project image template](examples/native-project-image/Dockerfile) need
  BuildKit (Docker 23 or later) or `podman build`. The legacy builder
  (`DOCKER_BUILDKIT=0`) cannot read their `RUN --mount` lines, which take the
  site's repository files when building
  [without internet](docs/tasks/offline-image-maintenance.md).

## Package Lists and Vulnerability Scans

- `run-image-scanner` exits 10 on any Grype match, whatever its severity
  and whether it has a fix. A build image nearly always gives 10. For an
  answer on fixable rows only, read `data.results.fixable` in the job report, or run Grype directly
  with `--only-fixed --fail-on` as in
  [Check a build image for fixes offline](docs/tasks/vulnerability-check.md).
- `run-image-scanner` exits 0 when Grype finds no packages, for example
  in a folder with only source files. It cannot tell that from a clean scan.
- `run-image-scanner` and `run-sbom` name a package file that they cannot
  understand, such as a damaged `.jar`, also in a `.zip` or `.jar` of a folder. In a container image
  they do not name one inside another archive.
  They do not open `.whl`, `.tar.gz` and other archives, and look only for `.jar`
  files in a `.zip`. The result names those with a [usual ending](images/scanners/README.md#what-a-scan-could-not-read)
  (`NOT_OPENED`). Unpack those first.
- Grype and Syft read a `.grype.yaml` or `.syft.yaml` in the folder that you
  scan, and it can leave things out. The result then has the gap `SETTINGS_IN_TARGET`.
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
  network, and takes each release through an invented workplace where SELinux
  enforces its rules and the home folder is on NFS. Podman and a real transfer
  were not tried.
- [`spt run`](docs/tasks/runs.md) was tried on a network drive only with a build, and where Docker labels
  its containers for SELinux only with a build and a scan.
- Agents that were told nothing about SPT were tried with Claude only, not with Codex. Nobody who is new
  to SPT has tried to replace Ghidra or to change a login.
- Images are not signed.

## A newer SPT pack

- [`spt-pack.sh upgrade`](docs/tasks/testing-pack.md#move-to-a-newer-pack) needs the whole new pack. Until you remove the
  old version, both take space.
- It does not touch what it can't know: images that you built on SPT, skills copied to Windows, vulnerability data, and
  file jobs that were installed on their own.
- `spt-version back` goes back one version, not several.
- A pack that is made again on the same day from the same commit has the same
  image versions, so the setup keeps the images that are already loaded.
  `spt-pack.sh load` replaces them.
