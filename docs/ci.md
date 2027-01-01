# Pull request checks

[SPT CI](../.github/workflows/ci.yml) runs on pull requests, pushes to `main` and to branches named after a version, such as `2.0`, merge groups and manual dispatches. The proposed merge is checked on a GitHub-hosted Ubuntu runner. The jobs have read-only access to the repository. They do not use registry credentials, build images, publish artifacts or contact a running SPT service.

| Check | What makes it fail |
|---|---|
| Gitleaks | A match in the history reachable from the checked-out commit or in the working tree, a shallow checkout, a scanner failure, or a control that fails to detect a second synthetic match. |
| Source analysis | Invalid Actions workflows, medium or higher findings from offline zizmor, a Bash parse error, Hadolint errors, or a new finding in [the Python and shell code](#python-and-shell-code). Also a file job component whose files changed under [the same version](#versions-of-the-file-job-components). |
| Hidden text | A bidi control, a zero-width, invisible or tag character, or a control character other than tab, LF or a line-ending CR in a tracked file or file name, in a commit message of the pull request (or, on a push, of the pushed commits), or in the pull request title and description as they were when the run started. In messages and PR text, U+200B directly after `@` is allowed. Also a tracked file that is not UTF-8, unless its `text` attribute is unset. Every step runs, so one run reports every problem. See [hidden text](architecture/repository.md#hidden-text). |
| Repository contracts | A proposed dependency change fails [dependency review](dependencies.md#how-the-ci-comparison-works), the image list and Dockerfiles disagree, a JSON Schema is invalid, a frontend lockfile disagrees with its manifest, a page breaks the [documentation standard](contributing/documentation.md#what-is-checked), or a report or normalizer fixture fails. Runs all tests that need no image, on three machines, with [several files at once](#reproduce-locally) on each. |
| SPT CI gate | Any of the jobs above failed, was skipped or was cancelled. Use this stable check name when configuring a branch rule after a successful trial. |

This workflow checks source and small fixtures. A green gate makes no claim about image builds, offline transfer, registry access, or application compatibility. Repository-managed CodeQL and Dependabot run independently.

The qualification of each image below also runs the first run of
[its page](images/README.md) as it is written, and compares the output.

## Reader qualification

The separate [Reader qualification workflow](../.github/workflows/reader-qualification.yml)
runs on manual dispatch, [nightly](#nightly-qualification) and on pull
requests matching its reader, profile, guide and test paths.
Review the three **Linux Docker reader** jobs alongside the required SPT CI gate
when they run. Each builds the image and checks a part: whole exports, the other commands and tools, or a Ghidra Server and
another Ghidra in the image. They run at the same time, and none uses an image that another one built.

The [script](../.github/ci/qualify-reader.sh) checks pinned inputs, builds
with networking disabled for build steps and saves the image.
A second Docker daemon starts with an empty image store. It loads the image
and checks that its configuration is the same, then its build fingerprint,
versions and runtime identity. It tests private mounts under two different
users and imports a locally compiled example with networking disabled.
Then a [second script](../.github/ci/qualify-reader-server.sh) starts a
real Ghidra Server from the same image, with its default options. It
saves two programs there, reads and exports one as a read-only account,
stops an export, finishes it with the server down, and checks that the
server still holds the same bytes, its accounts too. It also calls each research tool against
that server, through the always-running reader and through a reader that an
agent starts itself, and compares the answers with the compiled programs.
The research tools run on a
[local project](tasks/ghidra-local.md#read-a-local-project-with-an-agent)
made from that example, and their answers are compared with `nm`,
`objdump` and the verbose export.
The job publishes no images or artifacts.

On a disposable Linux x86-64 Docker host with CPython 3.12, pip, jq,
a C compiler with binutils and internet access, run `bash .github/ci/qualify-reader.sh`
as a non-root user. Without a part, as here, it does the first two parts one after the other. This one-daemon variant rechecks the existing image
and leaves local images on the builder. Use the hosted workflow to prove
a fresh load. Compatibility with another server version and site-specific UID mappings require
[separate acceptance](contributing/ghidra-reader.md#acceptance-before-switching).

## Native qualification

The separate [Native qualification workflow](../.github/workflows/native-qualification.yml)
runs by request, [nightly](#nightly-qualification) or when a pull request
changes the Rocky 8 recipe, build context exclusions, example, command,
report contracts, task guide or qualification checks. Review **Rocky 8
build and offline tests** alongside the required SPT CI gate when it runs.

The Linux runner builds the image with network access, saves it,
removes its temporary tag and loads the archive into the same Docker engine.
It checks the image ID before running the [native CI example](tasks/native-ci.md)
without network access inside Rocky 8. It then checks [build mode](tasks/native-build.md)
with two other user IDs, and builds the example project image, which needs the network.
Last, it [rebuilds both without network access](tasks/offline-image-maintenance.md#what-is-tested)
from a local repository that holds the image's packages.
This tests the archive round trip on one host. Qualify the receiving engine, actual project presets and mounts
separately. No image or archive is published.

## One reader for every answer

SPT promises [one form for every answer](tasks/answers.md). [One reader](../tests/one_reader.py), written from that
page alone, reads the answers in the tests and in the checks of the images. It knows no product. So a server or a job
that would need a special case fails.

[qualify_answers.py](../tests/containers/qualify_answers.py) adds what the other checks don't ask for: good, partial,
empty, unknown, running and failed answers of the jobs and commands of each image, the pages of a long answer, and the
exit codes of the guides. Each answer is compared with what is right by the sample, `nm` or Git, not by SPT. The chain,
MCP server, reader and scanners workflows each run the part of their images, which takes about a minute. The checks of
the servers read each tool's answer with the same reader.

To run it yourself as a normal user who may use Docker, name the images that you have. In the
[CI environment](#reproduce-locally) it also compares `data` with its schema:

```bash
python3.12 -B tests/containers/qualify_answers.py --search registry.internal/security-platform/spt-search:latest
```

## Research chain qualification

The [research chain workflow](../.github/workflows/research-chain-qualification.yml) takes one small program
through every image that a person uses on it. It builds the [program](../tests/fixtures/research-chain/Makefile) in
the build image, crashes the stripped copy in the native fuzzing image and gives the addresses of that crash to the
Ghidra reader. It then exports the program in full, puts the export into the always-running search server and asks
the source server about the same function. The search has to link the program, its source and a document that names
a function of it, in both directions. The functions, calls, search hits and source lines are compared with `nm`,
`objdump` or the source text, never with another SPT answer. A damaged export must be refused, and its good copy
taken afterwards.

To run it, build the four images and call `tests/containers/qualify_research_chain.py` as a normal user who may use Docker.
It takes about a minute. It does not cover a Ghidra Server, which the reader qualification has, or protocol fuzzing.

## Results site qualification

The [results site workflow](../.github/workflows/results-site-qualification.yml) checks that a web site can show what SPT
found, and that it shows the right thing. It takes a [program with five planted bugs](../tests/fixtures/results-site/Makefile)
through a build, a replay, the bug store, a Ghidra export and the search. Then the frontend image builds the
[sample site](../examples/results-site/README.md), and Chromium writes down what a person sees there.

What is right comes from `nm`, `objdump`, the source text and the table of planted bugs. The check compares four things
with it: the export's SQLite file, the bug store, the answers of the site, and the page. A bug's title, its sentence and
how easy it is are only compared between the store and the page. Then the check measures one bug, merges two and gives one
another verdict, and the site has to get those changes and nothing else. Last, it stops the search
server, and the page has to say so instead of showing nothing.

The inputs are written by hand and replayed, so fuzzing itself is not part of it, and neither is a Ghidra Server.
[Run it yourself](../examples/results-site/README.md#see-it) takes about two minutes once the six images are there.

## Sample project comparison

The [sample project workflow](../.github/workflows/sample-project-comparison.yml)
runs every Sunday at 04:53 UTC, by request, and when a pull request changes the
[sample multi-module project](../examples/sample-multimodule-project/README.md), the Rocky 8 recipe and the
files it copies, build context exclusions or build mode.
It builds the Rocky 8 image, an old image that builds as root
and a project image in build mode, which needs the network. It then builds the sample in both without network access,
as two user IDs that the image does not know, and compares the build folders, file contents included. Four broken
builds must fail, and a build with other compiler flags must fail the content check. The sample is modelled, not a
real project. No image is published.

## Image qualification

The [image workflow](../.github/workflows/image-qualification.yml) runs on
manual dispatch, [nightly](#nightly-qualification) and on relevant pull
requests. Check **Offline parents and file jobs** alongside the required
SPT CI gate. A disposable Docker runner builds the
[Rocky 8 tools base](../images/tools-base/README.md) and `spt-search`,
saves and reloads them on that runner and verifies their IDs. It
then runs the [file jobs](tasks/file-jobs.md) inside `spt-search`,
with networking disabled and a read-only copy of the job files:
[conversion](tasks/file-conversion.md),
[path comparison](tasks/file-diff.md) between two commits and in a worktree,
[report checks](tasks/file-validation.md) on a valid and an invalid report,
and [file inventory](tasks/file-inventory.md).
Each has a passing case and a case that must fail. The image's own report
and manifest commands are checked the same way. The report
command of the tools base must also refuse an invalid report.

To repeat, run `bash .github/ci/qualify-images.sh` as a non-root user from
the repository root on a disposable Linux x86-64 Docker host with Bash,
CPython 3.12, Git, pip and internet access for the build. The script
downloads only the approved core wheels and builds `spt-search` from them
without a network. A changed wheel
must stop that build. The script leaves local build images and
prints the temporary directory containing reports. It publishes nothing. This covers the
parents and a same-engine round trip. Qualify the actual transfer and
receiving user separately.

## Scanners qualification

The [scanners workflow](../.github/workflows/scanners-qualification.yml) runs on
manual dispatch, [nightly](#nightly-qualification) and on pull requests that
change the [scanners image](../images/scanners/README.md), its
[base](../images/tools-base/README.md), a scanner's folder, the shared scripts
or the schemas. Check **Scanners image build and offline scans** alongside the
required SPT CI gate.

The [script](../.github/ci/qualify-scanners.sh) builds the Rocky 8 base and the
scanners image once from the pull request's files. The image without a command
must scan nothing and exit 20. Then one script for each command runs it without
network access, as the runner's user, with a read-only container and target. It
checks the exit code, `job-report.json` and the results of each case. A change
that lets a command report success without scanning fails this check. It takes a
few minutes and publishes nothing. When a case fails, the script prints the end
of that case's console and log.

**Secrets**, from [`qualify-secrets.sh`](../.github/ci/qualify-secrets.sh).
Gitleaks must be the only secret scanner in the image:

- a clean git checkout gives 0, and both the folder and the history were read;
- a token in an untracked file and a private key that is only in the history
  give 10, with one finding each. The secrets are made at run time. Neither
  value may appear in the console, the log or any report;
- an empty folder, nothing mounted, an unreadable folder, a folder with only
  an empty file, a folder with one unreadable file, and a checkout with a
  missing object each give 20 and a reason.

**OSV Scanner**, from [`qualify-osv-scanner.sh`](../.github/ci/qualify-osv-scanner.sh).
The script makes a small data set with one made-up PyPI advisory for `requests`
before 2.32.0, in the layout that [`fetch-osv-db.sh`](../data-bundles/README.md#the-osv-database) writes, with its
`metadata.json`. No case may look up a host name:

- `requests==2.32.4` gives 0;
- `requests==2.31.0` gives 10 with one high finding, with the data in the
  fetcher's layout and in OSV Scanner's own layout;
- an npm lockfile that the data does not cover, a folder with only a
  `conanfile.txt`, no data mounted, an empty data folder, and nothing mounted
  at `/workspace` each give 20 and a reason, and no tool result.

**Package lists**, from [`qualify-sbom.sh`](../.github/ci/qualify-sbom.sh):

- a `requirements.txt` with `requests==2.31.0` gives 0, and the CycloneDX list
  and the table both name that version;
- an empty folder, and an image name, which cannot be read offline, each give 20
  and a reason. A failed run leaves no list.

**Image scanner**, from [`qualify-image-scanner.sh`](../.github/ci/qualify-image-scanner.sh).
It first fetches the current Grype database and imports it with
`import-grype-db`, as a site does each month:

- a folder with no package lists gives 0;
- a `requirements.txt` with `requests==2.31.0` gives 10, and `requests` is in
  the matches with a fix. The database changes every day, so the check counts
  at least one match, not an exact number;
- the same target with `IMAGE_SCAN_DB_WARN_DAYS=0` still gives 10, with
  `grype_db_freshness` set to `warn` and the gap `DATA_OLD` in the job report;
- an image that `docker save` wrote, with `requests` 2.31.0 in its layer, gives
  10, and the matches come from an image. A cut-off copy of it gives 20 and a
  reason;
- a target that does not exist, `IMAGE_SCAN_DB_MAX_AGE_DAYS=0`, a limit that
  is not a number, and a database folder with no database each give 20 and a
  reason. Grype does not run for the last three.

The clean and findings cases also check `grype_db_built`,
`grype_db_freshness`, `grype_db_schema`, `grype_db_archive_sha256`,
`finding_count`, `fixable_count` and `results.fixable` in `data` of the job report. The
cases that do not scan check the reason, and that the database fields are
absent when no database was read.

To repeat, run `bash .github/ci/qualify-scanners.sh` from the repository root
as a non-root user on a disposable Linux x86-64 Docker host with Git, curl,
Python 3, jq and about 10 GB free. The build and the Grype database need
internet access. It removes its images and files when it ends.

## MCP server qualification

The [MCP server workflow](../.github/workflows/mcp-server-qualification.yml)
runs on manual dispatch, [nightly](#nightly-qualification) and on pull
requests that change the [always-running servers](tasks/mcp-servers.md).
Check **Always-running MCP servers** alongside the required SPT CI gate.
It builds the [search image](../images/search/README.md) and runs the setup. Then it calls every tool that the two
servers offer, with every argument and every choice for one, and compares the answers with what the samples hold. Each
tool also gets a wrong question, which it must refuse. A new tool or argument without a question in
[`every_tool.py`](../tests/containers/every_tool.py) fails the check. Next it searches from six clients at once.
Then it kills the server process, freezes it, and restarts Docker. After
each one a client that stayed open must get the right answer again, and
nothing but Docker may start the server.

To repeat, build with `make search`, then run
`python tests/containers/qualify_mcp_servers.py --image IMAGE` from the
[CI environment](#reproduce-locally) as a user who may use Docker. Add
`--restart-docker "sudo systemctl restart docker"` only on a disposable
host, because it stops every container there.

## Frontend qualification

The [frontend workflow](../.github/workflows/frontend-qualification.yml)
runs on manual dispatch, [nightly](#nightly-qualification) and on relevant
pull requests. Check **Offline frontend build and Chromium** alongside the
required SPT CI gate. The workflow builds the
[build image](images/frontend-node-toolchain.md) and the
[browser image](images/frontend-browser.md), runs the first run of both pages
and saves the images. A receiver with an empty Docker daemon loads the build
image first, checks its configuration, tries it as another user and builds the
[example](tasks/frontend-build.md) offline. The build image must not pass as a
browser. Then the browser image arrives, and Chromium checks the site that was
built before. The build receipt must be the same, and both Chromium and Firefox
must start. It publishes no images or archives.

The sender also takes a [TypeScript and Tailwind app](../examples/react-app/) through both
images: types, lint, unit tests, build, and browser tests in Chromium and Firefox. One of its
tests loads every package that an app can import, so a package without types fails here. The browser tests also sort and
filter a table, compare the bars of a chart, and drag a node of a graph. A small app with the lockfile of SPT 1.0 must
still build. The first app is then built without the Tailwind plugin, and the browser tests must notice.

Last come the [evidence pages](../examples/evidence-app/). Their browser tests know each answer before. They read from what
the browser drew that no line of a graph goes through a foreign box or behind a group, that a comparison of 10,000 lines
marks exactly the planted ones, and that a note keeps its meaning, also with typed text. They click while a graph is laid out, and the same
layout inside the page must fail that check. The pages run under a strict policy, and a server at another address counts
what arrives there: nothing may.

To repeat, select **Actions → Frontend qualification → Run workflow**.
The CI helper needs `RUNNER_TEMP` shared between its `send` and `receive`
steps and a fresh `spt-frontend-receiver` Docker context. For your own
Linux Docker or rootless Podman host, follow the [frontend guide](tasks/frontend-build.md).
Check the actual application and target user separately.

## Lived-in workplace

The [lived-in workplace workflow](../.github/workflows/lived-in.yml) packs the commit as a release and takes its files through
an invented workplace: a virtual machine with its home folder on NFS and SELinux, wrappers around Claude Code and Codex, no internet, and a large,
untidy repository. It types what a new user types, for every image. A step passes if it works, or if SPT says what is wrong
and its advice helps. [Its guide](../tests/lived-in/README.md) says what is there, how to run it and what it can't show.
Everything in the workplace is invented.

## Testing pack

The [Testing pack workflow](../.github/workflows/testing-pack.yml) runs by
request, or when a pull request changes the pack's scripts or guide. It builds
[the pack](tasks/testing-pack.md) from the commit and installs it in a bare
Rocky Linux 8 container that has no network, with the commands of the guide:
check, install Docker, load, test, start the MCP servers, add a package to the
build image, and rebuild three images. The summary of the run lists the sizes.

With `keep`, a run by request keeps the pack for 5 days. The repository is
public, so anyone with a GitHub account can then download it. If the install
fails, the run is red and keeps the pack as `spt-testing-pack-INSTALL-FAILED`:
do not use that one before you know why.

Run the same check on a pack of your own with
`bash .github/ci/qualify-testing-pack.sh FOLDER`, as a user with access to
Docker, on a machine that allows privileged containers.
A pack without the vulnerability data also needs the folder with the fetched data, as a second argument.

### Plan and check a release

Write a short plan before the work starts. A release with only fixes needs no plan, and starts at **Freeze**.

**Plan**

- One sentence says what a user can do when the release is done. One release has one such objective, and stays small.
- One table holds the requirements, and it is the only place that says which new work is in:

  | No. | It must | Asked by | Test, and when it passes | Pull requests | Result |
  |---|---|---|---|---|---|
  | 3.4-1 | Find a word in every file of a project | Issue 12 | Ten words in the sample project: every line that `grep` finds, and no other | | Open |

- The test is written before the code. It fails before the change, or shows today's result. A requirement without a test is
  not ready to be built.
- Work without a requirement does not go in. A pull request names the number that it serves, and the table names the pull
  request. A fault in what is already released needs a test, but no number.
- What does not serve the objective goes to a later release, also a new idea.
- The [version number](architecture/repository.md#version-numbers) fits the change that asks the most of a user.

**Freeze**

- The pull requests of every requirement are merged, or the requirement is moved to a later release in writing.
- The branch has all fixes from `main`, and its last checks are green.
- From now on only fixes go in. After a fix, repeat the checks of the parts that it touches.
- The next release can start now, on [its own branch](architecture/repository.md#which-branch-a-change-goes-to) from
  this commit, and so can the one after it, if the two change different parts. Only one release is tested and published
  at a time. If a test finds something serious, the new ones wait.

**Write it down**

- [The changelog](../CHANGELOG.md) has a short entry for the version.
- The release notes name the new features, the known limitations and what was not tried.
- The migration guide has every change that a user must act on.
- [Future work](../FUTURE_WORK.md) no longer lists what is done.

**Prove it on the frozen commit**

- The test of every requirement passes, and the table has the result.
- All [qualification workflows](#nightly-qualification) are green on the same commit. Start them by hand.
- A new user can install the pack on an empty machine without a network, with only its own guide.
- The move from the last release works, and so does the way back. Compare results and settings before and after.
- Fuzzing runs for a whole night, and a large project for hours.
- Every command, option and exit code in the guides matches the program.
- One reader understands the answers of every server and job, as [the one form](tasks/answers.md) promises.
- [The regression test](../tests/regression/README.md) ran on the frozen commit and was compared with every stored version, not only the last.
  Each difference is a fault to repair, or meant, with the reason or the requirement of the plan behind it. No score got worse.
- Someone looks for wasted work: a command that reads far more than its answer needs, or the same thing again and again.
  Look at what is new, and at what has no read limit yet. What you find gets
  [a limit](../tests/regression/README.md#limits-for-what-an-answer-reads) in the regression test, with `waits_for` until
  it is repaired. A question for the search or the source server needs only a row there. Anything else first needs a part
  that counts. A limit counts reads, not time, so a fast disk does not hide the waste. The release waits only for
  something serious.
- [The lived-in workplace](#lived-in-workplace) passes with the files of this commit, without `FAILED` or `BROKEN`. Every
  fault of this kind that somebody reports becomes a check there.
- Each new requirement has its question in the regression test. What the test calls right changes only with proof that it was wrong.
- What the merged pull requests call "not tested" is tested now, or stands in the [known limitations](../KNOWN_LIMITATIONS.md).

**Build, try and publish**

- [Make the release](#make-a-release). If a merge into `main` made a new commit, run the workflows again on that one first. The commit is the same in the workflow runs, in the contents of the pack and in the draft.
- The draft is the newest one and no rehearsal. Its title, files, checksums and limitations match the pack.
- Run [the regression test](../tests/regression/README.md) once more on the images of the draft, and store the result. The next versions are compared with it.
- [Visit the lived-in workplace](../tests/lived-in/README.md) once more, with the files of the draft.
- Keep `file-jobs-receipt.json` of the pack, to compare the versions of the file jobs with the next release.
- Before a person gets a test to do by hand, someone else follows its steps in order on an empty machine.
- Install the draft and pass that test before you publish it.
- Use a candidate for real work, and check that it does what the objective says. The final version differs from the last candidate only in its version and notes.

**Afterwards**

- The tag points to the tested commit, and the published checksums match.
- Old drafts and rehearsals are deleted.
- Fixes on `main` are merged into the branch of the next version.
- What went wrong has changed this list.

### Make a release

This is the build itself. [Plan and check a release](#plan-and-check-a-release) says what comes before and after it.

1. Write its entry in [the changelog](../CHANGELOG.md) and its notes in `docs/releases/vVERSION.md`, as
   [the standard](contributing/documentation.md#when-a-version-is-released) says, and merge them. In
   [the latest ones](releases/v2.1.2-rc.1.md), the first block of commands checks and unpacks the
   files, because the check below runs it.
2. Run all [qualification workflows](#nightly-qualification) on `main`. They must be green.
3. Run the Testing pack workflow on `main` with `version`, such as `2.1.2-rc.1`. It
   packs without the vulnerability data and makes each archive of the pack a file of its own, below
   GitHub's limit of 2 GiB, with `scripts/release_files.py`, and adds `spt-init.sh`, which people can
   run next to the files in place of the commands of the notes. Then it unpacks and installs those files, as
   the notes say. Last, it makes a draft of the release with the notes, the checksums and
   the contents of the pack.
4. Read the draft on the releases page. Only people who can write to the repository see it.
   **Publish release** makes the tag and shows it to everyone. A version that people downloaded never
   changes: a fix gets the next number.
5. If work for a later version waits on a branch, such as `2.0`, see
   [which branch a change goes to](architecture/repository.md#which-branch-a-change-goes-to).

On another branch the draft is called a rehearsal. Delete it when you are done. As with
`keep`, anyone with a GitHub account can download the files of the run for 5 days.

## Nightly qualification

The ten qualification workflows also run every night on `main`. This catches
changes outside the repository, such as new Rocky packages, base images or
tool downloads, when no pull request touches the workflow paths. The start
times are UTC and spread out, so only one or two jobs normally run at once:

| Workflow | Starts (UTC) |
|---|---|
| [Native qualification](../.github/workflows/native-qualification.yml) | 02:17 |
| [QA qualification](../.github/workflows/qa-qualification.yml) | 02:31 |
| [Chain qualification](../.github/workflows/chain-qualification.yml) | 02:44 |
| [Scanners qualification](../.github/workflows/scanners-qualification.yml) | 02:58 |
| [Reader qualification](../.github/workflows/reader-qualification.yml) | 03:12 |
| [Image qualification](../.github/workflows/image-qualification.yml) | 03:26 |
| [Frontend qualification](../.github/workflows/frontend-qualification.yml) | 03:39 |
| [Research chain qualification](../.github/workflows/research-chain-qualification.yml) | 03:54 |
| [Results site qualification](../.github/workflows/results-site-qualification.yml) | 04:08 |
| [MCP server qualification](../.github/workflows/mcp-server-qualification.yml) | 04:21 |

The [lived-in workplace](#lived-in-workplace) runs every night too, at 04:36.

The nightly image run covers **Offline parents and file jobs**. A failed QA or chain run keeps its evidence
as on pull requests.

GitHub limits scheduled runs:

- They run only on the default branch, with its workflow files and code.
  A changed schedule on another branch has no effect until it merges.
- In a public repository, GitHub disables scheduled workflows after 60 days
  without repository activity. Re-enable each one with **Actions → (workflow)
  → Enable workflow**, or `gh workflow enable <file>`.
- A scheduled run can start late when GitHub Actions is busy, and GitHub
  may skip it under heavy load. A missing night is not a failure: run the
  workflow by hand if needed.
- GitHub notifies only the person who last changed a workflow's `cron`
  line about its scheduled runs. Editing that line moves the notices to
  the editor. Everyone else should check **Actions**.

To see nightly results and timings:

- In **Actions**, select a workflow and filter its runs with `event:schedule`.
  Each run shows its total time and the time of each job.
- `gh run list --workflow native-qualification.yml --event schedule` lists
  recent nightly runs with their status and elapsed time.
- `gh run view <run-id>` shows each job's result and duration.

## Reproduce locally

Before each push, commit and run:

```bash
make check
```

It takes about two minutes and finds most of what would otherwise turn a check red after 5 to 20. It runs the source analysis, the checks of the documentation, hidden text, file job versions and [places](#one-place-for-each-fact), and as many tests as fit, first those that name a file you changed. At the end it lists the test files that it left to GitHub, and the checks that it never runs, so a pass here is not a full pass. It needs Linux x86-64, CPython 3.12 with venv support and the tools named below. The first run also downloads the pinned packages into `~/.cache/spt-checks`, or `/var/cache/spt-checks` for root. `python3.12 .github/ci/before_push.py --minutes 5` gives the tests more time.

The rest of this section runs each check by itself.

Use a full clone and run the following from its root on Linux x86-64. The scripts use Bash, Git, curl, GNU tar with gzip and xz support, and sha256sum. They download pinned command-line tools, keep them in `~/.cache/spt-checks` and verify each one at every use. The first two commands need Python 3.11 or newer, and the third needs none.

The first command checks [the Python and shell code](#python-and-shell-code) and takes about ten seconds, so it also suits the time while you work.
`analyze` does the same and then checks the workflows and Dockerfiles.

```bash
bash .github/ci/check.sh code
bash .github/ci/check.sh analyze
bash .github/ci/check.sh secrets
```

The hidden-text check needs Python 3 and no downloads. Check the tracked files, then your branch's commit messages:

```bash
python3 scripts/check_agent_text.py
python3 scripts/check_agent_text.py --commits origin/main..HEAD
```

For the contract checks use Linux, CPython 3.12 with venv support, Bash, jq, GNU Make, cmp and flock. The [smoke job regressions](../tests/containers/functional-smoke/README.md) run the shipped reporting commands with temporary files. The frontend cache fixtures use stand-ins for Docker and Podman and never fetch packages or build images. Put the disposable environment outside the repository. Use pip 23.0.1 or newer in it. With glibc 2.34 or newer, pip 22.3.1 picks a `cryptography` wheel whose hash is not pinned and stops.

```bash
venv=$(mktemp -d)
python3.12 -m venv "$venv"
"$venv/bin/python" -m pip install --require-hashes --only-binary=:all: -r .github/ci/requirements.txt
"$venv/bin/python" -m pip check
"$venv/bin/python" .github/ci/run_tests.py
```

[run_tests.py](../.github/ci/run_tests.py) gives each test file a process of its own, and runs as many at once as the machine has
CPUs. `--part 1/3` takes a third of the files, as the workflow does. The files are divided by their size, so a new one needs no
entry anywhere. A test must not depend on another file having run, or on a fixed port or name in `/tmp`.

To investigate a failure, rerun the affected command privately. The hosted workflow withholds raw Gitleaks and zizmor output. Keep sensitive details out of PR comments, logs and artifacts.

## One place for each fact

Every table, file, command and address in which SPT keeps or answers something is in [places.toml](../.github/ci/places.toml), with the
fact it holds and who reads it. [check_places.py](../.github/ci/check_places.py) reads the programs and compares them with that list. It
takes five seconds and needs Python 3.12:

```bash
python3.12 .github/ci/check_places.py
```

It is there because two places for one fact sooner or later say different things. If it names something new:

1. Look in the list for the fact. If it has a place, read it from there and add nothing.
2. If your file or command belongs to a place that is there, add its name to that place. A program that starts to read a file of
   another one is added in the same way, so the list also says who reads what.
3. If it is a new fact, add a place. If it takes over from an old place, remove the old one in the same release.

| A place is | The check asks for |
|---|---|
| `truth`, the one place of a fact | Who reads it, and that no other truth has the same fact |
| `copy` | Which place it is a copy of, and how it is made again |
| `door`, another way to ask | Which place it reads |
| `work`, only for the time of a job | Nothing more |
| `theirs`, of another program or your project | Nothing more |

A name that no program has any more fails too, so the list stays as short as SPT is.

What it can't see:

- a file without an ending, with one that it doesn't know, or named in the middle of a longer text;
- a log and a Markdown page, which it leaves out because people read them, not programs;
- a name that the code puts together from parts it gets elsewhere;
- a new field in an answer, a new line in the menu, or a new option with a name other than `--status`, `--list`, `--history` and the like;
- a tool or an address that is made in another way than the servers of today make theirs;
- a Python program without `if __name__ == "__main__"`, and an address that begins like a system folder, such as `/run/`;
- whether what the list says is true. The review looks at that.

## Python and shell code

[check_code.py](../.github/ci/check_code.py) runs four tools at the same time. They look for mistakes, not for style:

| Tool | What it finds | Its rules |
|---|---|---|
| Ruff | Names that do not exist, code that does something else than it looks like, dropped errors, what blocks a server | [ruff.toml](../ruff.toml) |
| ty | A call with a missing or unknown argument, a method that does not exist, a name that only one branch sets, a missing `return` | [ty.toml](../ty.toml) |
| Pyrefly | A wrong number of names in an assignment, such as `one, two = three_things` | One rule, in the script |
| ShellCheck | Everything from the level "warning" up | In the script |

What the tools found when they were added is in [known-findings.txt](../.github/ci/known-findings.txt). It does not fail, and most of
it is no mistake. A new finding fails:

- If it is a mistake, repair it.
- If it is none, say so at its line, with the rule and the reason. The check prints the form for each tool.
- Do not add it to the list. A finding that is gone leaves the list when you run the check and nothing is new.
  Commit that with your change.
- If you rename a file, change its name in the list too.

If a tool does not find a mistake that is planted for it, the check fails too, with exit status 2.

The type checkers were chosen by a trial. We planted 302 mistakes of eight kinds in SPT's own code and counted how many each tool found,
and how much it says about the code as it is. A check that often reports good code is one that people stop reading.

| Tools | Planted mistakes found | Findings in the code as it was |
|---|---|---|
| Ruff, ty and one rule of Pyrefly, as set here | 259 | 147 |
| Ruff and ty, as set here | 236 | 147 |
| Pyrefly with its rules for these mistakes | 262 | 306 |
| Pyright with its rules for these mistakes | 258 | 313 |
| mypy with its own rules | 81 | 476 |
| Ruff with all its rules for bugs | 49 | not counted |

The rule of Pyrefly found all 23 wrong numbers of names, of which Ruff and ty found none, and says nothing about the code as it was. All of them miss
most functions that forget to return a value.

These were tried too, and are left out because they found no mistake that the others miss: Pylint, Vulture, Bandit, PMD for the Java
code, and more warnings of GCC with its analyzer for the C code. CodeQL checks the Python, Java and C code separately.

## Versions of the file job components

A machine that has the file jobs refuses an update that brings other files under the same version, with `VERSION_CONFLICT`. So a
change to a file of a component needs a higher `version` in [`catalog/file-jobs.json`](../catalog/file-jobs.json), once for each
pull request. The check compares the commit with the branch that it goes into and with `main`, like two deliveries that are
installed one after the other. It names each component and file. With your work committed, run it yourself:

```bash
python3 .github/ci/check_component_versions.py origin/main
```

For a pull request into another branch, name that branch too. `requires` in the catalog names exact versions, so a new version of
`job-output` or `reporting` needs new versions of the components that use it. `reporting` carries the checksum of
`requirements/py312/core-python.lock`, so each update of that lock changes it. Change the numbers in `tests/test_file_delivery.py` too,
and in [file jobs](tasks/file-jobs.md), [the reporting component](tasks/reporting-component.md) and `MIGRATING-2.0.md`. No test finds an
old number in every line of those pages.

## Maintaining the checks

- [Evidence export tests](../tests/test_evidence_export.py) cover the [draft snapshot contract](contributing/evidence-export.md). Recompute the inventory when testing a semantic error so a stale checksum cannot mask it.
- The [job report examples](../tests/test_schema_validator_example.py) exercise the report checker, including the zero-file case.
- The [entrypoint test](../tests/test_entrypoint.py) exercises Bash directly. Keep command arguments intact, startup diagnostics on stderr and the child's exit status visible. See the [runtime conventions](contributing/image-runtime.md).
- The [search image tests](../tests/test_search_image.py) run the wheel check of its recipe against changed, missing and extra files. The [wheel tests](../tests/test_fetch_wheelhouse.py) run the fetch with a stand-in for pip. [Image qualification](#image-qualification) does the actual offline install.
- Review action upgrades against the upstream release and pin the complete commit ID. Keep persisted checkout credentials disabled. Run untrusted changes on hosted runners with the `pull_request` event.
- The [retired image check](../tests/test_retired_images.py) fails when a tracked file names a removed image as something to build or run. When you retire an image, add its name to that test.
- For an analyzer update, check the release digest and archive member in [check.sh](../.github/ci/check.sh). Verify the tool version, controls and failure exit status on Linux. A new version of Ruff, ty, Pyrefly or ShellCheck can find more in code that did not change. Judge each such finding like a new one. Pin Python wheels for the same target in [requirements.txt](../.github/ci/requirements.txt).
- The [Gitleaks policy](../.github/ci/gitleaks.toml) extends the default rules. Its narrow exception identifies one synthetic control by rule, path and exact contents. Recheck the negative control if the sample or scanner changes. File-wide exceptions would mask unrelated matches.
- The normalizer runner checks expected fields and SARIF counts for each fixture. The contract check requires all four original fixtures and one pass per fixture directory. The report check exercises all three statuses and rejects an empty job ID.
- The nightly contract requires one daily `cron` under `schedule:` in each qualification workflow, with its own start time, at least 10 minutes from the others, with a minute other than 0, and a matching row in the [nightly table](#nightly-qualification). Change both together.
- When adding variants or changing the image declaration format, update the inventory contract and check both missing and extra names. The current check reads the single `IMAGES :=` line without evaluating the Makefile.
