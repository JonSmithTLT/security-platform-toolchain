# Pull request checks

[SPT CI](../.github/workflows/ci.yml) runs on pull requests, pushes to `main`, merge groups and manual dispatches. The proposed merge is checked on a GitHub-hosted Ubuntu runner. The jobs have read-only access to the repository. They do not use registry credentials, build images, publish artifacts or contact a running SPT service.

| Check | What makes it fail |
|---|---|
| Gitleaks | A match in the history reachable from the checked-out commit or in the working tree, a shallow checkout, a scanner failure, or a control that fails to detect a second synthetic match. |
| Source analysis | Invalid Actions workflows, medium or higher findings from offline zizmor, a Bash parse error, ShellCheck or Hadolint errors, or selected Ruff correctness checks. ShellCheck warnings and Ruff defaults also apply to the CI scripts. |
| Hidden text | A bidi control, a zero-width, invisible or tag character, or a control character other than tab, LF or a line-ending CR in a tracked file or file name, in a commit message of the pull request (or, on a push, of the pushed commits), or in the pull request title and description as they were when the run started. In messages and PR text, U+200B directly after `@` is allowed. Also a tracked file that is not UTF-8, unless its `text` attribute is unset. Every step runs, so one run reports every problem. See [hidden text](architecture/repository.md#hidden-text). |
| Repository contracts | A proposed dependency change fails [dependency review](dependencies.md#how-the-ci-comparison-works), the image list and Dockerfiles disagree, a JSON Schema is invalid, a frontend lockfile disagrees with its manifest, or a report or normalizer fixture fails. Runs the tests under `tests/` when that directory is present. |
| SPT CI gate | Any of the four jobs failed, was skipped or was cancelled. Use this stable check name when configuring a branch rule after a successful trial. |

This workflow checks source and small fixtures. A green gate makes no claim about image builds, offline transfer, registry access, or application compatibility. Repository-managed CodeQL and Dependabot run independently.

## Reader qualification

The separate [Reader qualification workflow](../.github/workflows/reader-qualification.yml)
runs on manual dispatch, [nightly](#nightly-qualification) and on pull
requests matching its reader, profile, transfer, guide and test paths.
Review **Linux Docker reader** alongside the required SPT CI gate
when it runs.

The [script](../.github/ci/qualify-reader.sh) checks pinned inputs, builds
with networking disabled for build steps and packs a [reader component](tasks/reader-component.md).
A second Docker daemon starts with an empty image store. The receiver
verifies the launcher and catalog, installs from parts, sets the media
aside and checks the loaded image configuration, build fingerprint,
versions and runtime identity. It tests private mounts under two different
users and imports a locally compiled example with networking disabled.
There is no Ghidra Server in this job. So the research tools run on a
[local project](tasks/ghidra-local.md#read-a-local-project-with-an-agent)
made from that example, and their answers are compared with `nm`,
`objdump` and the verbose export.
The job publishes no images or artifacts.

On a disposable Linux x86-64 Docker host with CPython 3.11 and 3.12, pip, jq,
a C compiler with binutils and internet access, run `bash .github/ci/qualify-reader.sh`
as a non-root user. This one-daemon variant rechecks the existing image
and leaves local images on the builder. Use the hosted workflow to prove
a fresh load. Server compatibility and site-specific UID mappings require
[separate acceptance](contributing/ghidra-reader.md#acceptance-before-switching).

## Native qualification

The separate [Native qualification workflow](../.github/workflows/native-qualification.yml)
runs by request, [nightly](#nightly-qualification) or when a pull request
changes the Rocky 8 recipe, build context exclusions, example, command,
report contracts, task guide or qualification checks. Review **Rocky 8
build and offline tests** alongside the required SPT CI gate when it runs.

The Linux runner builds the opt-in image with network access, saves it,
removes its temporary tag and loads the archive into the same Docker engine.
It checks the image ID before running the [native CI example](tasks/native-ci.md)
without network access inside Rocky 8. It then checks [build mode](tasks/native-build.md)
with two other user IDs, and builds the example project image, which needs the network.
Last, it [rebuilds both without network access](tasks/offline-image-maintenance.md#what-is-tested)
from a local repository that holds the image's packages.
This tests the archive round trip on one host. Qualify the receiving engine, actual project presets and mounts
separately. No image or archive is published.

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
SPT CI gate. A disposable Docker runner builds the base, the
[Rocky 8 tools base](../images/tools-base/README.md) and the Python runtime,
saves and reloads them on that runner and verifies their IDs. It
then runs the [file jobs](tasks/file-jobs.md) inside the Python runtime,
with networking disabled and a read-only copy of the job files:
[conversion](tasks/file-conversion.md), [evaluation](tasks/file-evaluation.md),
[path comparison](tasks/file-diff.md) between two commits and in a worktree,
[document export, index and query](tasks/file-documents.md),
[report checks](tasks/file-validation.md) on a valid and an invalid report,
[name lookup](tasks/file-candidates.md) and [file inventory](tasks/file-inventory.md).
Each has a passing case and a case that must fail. The image's own report
and manifest commands are checked the same way. The report
command of both base images must also refuse an invalid report.

To repeat, run `bash .github/ci/qualify-images.sh` as a non-root user from
the repository root on a disposable Linux x86-64 Docker host with Bash,
CPython 3.12, Git, pip and internet access for the build. The script
downloads only the approved core wheels, leaves local build images and
prints the temporary directory containing reports. It publishes nothing. This covers the
parents and a same-engine round trip. Qualify the actual transfer and
receiving user separately.

Also check **Offline Python parent and file jobs** on applicable pull requests.
The [staged build](../.github/ci/qualify-python.sh) prepares the wheels and the
[Rocky 8 tools base](../images/tools-base/README.md) on a connected host, exercises a wheel transfer through `spt init`, rejects
an incorrect image ID, then uses local images and disables networking for
build steps and job containers. Verification reads the full image IDs from
the immediate build receipt and checks real results and invalid cases.
The workflow keeps the existing carrier comparison. The new job covers
the core profile. The optional research and RAG libraries need separate
[offline installation checks](tasks/wheel-components.md). The symbolic
image remains unqualified.

Run `bash .github/ci/qualify-python.sh` on a disposable Ubuntu Linux
x86-64 Docker host as a non-root user with the default BuildKit builder,
Buildx, Bash, Make, Git, jq, CPython 3.12, venv, pip and sender internet
access. It leaves local images and a private temporary evidence directory.
For an actual disconnected builder, transfer the input image and
follow the [offline procedure](tasks/offline-python-runtime.md).

## Secrets qualification

The [secrets workflow](../.github/workflows/secrets-qualification.yml) runs on
manual dispatch, [nightly](#nightly-qualification) and on pull requests that
change the [secrets image](../images/secrets/README.md), its
[base](../images/tools-base/README.md), the
shared scripts or the schemas. Check **Secrets image build and offline scans**
alongside the required SPT CI gate.

The [script](../.github/ci/qualify-secrets.sh) builds the Rocky 8 base and secrets
images from the pull request's files and checks that gitleaks is installed
and TruffleHog is not. It then runs the image without network
access, as the runner's user, with a read-only container and target, and
checks the exit code and `job-report.json` of each case:

- a clean git checkout gives 0, and both the folder and the history were read;
- a token in an untracked file and a private key that is only in the history
  give 10, with one finding each. The secrets are made at run time. Neither
  value may appear in the console, the log or any report;
- an empty folder, nothing mounted, an unreadable folder, a folder with only
  an empty file, a folder with one unreadable file, and a checkout with a
  missing object each give 20 and a reason.

So a change that lets the image report success without scanning fails this
check. It takes a few minutes and publishes nothing. When a case fails, the
script prints the end of that case's console, log and raw report.

To repeat, run `bash .github/ci/qualify-secrets.sh` from the repository root
as a non-root user on a disposable Linux x86-64 Docker host with Git, jq and
internet access for the build. It removes its images and files when it ends.

## MCP server qualification

The [MCP server workflow](../.github/workflows/mcp-server-qualification.yml)
runs on manual dispatch, [nightly](#nightly-qualification) and on pull
requests that change the [always-running servers](tasks/mcp-servers.md).
Check **Always-running MCP servers** alongside the required SPT CI gate.
It builds the [search image](../images/search/README.md), runs the setup, and searches from six clients at once.
Then it kills the server process, freezes it, and restarts Docker. After
each one a client that stayed open must get the right answer again, and
nothing but Docker may start the server.

To repeat, build with `make search`, then run
`python scripts/qualify_mcp_servers.py --image IMAGE` from the
[CI environment](#reproduce-locally) as a user who may use Docker. Add
`--restart-docker "sudo systemctl restart docker"` only on a disposable
host, because it stops every container there.

## Scanner qualification

Two workflows check the two dependency scanner images in the same way as the
secrets image. They run on manual dispatch, [nightly](#nightly-qualification)
and on pull requests that change their image, its base, the shared
scripts or the schemas. Check their jobs alongside the required SPT CI gate.
Each script builds the base image and the scanner image from the pull
request's files, then runs the image without network access, as the runner's
user, with a read-only container and target. It checks the exit code,
`job-report.json` and the tool result of each case.

**Image scanner build and offline scans**, from the
[image scanner workflow](../.github/workflows/image-scanner-qualification.yml)
and [script](../.github/ci/qualify-image-scanner.sh). The build downloads the
current Grype database into the [image](../images/image-scanner/README.md),
so it needs internet access:

- a folder with no package lists gives 0;
- a `requirements.txt` with `requests==2.31.0` gives 10, and `requests` is in
  the matches with a fix. The database changes every day, so the check counts
  at least one match, not an exact number;
- the same target with `IMAGE_SCAN_DB_WARN_DAYS=0` still gives 10, with
  `grype_db_freshness` set to `warn` and a `warning` in the job report;
- a target that does not exist, `IMAGE_SCAN_DB_MAX_AGE_DAYS=0`, a limit that
  is not a number, and a database folder with no database each give 20 and a
  reason. Grype does not run for the last three.

The clean and findings cases also check `grype_db_built`,
`grype_db_freshness`, `grype_db_schema`, `grype_db_archive_sha256`,
`finding_count`, `fixable_count` and `results.fixable` in the job report. The
cases that do not scan check the reason, and that the database fields are
absent when no database was read.

**OSV scanner build and offline scans**, from the
[OSV scanner workflow](../.github/workflows/osv-scanner-qualification.yml)
and [script](../.github/ci/qualify-osv-scanner.sh). The
[image](../images/osv-scanner/README.md) needs OSV data mounted. The script
makes a small data set with one made-up PyPI advisory for `requests` before
2.32.0, in the layout that the data bundle fetcher writes, with its
`metadata.json`:

- `requests==2.32.4` gives 0;
- `requests==2.31.0` gives 10 with one high finding, with the data in the
  fetcher's layout and in OSV Scanner's own layout;
- an npm lockfile that the data does not cover, a folder with only a
  `conanfile.txt`, no data mounted, an empty data folder, and nothing mounted
  at `/workspace` each give 20 and a reason, and no tool result.

No case may look up a host name. Both checks publish nothing. When a case
fails, the script prints the end of that case's console and log.

To repeat, run `bash .github/ci/qualify-image-scanner.sh` or
`bash .github/ci/qualify-osv-scanner.sh` from the repository root as a
non-root user on a disposable Linux x86-64 Docker host with jq and internet
access for the build. They remove their images and files when they end.

## Frontend qualification

The [frontend workflow](../.github/workflows/frontend-qualification.yml)
runs on manual dispatch, [nightly](#nightly-qualification) and on relevant
pull requests. Check **Offline frontend build and Chromium** alongside the
required SPT CI gate. The workflow prepares two [component deliveries](tasks/frontend-components.md).
The receiver uses an empty Docker daemon. It installs the build component,
checks the image configuration, rejects the wrong user and builds the
[example](tasks/frontend-build.md) offline. It discards the original build
media before requesting the browser. It rejects an incorrect catalog digest
and a damaged part, then adds the browser and checks the saved UI.
Rolling back makes the add-on inactive. The check separately removes the
test image, rejects a substitute without Chromium, reselects the add-on and
reloads the original image. The build receipt, browser ID, executable digest
and results must match. Timings and engine size estimates can vary.
It publishes no images or archives.

To repeat, select **Actions → Frontend qualification → Run workflow**.
The CI helper needs `RUNNER_TEMP` shared between its `send` and `receive`
steps and a fresh `spt-frontend-receiver` Docker context. For your own
Linux Docker or rootless Podman host, follow the [component guide](tasks/frontend-components.md)
or the [standalone archive guide](tasks/frontend-build.md).
Check the actual application and target user separately.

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
| [Secrets qualification](../.github/workflows/secrets-qualification.yml) | 02:58 |
| [Reader qualification](../.github/workflows/reader-qualification.yml) | 03:12 |
| [Image qualification](../.github/workflows/image-qualification.yml) | 03:26 |
| [Frontend qualification](../.github/workflows/frontend-qualification.yml) | 03:39 |
| [Image scanner qualification](../.github/workflows/image-scanner-qualification.yml) | 03:53 |
| [OSV scanner qualification](../.github/workflows/osv-scanner-qualification.yml) | 04:07 |
| [MCP server qualification](../.github/workflows/mcp-server-qualification.yml) | 04:21 |

The nightly image run covers **Offline Python parent and file jobs** and
**Offline parents and file jobs**. A failed QA or chain run keeps its evidence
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

Use a full clone and run the following from its root on Linux x86-64. The scripts use Bash, Git, curl, GNU tar with gzip and xz support, and sha256sum. They download pinned command-line tools into a temporary directory and verify each archive before use. The first two commands work independently of Python.

```bash
bash .github/ci/check.sh secrets
bash .github/ci/check.sh analyze
```

The hidden-text check needs Python 3 and no downloads. Check the tracked files, then your branch's commit messages:

```bash
python3 scripts/check_agent_text.py
python3 scripts/check_agent_text.py --commits origin/main..HEAD
```

For the contract checks use Linux, CPython 3.12 with venv support, Bash, jq, GNU Make, cmp and flock. The [smoke job regressions](../examples/functional-smoke/README.md) run the shipped reporting commands with temporary files. The frontend cache fixtures use stand-ins for Docker and Podman and never fetch packages or build images. Put the disposable environment outside the repository. Use pip 23.0.1 or newer in it. With glibc 2.34 or newer, pip 22.3.1 picks a `cryptography` wheel whose hash is not pinned and stops.

```bash
venv=$(mktemp -d)
python3.12 -m venv "$venv"
"$venv/bin/python" -m pip install --require-hashes --only-binary=:all: -r .github/ci/requirements.txt
"$venv/bin/python" -m pip check
tests=(.github/ci/test_contracts.py)
if [[ -d tests ]]; then tests+=(tests); fi
"$venv/bin/python" -m pytest -q "${tests[@]}"
```

To investigate a failure, rerun the affected command privately. The hosted workflow withholds raw Gitleaks and zizmor output. Keep sensitive details out of PR comments, logs and artifacts.

## Maintaining the checks

- [Evidence export tests](../tests/test_evidence_export.py) cover the [draft snapshot contract](contributing/evidence-export.md). Recompute the inventory when testing a semantic error so a stale checksum cannot mask it.
- [Task catalog checks](../tests/test_task_catalog.py) validate explicit definitions, a sample definition and generated coverage. [Job report examples](../tests/test_schema_validator_example.py) exercise the source validator, including the zero-file case. Follow the [task guide for contributors](architecture/repository.md#add-one-offline-batch-task) for new commands.
- The [entrypoint test](../tests/test_entrypoint.py) exercises Bash directly. Keep command arguments intact, startup diagnostics on stderr and the child's exit status visible. See the [runtime conventions](contributing/image-runtime.md).
- Review [Ghidra version inputs](contributing/version-inputs.md) together. The static check compares the reviewed version record with the Make, Compose and Dockerfile defaults, including the archive URL template and Java major.
- The [Python runtime contract](../tests/test_python_runtime.py) checks that the wheelhouse, the connected runtime and the offline parent are for CPython 3.12. It reads the current Dockerfile, Makefile and script syntax without running them. The [wheelhouse tests](../tests/test_fetch_wheelhouse.py) run the fetch and the smoke with stand-ins for pip and Docker. Keep the declarations and the checks together when migrating Python. Verify the rebuilt runtime on Linux and run `make python-wheelhouse-smoke` for the actual offline install.
- Review action upgrades against the upstream release and pin the complete commit ID. Keep persisted checkout credentials disabled. Run untrusted changes on hosted runners with the `pull_request` event.
- The [retired image check](../tests/test_retired_images.py) fails when a tracked file names a removed image as something to build or run. When you retire an image, add its name to that test.
- For an analyzer update, check the release digest and archive member in [check.sh](../.github/ci/check.sh). Verify the tool version, controls and failure exit status on Linux. Pin Python wheels for the same target in [requirements.txt](../.github/ci/requirements.txt).
- The [Gitleaks policy](../.github/ci/gitleaks.toml) extends the default rules. Its narrow exception identifies one synthetic control by rule, path and exact contents. Recheck the negative control if the sample or scanner changes. File-wide exceptions would mask unrelated matches.
- The normalizer runner checks expected fields and SARIF counts for each fixture. The contract check requires all four original fixtures and one pass per fixture directory. The report check exercises all three statuses and rejects an empty job ID.
- The nightly contract requires one daily `cron` under `schedule:` in each qualification workflow, with its own start time, at least 10 minutes from the others, with a minute other than 0, and a matching row in the [nightly table](#nightly-qualification). Change both together.
- When adding variants or changing the image declaration format, update the inventory contract and check both missing and extra names. The current check reads the single `IMAGES :=` line without evaluating the Makefile.
