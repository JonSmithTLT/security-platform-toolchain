# Build and test a C/C++ project inside Rocky Linux 8

Use this opt-in image for a clean Ninja build and CTest run from project
presets. Run from Bash on Linux x86-64 as the receiving user. The
[existing C/C++ image](../../images/c-cpp-analysis/README.md) keeps its
Ubuntu source checks. This separate [recipe](../../images/c-cpp-analysis/Dockerfile.rocky8)
leaves the default bundle and Make targets unchanged.

## Start with a delivery

Use a local rootless Podman engine or a standard local Docker daemon
without UID remapping. The transfer checks use Python 3.11 on the host.
The image includes its own Python, GCC, G++, CMake, Ninja, AddressSanitizer
and UndefinedBehaviorSanitizer. No host compiler is required.

Work in the directory supplied by the [sender](#build-and-transfer).
Check the digest of `SHA256SUMS` through a trusted channel first.

```bash
set -euo pipefail
engine=podman  # or docker
sha256sum --check SHA256SUMS
"$engine" load -i native.tar
image=$(cat image.txt)
expected=$(cat image-id.txt)
actual=$("$engine" image inspect --format '{{.Id}}' "$image")
test "${actual#sha256:}" = "${expected#sha256:}"

mode=mapped
identity=(--userns=keep-id:uid=1001,gid=1001)
if [[ "$engine" == docker ]]; then
    mode=host
    identity=(--user "$(id -u):$(id -g)")
fi
work=$(mktemp -d)
python3.11 scripts/check_runtime_mounts.py --engine "$engine" --mode "$mode" --parent "$work" "$image"
python3.11 scripts/qualify_native.py --engine "$engine" --output "$work/checks" "$image"
```

Expect thirteen cases to pass with a read-only source directory (mode 0555).
Two cases compile both C and C++ and execute
the arithmetic and instrumentation checks. The second case also checks
that both GCC sanitizer libraries are loaded into the running program.
The other cases require a failed assertion, no registered tests, an
unknown preset and a wrong expected test count to return nonzero.
Inspect the per-case evidence in `$work/checks`. See the
[example](../../examples/native-ci/) and [qualification script](../../scripts/qualify_native.py).

## Run one job

In the same shell, stage a dedicated copy. The `:Z` flags can relabel their
directories on SELinux systems. Never use them on a shared project tree.
Set `JOB_ID` to a new non-sensitive identifier on every run.

```bash
cp -R examples/native-ci "$work/source"
run=("$engine" run --rm --pull=never --network=none --read-only
     "${identity[@]}" --cap-drop=ALL --security-opt=no-new-privileges
     --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m)
out=$(mktemp -d "$work/report.XXXXXXXX")
"${run[@]}" -v "$work/source:/workspace:ro,Z" -v "$out:/artifacts:rw,Z" \
    -e "JOB_ID=native-${out##*/}" "$image" sanitized --expect-tests 2
cat "$out/results/native-ci/tool-result.json"
```

Expect exit 0, `status=success`, `stage=test`, two passed tests, no failed
or skipped tests and `ASan=1 UBSan=1` in the JUnit output. Repeat with
`debug` and a new output directory for the ordinary build. It must show
`ASan=0 UBSan=0`. Use `failing` with a fresh output for the negative
control. It must fail the arithmetic check and preserve the test report.

## Use your own presets

Mount a clean, trusted project with `CMakeLists.txt`, `CMakePresets.json`
and all offline inputs. Configure, build and test steps execute project code.
The runner copies the tree to executable scratch, omits `.git` and rejects
prior CMake caches, CTest registrations and Ninja build files. Only the
temporary copy's directories are made writable by the builder. Use
project-relative paths and keep the Ninja binary directory under the copied
tree, for example `${sourceDir}/build/${presetName}`. The build uses two
parallel jobs. Increase scratch space for the source copy plus the build,
or substitute a dedicated writable executable scratch mount at `/tmp`.
The build tree is discarded. Only the reports survive.

For a project with different configure, build and test preset names,
substitute the actual names and expected executed test count below.
Both secondary presets should reference the same configure preset.
Stage a separate clean copy at `$work/project` before running.

```bash
out=$(mktemp -d "$work/report.XXXXXXXX")
"${run[@]}" -v "$work/project:/workspace:ro,Z" -v "$out:/artifacts:rw,Z" \
    -e "JOB_ID=native-${out##*/}" "$image" linux-debug \
    --build-preset compile-debug --test-preset check-debug --expect-tests 12
```

The build and test names default to the configure name. Without
`--expect-tests`, at least one test must execute. With it, the exact
positive count must execute. Skips are reported separately.
`--revision` records the caller's source revision as `declared_revision`.
Verify it against the staged sources before relying on it.

## Read the evidence and recover

- Require exit 0, a matching [job report](../../schemas/job-report.schema.json)
  and a complete `manifest.json`. The [runner](../../commands/native_ci.py)
  also prints the job report as JSON. Check the preset, OS, job ID, stage,
  exit code and test counts. The test results live in
  `results/native-ci/tool-result.json` under `tests` and `cases`.
  The `findings` array is unused for build jobs.
- A command failure or failed test produces `failure`. Incomplete evidence,
  including absent or invalid JUnit data, an empty run or a count mismatch,
  produces `error`. Both exit nonzero. Start with `logs/native-ci.log`
  and `results/native-ci/raw/ctest.xml` when available. Check that the
  project registers tests for the requested configuration.
- Invalid arguments or a missing job ID exit 2. A root launch, unreadable
  mount or nonempty output directory requires correcting the launch.
  Preflight and output errors can leave no complete report. Check
  [Linux file access](linux-container-access.md) and try a fresh output
  directory, mounted at `/artifacts` unless `ARTIFACTS_DIR` is set.
- The example qualifies this image and fixture only. Check the target
  project's real presets, dependencies, filesystem and expected tests
  before switching CI. Running the binaries outside the builder is outside
  the scope of this check.

## Build and transfer

Use a connected Linux x86-64 builder and a clean source snapshot.
The base digest is pinned. Rocky package repositories can change.
Compare the installed versions in `results/native-ci/raw/native-rpms.txt`
between builds and retain the exact tested image ID and archive.

On the measured Rocky Linux 8.10 builder, rootless Podman 4.9 committed layers
through `fuse-overlayfs` and briefly held about four copies of the largest layer.
The measured peak was 4.0 GB with the base image already present. Keep at
least 5.5 GB free for Podman's storage and `TMPDIR` together. If
`~/.local/share/containers` sits on a small `/home`, pass `--root` and
`--runroot`, and set `TMPDIR`, to a larger filesystem. On that builder, a
`storage.conf` named by `CONTAINERS_STORAGE_CONF` did not move rootless
Podman's store through `graphroot` alone: set `rootless_storage_path` too, and
check the result with `podman info --format '{{.Store.GraphRoot}}'`.

```bash
set -euo pipefail
engine=podman  # or docker
image="localhost/spt-native-ci:rocky8-$(date -u +%Y%m%dT%H%M%SZ)"
"$engine" build --file images/c-cpp-analysis/Dockerfile.rocky8 --tag "$image" .
delivery=$(mktemp -d)
mkdir -p "$delivery"/{scripts,examples,docs/tasks}
cp scripts/{qualify_native,check_runtime_mounts}.py "$delivery/scripts/"
cp -R examples/native-ci "$delivery/examples/"
cp docs/tasks/{native-ci,linux-container-access}.md "$delivery/docs/tasks/"
cd "$delivery"
printf '%s\n' "$image" > image.txt
"$engine" image inspect --format '{{.Id}}' "$image" > image-id.txt
"$engine" save -o native.tar "$image"
sha256sum native.tar image*.txt examples/native-ci/* scripts/*.py docs/tasks/*.md > SHA256SUMS
sha256sum SHA256SUMS
pwd
```

Transfer this directory and send the digest independently. Source links in
these guides refer to the matching repository snapshot. Keep the previous
verified archive and tag to roll back. Run the receiving checks after
each change to the image or project presets.

## Phase 12 P6 additions: analysis, coverage and fixture packaging

The Rocky Linux 8.10 Native image (`images/c-cpp-analysis/Dockerfile.rocky8`)
adds opt-in workflows replacing the legacy Ubuntu `c-cpp-analysis` (`22`),
`coverage-tools` (`23`), and `harness-builder` (`24`) roles while keeping all
legacy recipes intact until retirement approval:

| Legacy image | Rocky 8 Native command | Outputs under `results/native-ci/` |
|---|---|---|
| `c-cpp-analysis` (22) | `<preset> --with-analysis` or `analyze-source [--allow-missing-compile-commands]` | `raw/cppcheck.xml`, `raw/clang-tidy.txt`, `raw/analysis-summary.json`, normalized `cppcheck` findings in `tool-result.json` (`clang-tidy` diagnostics are counted in `analysis-summary.json`) |
| `coverage-tools` (23) | `<preset> --with-coverage` or `collect-coverage [--coverage-root SUBDIR]` | `raw/coverage.json`, `raw/coverage.info` (LCOV) |
| `harness-builder` (24) | `package-fixture --template NAME [--name BIN] [--from-workspace] [--smoke]` | `normalized/harness-manifest.json`, `raw/harness-package.tar.gz` |

- Coverage runs **before** the temporary preset build tree is discarded. Missing
  `.gcda` files or failed `gcov` runs fail with `status="error"` and
  `stage="coverage"` instead of passing as `0%`.
- Standalone `analyze-source` treats a missing `compile_commands.json` as
  `completeness="incomplete"` (`status="error"`). Pass
  `--allow-missing-compile-commands` explicitly for `cppcheck`-only partial
  runs (`completeness="partial"`).
- `package-fixture` allowlists Rocky 8-supported templates (`unit-derived`,
  `unit-sanitized`) and
  writes deterministic gzip tarballs (`mtime=0`, empty gzip filename, `uid=0`,
  `gid=0`, normalized `0755`/`0644` modes). Use `--smoke` to execute the built
  binary once before packaging. `--from-workspace` and `--smoke` compile and
  execute workspace code inside the container with writable `/artifacts`.
- `unit-sanitized` builds a single `harness.c` (its own benign default, or the
  workspace file with `--from-workspace`) with GCC AddressSanitizer and
  UndefinedBehaviorSanitizer. `harness-manifest.json` lists them in
  `sanitizers` (empty for `unit-derived`). Use it when a regression fixture
  must report memory errors: replaying a saved crash input against a plain
  `unit-derived` build reports a read past a buffer or after `free` as fixed,
  because the program exits cleanly. Run it with `ASAN_OPTIONS=detect_leaks=0`,
  because LeakSanitizer cannot run in these containers; `--smoke` sets this
  and also stops on any UBSan report. The `qa-native` image has the
  runtimes, so `qa-native replay --target` can use the extracted binary. The
  template lives in `images/c-cpp-analysis/templates-rocky8/` and is not part
  of the legacy `harness-builder` image.
