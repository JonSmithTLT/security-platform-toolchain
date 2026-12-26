# Build and test a C/C++ project inside Rocky Linux 8

Use the [native-rocky8](../images/native-rocky8.md) image for a clean Ninja build
and CTest run from project presets, with reports for CI.

To run a project's own build script in the mounted project instead, use
[build mode](native-build.md). It also covers project images and static libraries.

## Set up the shell

[Load or build the image](../images/native-rocky8.md#get-it) first. It has its
own Python, GCC, G++, CMake, Ninja, AddressSanitizer and
UndefinedBehaviorSanitizer, so the host needs no compiler. GCC 8.5 is the
default. GCC 16 is installed beside it for projects that
[select it](#choose-the-compiler).

Run this in Bash on Linux x86-64, in the repository folder. The commands on this
page use these names. For Docker, it must not remap user IDs. Podman has its own
store: copy a built image there with `docker save "$image" | podman load`.

```bash
engine=docker  # or podman, rootless
image=registry.internal/security-platform/spt-native-rocky8:latest
mode=host
identity=(--user "$(id -u):$(id -g)")
if [[ "$engine" == podman ]]; then
    mode=mapped
    identity=(--userns=keep-id:uid=1001,gid=1001)
fi
work=$(mktemp -d)
```

## Check the image

On a new machine, or after a change to the image, run its checks. They need
Python 3.11 with the packages in `.github/ci/requirements.txt`, and take several minutes. To run your own project, skip to
[Run one job](#run-one-job).

```bash
python3.11 -m venv "$work/python"
"$work/python/bin/python" -m pip install --require-hashes --only-binary=:all: -r .github/ci/requirements.txt
python3.11 scripts/check_runtime_mounts.py --engine "$engine" --mode "$mode" --parent "$work" "$image"
"$work/python/bin/python" tests/containers/qualify_native.py --engine "$engine" --output "$work/checks" "$image"
"$work/python/bin/python" tests/containers/qualify_native_build.py --engine "$engine" --skip-project-image "$image"
```

The last command checks [build mode](native-build.md). From `qualify_native.py`,
expect forty-seven cases to pass with a read-only source directory (mode 0555).
The first two cases compile both C and C++ and execute
the arithmetic and instrumentation checks. The second case also checks
that both GCC sanitizer libraries are loaded into the running program.
The other cases require a failed assertion, no registered tests, an
unknown preset and a wrong expected test count to return nonzero.
The `-gcc16` cases repeat the ordinary, sanitizer and coverage builds with
GCC 16 and link once with `lld`. In them the built program reports the
compiler of its C and C++ code, and the sanitizer case must report a
deliberate overflow from each sanitizer. `wrong-compiler` expects GCC 16 but
builds with GCC 8.5, and must fail that check. `modern-gcc16` needs a header
that only GCC 16 has, and `coverage-mixed-compilers` must be rejected.
The `screen-` cases run in a terminal and check the words that a person sees.
Seventeen of the cases build a small program with one planted bug for each
supported pair in [Find memory and threading errors](#find-memory-and-threading-errors).
Each must run cleanly without the bug and name its source line with it.
Inspect the per-case evidence in `$work/checks`. See the
[example](../../examples/native-ci/) and [qualification script](../../tests/containers/qualify_native.py).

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

While it works, the job says on stderr which step it is at and how far that is.
It ends there with a summary. Stdout has only the job report, as one line of JSON.
With `docker run -t` a person sees the steps as they go, and then the outcome: which
tests failed and what they printed, the errors of the compiler or of CMake, the
findings of the analysis, and the files with the most lines that never ran.

## Use your own presets

Mount a clean, trusted project with `CMakeLists.txt`, `CMakePresets.json`
and all offline inputs. Configure, build and test steps execute project code.
The runner copies the tree to executable scratch, omits `.git` and rejects
prior CMake caches, CTest registrations and Ninja build files. Only the
temporary copy's directories are made writable by the builder. Use
project-relative paths and keep the Ninja binary directory under the copied
tree, for example `${sourceDir}/build/${presetName}`.

The build runs as many jobs at once as the `jobs` of your build preset says. If
the preset has none, it uses each core that the container may use, but no more
than one for each free GiB of memory. `--cores all`, `--cores half` or
`--cores NUMBER` comes before both, as does `cores` in your project's
[`spt.toml`](settings.md). `build_jobs` in the report has the number.
Tests run one at a time, unless the test preset sets `jobs` under `execution`:
tests that share a file or a port fail when they run together.

Increase scratch space for the source copy plus the build,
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

## Choose the compiler

Move a project to presets first and change the compiler second, so that each
step can be checked alone. A preset that names no compiler uses GCC 8.5.0 with
binutils 2.30. To use GCC 16 with binutils 2.46, set both compilers by
absolute path, as in the [example presets](../../examples/native-ci/CMakePresets.json):

```json
{
  "name": "gcc-toolset-16",
  "hidden": true,
  "cacheVariables": {
    "CMAKE_C_COMPILER": "/opt/rh/gcc-toolset-16/root/usr/bin/gcc",
    "CMAKE_CXX_COMPILER": "/opt/rh/gcc-toolset-16/root/usr/bin/g++"
  }
}
```

Let the real presets inherit it, for example
`"inherits": ["gcc-toolset-16", "debug"]`. GCC 16 finds its own assembler and
linker, so neither `scl enable` nor a `PATH` change is needed. Both the job
report and `tool-result.json` record:

- `compilers`: the path, identity and version that CMake configured for the top-level project;
- `object_compilers`: how many object files below the build directory name each
  compiler version. This also covers sub-builds placed there and a compiler
  changed after `project()`.

Check both in CI. A GCC 16 build should list only `GNU 16.x` objects. Assembler
files, Clang `-flto` objects and code built with `-fno-ident` name no compiler
and are not counted. Objects left by CMake's own link-time optimization probe are.

- **Set the language standard.** GCC 16 defaults to C23 and C++20, GCC 8.5 to
  C17 and C++14, and clang-tidy to C17 and C++17. Without
  `CMAKE_C_STANDARD` and `CMAKE_CXX_STANDARD` (or `target_compile_features`),
  changing the compiler also changes the language, and clang-tidy can reject
  code that GCC 16 accepts. CMake 3.26 has no C++26 setting for GCC and falls
  back to C++23, so pass `-std=c++26` as a compile option if you need it.
- **Set both compilers.** With only `CMAKE_CXX_COMPILER` set, CMake searches
  GCC 8.5's library directory first and newer C++ code can fail to link. A
  program linked from two GCC versions can also lose the coverage counts of
  one without any message, so `--with-coverage` rejects a build whose
  instrumented code comes from more than one version. `collect-coverage` cannot
  tell which files belong together and does not check this.
- **Faster links:** with GCC 16, set `CMAKE_EXE_LINKER_FLAGS` and
  `CMAKE_SHARED_LINKER_FLAGS` to `-fuse-ld=lld`. On a synthetic C++ program with 388 MB
  of debug objects, `lld` took 0.16 s and GNU ld 1.57 s. `lld` cannot link
  GCC's `-flto` objects and reports undefined symbols such as `main`. GNU ld
  stays the default, but a project that probes for `-fuse-ld=lld` now finds
  it, also with GCC 8.5. In Clang projects `CMAKE_LINKER` now names `ld.lld`,
  although Clang still links with GNU ld by default. Probes for the sanitizers
  below and for `valgrind` succeed as well.
- The image also contains GCC 15, which the `clang` package requires. It can
  disappear with a `clang` update, so do not select it.

### Run GCC 16 programs on Rocky Linux 8

Measured with GCC 16.2.1 in the stock `rockylinux:8.10` container
(`sha256:bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732`),
with no toolset installed and no network:

| Program | Result in the stock container |
|---|---|
| Ordinary C++23 build (`std::format`, `std::print`, `std::expected`, `std::jthread`, `std::filesystem`) | Runs. It needs no library symbol newer than the system `libstdc++` provides, because the toolset links newer parts of the library into the program. |
| `-fsanitize=address,undefined` | Does not start: `libasan.so.8` is missing. `libubsan.so.1` is not installed either. It runs and reports both kinds of error after `dnf install libasan8 libubsan`. The toolset is not needed. |
| The same with `-static-libasan -static-libubsan` | Runs and reports both kinds of error. |

A project that uses other shared libraries, such as `libatomic`, needs their
packages on the target. Test the real program there.

## Find memory and threading errors

Add the flag to the compile and link options of a preset, as the `sanitized`
example does, and run it as usual. Use a separate preset for each row, except
that `address,undefined` can be combined. For Clang, set
`CMAKE_C_COMPILER` to `clang` and `CMAKE_CXX_COMPILER` to `clang++`.

| Check | Finds | GCC 8.5 | GCC 16 | Clang 22 | With the flags in this guide |
|---|---|---|---|---|---|
| `-fsanitize=address` | bad memory access, leaks | yes | yes | yes | works |
| `-fsanitize=undefined` | undefined behavior | yes | yes | yes | works |
| `-fsanitize=leak` | leaks only | yes | yes | yes | works |
| `-fsanitize=thread` | data races | yes | yes | yes | depends on the host, see below |
| `-fsanitize=memory` | uninitialized reads | no | no | yes | depends on the host, see below |
| `-fsanitize=fuzzer`, also with `address` | crashes on generated input | no | no | yes | works |
| `valgrind --error-exitcode=9 ./program` | uninitialized reads, bad access, leaks with `--leak-check=full` | yes | yes | yes | works |

- Add `-fno-sanitize-recover=all` so that undefined behavior fails the test.
  Build with `-g`, so that every report names its source lines.
- **ThreadSanitizer and MemorySanitizer** need a predictable memory layout. With
  strong address randomization on the host they stop before `main`, at random,
  with `unexpected memory mapping`, `unable to disable ASLR` or a segmentation
  fault. On a host with `vm.mmap_rnd_bits=32`, about one run in ten started with
  GCC 8.5's ThreadSanitizer, a third to a half with GCC 16's and Clang's, and
  three in four with MemorySanitizer. The GCC 16 and Clang runtimes try to turn
  randomization off for themselves, but Docker's default seccomp profile blocks
  that `personality` call. With seccomp off, all 150 of 150 runs of those two
  compilers started, but GCC 8.5 did no better. The host administrator can set
  `vm.mmap_rnd_bits=28`, the usual remedy, which was not tested here. Allowing
  that one call in a custom seccomp profile should be enough for GCC 16 and Clang.
  Do not turn seccomp off for untrusted code. The qualification script retries
  only these stops and prints the attempts it needed. Do not treat such a stop
  as a finding, or rely on retries in CI.
- **Leak detection** uses `ptrace`. It worked with the flags in this guide on Docker
  26.1 and Linux 6.18. A host can forbid `ptrace`. Then set
  `ASAN_OPTIONS=detect_leaks=0` to keep the other address checks.
- **MemorySanitizer** reports false errors when the program uses a library that
  was not built with it, which includes the system C++ library. Keep it to C
  code or instrument every dependency. Valgrind has no such limit.
- **Valgrind** 3.22 read the debug information of GCC 8.5, GCC 16 and Clang 22
  with their default flags, with `-gdwarf-4` and `-gdwarf-5`, and after linking
  with `lld`. No extra flag is needed. Do not combine it with a sanitizer. The
  runner has no Valgrind step: register a CTest test that runs it.
- The GCC runtimes are separate packages on a target machine. Coverage-guided
  campaigns with AFL++ belong to the [QA image](qa-rocky8.md).

## Read the evidence and recover

- Require exit 0, a matching `job-report.json`
  and a complete `manifest.json`. The report has the
  [form of every SPT answer](answers.md), and the
  [runner](../../commands/native_ci.py) also prints it as one line. Check
  `error`, the preset and OS in `data.metadata`, the job ID, stage and exit code in
  `data.job`, and the counts in `data.tests`. `gaps` says what was not checked, such as
  `TESTS_SKIPPED` or `CPPCHECK_GAVE_UP`. The test results live in
  `results/native-ci/tool-result.json` under `tests` and `cases`.
  The `findings` array is unused for build jobs.
- `error.code` says what went wrong: `CONFIGURE_FAILED`, `BUILD_FAILED`,
  `TESTS_FAILED`, `NO_TESTS_RAN`, `TEST_COUNT_WRONG`, `TEST_RUN_FAILED` (CTest failed or
  its results cannot be read), `COVERAGE_FAILED`, `ANALYSIS_FAILED`,
  `PRESETS_MISSING`, `PREPARATION_FAILED`, `FIXTURE_FAILED`, `INTERNAL_ERROR` (a fault in SPT) or `STOPPED`. All exit nonzero. In
  `tool-result.json`, `status` is `failure` for a failed command or test, and `error` for
  the rest. Start with `logs/native-ci.log`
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

## Build it

Use a connected Linux x86-64 builder and a clean source snapshot.
The base digest is pinned. Rocky package repositories can change.
The build upgrades every package that the base brought, so the image has
Rocky's fixes as of the build day, and CI fails when an update is still
available. Rebuild with `make native-rocky8 NO_CACHE=1` to pick up later fixes, for example
monthly: a cached build reuses the packages of the earlier one. Compare the
installed versions in `results/native-ci/raw/native-rpms.txt` between builds
and retain the exact tested image ID and archive. To list the image's
packages or check it for available fixes offline, see
[the package list](package-list.md) and
[the monthly vulnerability check](vulnerability-check.md). To rebuild from a
local mirror and registry without internet, see
[Maintain the images without internet](offline-image-maintenance.md).

The image takes 1.59 GB, or 659 MB when compressed with `gzip -1`. The package
upgrade accounts for 146 MB of that, or 62 MB compressed: the upgraded files are
stored again in the image's own layer, while the base layer keeps the old ones.
Before the upgrade it took 1.50 GB, or 617 MB, and before GCC 16 and the
error-finding tools 1.14 GB, or 465 MB. Both earlier sizes include Python 3.11,
which is no longer installed: 50 MB, or 20 MB compressed. The additions are:

| Addition | Installed size |
|---|---|
| GCC 16 with binutils, ASan and UBSan | 293 MB |
| `lld` | 7 MB |
| `llvm-symbolizer`, which names source lines in Clang's reports | 0.1 MB |
| `compiler-rt`, the Clang runtimes | 41 MB |
| `valgrind` | 28 MB |
| Thread and leak runtimes for GCC 8.5 and GCC 16 | 7 MB |

The sizes are those that the packages declare. Only `llvm-symbolizer` is kept from the
`llvm` package. The rest would add 97 MB, and CMake would switch Clang projects
to `llvm-ar` and report link-time optimization as available. The tool is copied
to `/usr/local/bin`, so `native-rpms.txt` does not list it. Its version is that
of `llvm-libs`. The toolset's
`gdb` would add another 66 MB and is left out: no workflow here uses a debugger.

On the measured Rocky Linux 8.10 builder, rootless Podman 4.9 committed layers
through `fuse-overlayfs` and briefly held about four copies of the largest layer.
The measured peak was 4.0 GB with the base image already present, before GCC 16
and these tools and the package upgrade were added. It has not been measured
again: by the same ratio expect about 6 GB, and keep at least 8 GB free for
Podman's storage and
`TMPDIR` together. If
`~/.local/share/containers` sits on a small `/home`, pass `--root` and
`--runroot`, and set `TMPDIR`, to a larger filesystem. On that builder, a
`storage.conf` named by `CONTAINERS_STORAGE_CONF` did not move rootless
Podman's store through `graphroot` alone: set `rootless_storage_path` too, and
check the result with `podman info --format '{{.Store.GraphRoot}}'`.

The recipe needs BuildKit (Docker 23 or later) or `podman build`: the legacy
builder (`DOCKER_BUILDKIT=0`) cannot read its `RUN --mount` lines.

```bash
make native-rocky8
```

To move the image, [make an SPT pack](testing-pack.md#make-a-pack). Keep the
previous one to roll back. After each change to the image or the project's
presets, run [its checks](#check-the-image).

## Analysis, coverage and fixture packaging

| Task | Command | Outputs under `results/native-ci/` |
|---|---|---|
| Source checks | `<preset> --with-analysis [--analysis-timeout TIME] [--cores all\|half\|NUMBER]` or `analyze-source [--analysis-timeout TIME] [--cores all\|half\|NUMBER] [--allow-missing-compile-commands]` | `raw/cppcheck.xml`, `raw/clang-tidy.txt`, `raw/analysis-summary.json`, normalized `cppcheck` findings in `tool-result.json` (`clang-tidy` diagnostics are counted in `analysis-summary.json`) |
| Coverage | `<preset> --with-coverage` or `collect-coverage [--coverage-root SUBDIR]` | `raw/coverage.json`, `raw/coverage.info` (LCOV), `raw/coverage.xml` (Cobertura) |
| Unit-test fixtures | `package-fixture --template NAME [--name BIN] [--from-workspace] [--smoke]` | `normalized/harness-manifest.json`, `raw/harness-package.tar.gz` |

- `coverage.xml` is for Jenkins, GitLab and other readers of Cobertura files.
  Its paths start at the project root. It counts lines and has no branch data.
- Coverage runs **before** the temporary preset build tree is discarded. Missing
  `.gcda` files or failed `gcov` runs fail with `status="error"` and
  `stage="coverage"` instead of passing as `0%`.
- Each `.gcda` file is read with the `gcov` of the GCC major version that wrote
  it, also in `collect-coverage`. `gcov_versions` records the versions used.
  Files from any other compiler, including Clang, fail with `no matching gcov`.
  Earlier images ran GCC 8.5's `gcov` on them, which only warned and could
  return incomplete data.
- A source named by a relative path, as most Makefiles do, is looked up in the
  folder where the compiler ran. GCC 8.5 does not record that folder, and later
  versions only a part of it with `-ffile-prefix-map`. Then the
  `.gcda` file's folder is tried first and then each one above it. If two of
  them hold a file of that name, the nearest that is long enough counts.
- The percentage covers only files whose code ran in some program. A file that
  was compiled for coverage and never ran is not in it, so 100% can leave files
  out. The message and the report count these in `objects_never_run`, and
  `coverage.json` and the log name them. The LCOV and Cobertura files do not
  have them. A file that was not compiled for coverage is not counted at all.
- Sources that are not where the compiler found them are left out. The report
  counts them in `sources_not_found`, and `coverage.json` names them. So for
  `collect-coverage`, build with the project at `/workspace`, as a whole. It
  counts folders without read permission in `folders_not_read`, and the log
  names them.
- With a toolset compiler, `--with-analysis` makes clang-tidy read that
  toolset's C++ headers. GCC 8.5 builds and `analyze-source` keep Clang's
  configured default, the GCC 15 headers.
- Both read every C and C++ source file of the project, several at once.
  They use all cores that the container may use and its memory allows, or as many as `--cores` or
  `spt.toml` say. The `jobs` of the preset are only for the build. There is no time limit. `--analysis-timeout 2h` sets one, for `cppcheck` and for
  `clang-tidy` each. At the limit the job exits 1 with `completeness="partial"`, and its message names the
  option. What the tools found until then stays in the outputs. `cppcheck_files`
  and `clang_tidy_files` in `analysis` count the files that they finished.
- Ctrl+C or `docker stop -t 60` ends a job of any kind early, with all that it
  started. It exits 130 or 143, and
  its message says so. A stopped analysis keeps what it found, as at the limit.
- `cppcheck` reads each file with its headers and macros from
  `compile_commands.json`, and so only the code that this build compiles. To
  check code under another `#ifdef`, analyze a build that sets it. For a file
  that is not in there it guesses, finds less, and can skip a whole file with
  an `#error` without a word. `cppcheck_files_without_flags` counts those files, and
  `raw/analysis-summary.json` names them.
- Where `cppcheck` says that it cannot read the code, it leaves out the rest of
  the file and still ends well. The message of the job names these files,
  `cppcheck_not_in_full` lists each place, and `completeness` is `partial`. The
  job still exits 0. The usual reason is a macro from a header that it did not
  find: add the file to the build, or to `compile_commands.json`.
- `clang-tidy` runs once for each file. A problem in a header that several files
  include is reported once.
- A file that Clang cannot read fails the job if `compile_commands.json` names
  it. The message has the first files, and `clang_tidy_failed` has all of them
  with the reason. Other files can be code for another system, or parts of another
  file. The message counts those that Clang cannot read, `clang_tidy_not_in_full`
  lists each with the reason, and `completeness` is `partial`. They do not make
  the job fail. A crash of `clang-tidy`, or a warning that your `.clang-tidy`
  makes an error, does so in any file.
- `analyze-source` reads the project in place, so that each file gets its own
  flags from `compile_commands.json`. It exits 1 when cppcheck or clang-tidy
  fails, for example on a file of the build that Clang cannot parse, or when it
  may not read a folder. A `compile_commands.json` that is empty, or that names no file in
  the project because it was made at another path, does not count.
  `compile_commands` in the report then says `empty` or `other_paths`.
- Standalone `analyze-source` treats a missing `compile_commands.json` as
  `completeness="incomplete"` (`status="error"`). A project without CMake
  can [record one](native-build.md#record-compile_commandsjson). Pass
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
  `unit-derived` build reports a read past a buffer or after `free` as `not_reproduced`,
  because the program exits cleanly. Run it with `ASAN_OPTIONS=detect_leaks=0`,
  because a host can forbid the `ptrace` call that leak detection needs; `--smoke` sets this
  and also stops on any UBSan report. The `qa-native` image has the
  runtimes, so `qa-native replay --target` can use the extracted binary. The
  template lives in `images/native-rocky8/templates/`.
