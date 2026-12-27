# Moving from v0.1.2 to 1.0

This guide lists what changes for users of v0.1.2:
scanner exit codes, TruffleHog's removal from `secrets`, four images
replaced by file jobs, five images and the release, bundle and data commands
[removed](#images-data-and-commands-that-are-gone), four images replaced by `qa-native`, three C/C++ images
replaced by `native-rocky8`, three Ghidra
images replaced by `ghidra-reader`, the removal of GitNexus and of the
Semgrep, YARA, CodeQL and angr images with no replacement, one scanners
image in place of four, scanner and frontend images on Rocky Linux 8,
Python 3.12 in the images, wheels and file jobs, and the Ghidra reader's
changed results. A file job is a command that runs on ordinary files with
CPython 3.12 and the reporting wheels. It needs no container.

## Before you start

- Keep the v0.1.2 media, images and data until 1.0 passes your own
  checks. To roll back, go back to them.
- Never move or reuse an old tag for a 1.0 image. Give 1.0 new tags.
- Old images cannot read results written by 1.0 units. Keep the results
  each version wrote apart.

## Set up the file jobs

Follow [choose offline file jobs](docs/tasks/file-jobs.md) to install the
jobs you need and to get the verified Bash array `jobs`. In a trusted
checkout, with a CPython 3.12 environment that has the reporting wheels
active, use this from the repository root instead:

```bash
jobs=(python3.12 -I -B scripts/file_jobs.py)
"${jobs[@]}" list
"${jobs[@]}" convert --help
```

Each job writes to a new folder given by `--artifacts`. It refuses a
folder that exists, and a folder inside its input. Set `JOB_ID` in the
environment to name the job in its report.

A host with a container engine but no CPython 3.12 can run the jobs in the
`spt-search` image, from a trusted checkout. Set `work` to the absolute
path of a folder for your inputs and results, and `TAG` to your tag:

```bash
jobs=(docker run --rm --pull=never --network=none --user "$(id -u):$(id -g)" -e JOB_ID
    -v "$PWD:$PWD:ro,z" -v "${work:?}:$work:rw,z" -w "$work"
    "registry.internal/security-platform/spt-search:${TAG:?}"
    python3 -I -B "$PWD/scripts/file_jobs.py")
```

Keep every input and result below `work`, and give absolute paths. The `z`
changes the SELinux label of both folders, so use a folder of its own for
`work`. With rootless Podman, use `podman` and `--userns=keep-id` in place
of `docker` and `--user`. `inventory --inspect` does not work in the image,
because it has no `file` or `strings`.

## Exit codes

| Image | v0.1.2 | 1.0 |
|---|---|---|
| `secrets` | Always 0 | 0 clean, 10 findings, 20 did not scan |
| `osv-scanner` | Always 0 | 0 clean, 10 findings, 20 did not scan |
| `image-scanner` | Always 0 | 0 clean, 10 findings, 20 did not scan |
| `sbom` | Always 0 | 0 list written, 20 no list |

In v0.1.2 these four wrappers caught a failed scanner and ended with the
report writer, so they exited 0 whether the scan was clean, found
something or failed. Only `status` in `job-report.json` told them apart.
In 1.0, gate on the exit code. Treat any other code, such as Docker's
125, as "did not scan". Remove `|| true` and other code that ignores the
exit code.

The file jobs below exit 0 when the job succeeds and 1 when it fails,
for example when a report cannot be converted, or there is nothing to read. They exit 2 when they refuse to start, for example for
an unknown flag or an output folder that exists. In v0.1.2,
`run-result-normalizers` and `run-schema-validator` exited 0 even when the
job failed.

## Removed tools

| Image | v0.1.2 | 1.0 |
|---|---|---|
| `secrets` | Ran Gitleaks and TruffleHog by default (`SECRETS_TOOLS=gitleaks,trufflehog`) | Runs Gitleaks only. A `SECRETS_TOOLS` value that names `trufflehog` is an unknown tool and exits 20 |

To keep TruffleHog results, run TruffleHog outside SPT, save its JSONL as
`raw/trufflehog.jsonl`, and convert it with `"${jobs[@]}" convert`. See
[convert saved reports](docs/tasks/file-conversion.md).

The retired `spt-re-lightweight` image also held ExifTool, `xxd` and the
`python3-magic` module. Its command did not run them. No SPT image or file
job has ExifTool, `xxd` or the module now. For the other tools of that image, install the Rocky 8 packages `file` and
`binutils`, which has `strings`, `readelf`, `objdump` and `nm`.

## Rocky Linux 8 scanner and frontend images

One image, `spt-scanners`, replaces `spt-secrets`, `spt-osv-scanner`,
`spt-image-scanner` and `spt-sbom`. It runs on Rocky Linux 8.10. In v0.1.2 the
four ran on Ubuntu 24.04. Name the check after the image:

| v0.1.2 image | 1.0 command |
|---|---|
| `spt-secrets` | `spt-scanners run-secrets` |
| `spt-osv-scanner` | `spt-scanners run-osv-scanner` |
| `spt-image-scanner` | `spt-scanners run-image-scanner`, with a Grype database mounted at `/grype-db` |
| `spt-sbom` | `spt-scanners run-sbom` |

- Without a command the image scans nothing and exits 20.
- `spt-image-scanner` had a Grype database inside. `spt-scanners` has none, so a
  scan without one exits 20. Fetch it with `make data-fetch-grype-db` and
  [import it](docs/tasks/vulnerability-check.md#the-monthly-routine).
  `make data-fetch` fetches it with the OSV data.
- `run-sbom` exits 20 when Syft fails. It exited 0 before. `component_count` is
  in its job report only for `cyclonedx-json`. Syft is 1.58.0; it was 1.4.1.
- `make scanners` builds it. The Make targets `secrets`, `osv-scanner`,
  `image-scanner` and `sbom` are gone. The file
  `docker-compose.yml` is gone: start the commands with `docker run`, as
  [the page](docs/images/scanners.md) shows.
- `run-image-scanner` and `run-sbom` exit 20 when the target folder is empty or
  not readable in full. Both reported success before.

The user (1001:1001), the names in the reports and the settings are the same,
except that `GRYPE_DB_CACHE_DIR` is now `/grype-db`.
The rest matters only if you build on this image or start other programs in it:

- Install packages with `dnf`, not `apt-get`.
- These are not installed: `wget`, `unzip`, `perl`, `diff`, `ps`,
  `openssl`, `which` and Git's Perl commands, such as `git send-email`.
- `jq` is 1.6. It was 1.7.
- `python3` is Rocky's Python 3.12. It does not find the installed modules
  when it runs with `-I`.

Its parent is `spt-tools-base`, not `spt-base`. `make` takes
its name from `TOOLS_BASE_IMAGE`.

`frontend-node-toolchain` also runs on Rocky Linux 8.10. In v0.1.2 it ran on
Debian. It has Node 22 and npm from Rocky's packages. If you build on it or
start other programs in it:

- Install packages with `dnf`, not `apt-get`.
- Corepack and Yarn are not installed, because Rocky does not package them.
  `pnpm` stays in the npm cache.
- There is no `node` user. Pass a numeric `--user`, as the examples do.
- There is no entrypoint, so write `node script.js`, not `script.js`.
- glibc is 2.28. A prebuilt native npm module that needs a newer one does
  not load.

The optional browser image for the saved UI is now built from
`images/frontend-browser` on Rocky Linux 8.10. It replaces Microsoft's
Ubuntu Playwright image. It has Chromium and Firefox, and no WebKit.

## Retired images and their file jobs

These images are no longer built. Make and Compose have no target for
them. Their Python workers are in `commands/file_jobs/workers/`, because the
file jobs run them. `re-lightweight` had no separate worker.

| v0.1.2 command | 1.0 command | Select in setup |
|---|---|---|
| `run-result-normalizers` in `spt-result-normalizers`, with `NORMALIZER_INPUT` and `NORMALIZER_FORMAT` | `"${jobs[@]}" convert --input PATH [--format KEY] --artifacts NEW_DIR` | `report-convert` |
| `run-diff-impact` in `spt-diff-impact`, with `TARGET_REPO`, `DIFF_BASE` and `DIFF_HEAD` | `"${jobs[@]}" diff --input DIR [--base REV] [--head REV] --artifacts NEW_DIR` | `source-diff` |
| `run-schema-validator` in `spt-schema-validator`, with `VALIDATE_TARGET` | `"${jobs[@]}" validate --mode schemas --input PATH --artifacts NEW_DIR` | `report-directory` |
| `run-re-lightweight` in `spt-re-lightweight`, with `RE_TARGET` and `RE_MAX_FILES` | `"${jobs[@]}" inventory [--inspect] --input PATH --artifacts NEW_DIR` | `file-inventory` |

`spt-intel-ingest`, `spt-rag-indexer`, `spt-eval-runner` and
`spt-dependency-review` are removed
[without a file job](#images-data-and-commands-that-are-gone).

What changes for each:

- **convert.** `NORMALIZER_OUTPUT` and `NORMALIZER_SARIF_OUTPUT` have no
  flag. Each converted report goes to `results/<tool>/tool-result.json`
  and the SARIF file to
  `results/result-normalizers/normalized/result-normalizers.sarif`, both
  under `--artifacts`. Text that is not UTF-8 now fails the conversion.
  See [convert saved reports](docs/tasks/file-conversion.md).
- **diff.** Name the folder with `--input`. `--base` alone compares that
  commit with `HEAD`. A folder without `.git` gives an inventory of its
  files. See [check which paths changed](docs/tasks/file-diff.md).
- **validate.** Without `--mode schemas`, a folder is checked as one
  complete job, and `--expect-job-id` and `--expect-tool` are required.
  - An empty folder, a missing path or an unknown file name now fails.
    The image passed them with no files checked.
  - A repeated key in a JSON file and a symbolic link in the input now fail.
  - The report gives one error for each file, as a JSON path and a rule.
    The image listed every error and quoted the value.
  - For a folder, `validations[].path` and the `location.file` of a finding
    are relative to `--input`. The image wrote absolute container paths.
  - `SCHEMAS_DIR` has no flag. The job uses the schemas of its own version.
  - See [verify a saved job](docs/tasks/file-validation.md).
- **inventory.** It lists every file. The image stopped at `RE_MAX_FILES`,
  100 by default. That setting has no flag. On larger trees, for example
  with 1,000 files, the image exited 141 and wrote no job report.
  - Paths are relative to `--input` and sorted. The image wrote paths
    under `/workspace`, unsorted.
  - File types, descriptions and strings need `--inspect`, which runs the
    host's `file` and `strings`. The names of the types depend on the
    host's `file` version. For example, Rocky 8 calls a JSON file
    `text/plain` where the image said `application/json`.
  - Read the name of each strings file from `strings_path`. The image
    named it after the file, so the second of two files with the same name
    replaced the strings of the first.
  - An empty folder now fails. So do symbolic and hard links, pipes, sockets,
    and names with a backslash, a control character or bytes that are not
    UTF-8. One of them fails the whole inventory. The image skipped symbolic
    links, pipes and sockets, and listed hard links and most such names.
  - An unpacked root file system or a cloned Git repository often has such
    files. [Make a plain copy first](docs/tasks/file-inventory.md#make-a-plain-copy-of-a-tree-with-links).
  - To check a copy against the list, run `"${jobs[@]}" verify`. See
    [check a transferred file set](docs/tasks/file-inventory.md).

Sanitizer logs convert differently from v0.1.2:

- UBSan errors and the `WARNING:` reports of ThreadSanitizer and
  MemorySanitizer are now findings. They were left out.
- `rule_id` is `crash-` and the kind of failure, such as
  `crash-use-after-free`. It was always `sanitizer-error`. The finding IDs
  are new too.
- `location` is the source line that the log names. It was the line of the
  log, which is now `line` in `raw`.
- Errors that did not stop the program are `medium`. All were `high`.
- Reports with the same crash key are one finding, and `occurrences` counts
  them. So `summary` counts findings, not reports or crashes. See
  [compare two crashes](docs/tasks/crash-key.md#findings).

In SARIF files, `uri` is now percent-encoded as the standard asks:
`my app/a.c` is `my%20app/a.c`. Decode it before you open the file. Paths
in `tool-result.json` are as before.

The results keep their v0.1.2 folder names, such as
`results/diff-impact/raw/impact.json`. Check the `job-report.json`
fields your scripts read, because the file jobs write their own reports.

## Images that qa-native replaces

`fuzzing`, `crash-triage`, `replay-runner` and `corpus-tools` are no longer
built. One Rocky Linux 8 image, `qa-native`, does their
work. `make qa-native` builds it on a connected host, and the
[SPT pack](docs/tasks/testing-pack.md) carries it to an offline one. The
commands below use a shorter name for it:

```bash
docker tag registry.internal/security-platform/spt-qa-native:latest spt-qa-native
```

| v0.1.2 command | 1.0 command |
|---|---|
| `run-fuzzing` or `run-afl` in `spt-fuzzing`, with `FUZZ_TARGET`, `FUZZ_CORPUS` and `FUZZ_TIMEOUT` | `fuzz --engine afl --target FILE --corpus DIR --timeout SECONDS` |
| `run-fuzzing` with `FUZZ_ENGINE=libfuzzer`, or `run-libfuzzer`, in `spt-fuzzing` | `fuzz --engine libfuzzer --target FILE --corpus DIR --timeout SECONDS` |
| `run-fuzzing` with `FUZZ_ENGINE=honggfuzz`, or `run-honggfuzz`, in `spt-fuzzing` | None. It never started a campaign: it wrote an empty report and succeeded |
| `afl-clang-fast` and `clang` in `spt-fuzzing` | [The same compilers](#convert-a-fuzzing-experiment) in `qa-native` |
| `run-crash-triage` or `triage-crash` in `spt-crash-triage`, with `CRASH_LOG`, `CRASH_BINARY` and `CRASH_INPUT` | `triage-log --log FILE [--binary FILE --input FILE] [--repro-timeout SECONDS]` |
| `parse-asan`, `parse-msan`, `parse-tsan`, `parse-ubsan` and `parse-valgrind` in `spt-crash-triage` | `python3.12 commands/crash_report.py LOG` in a checkout, without a container |
| `hash-crash` in `spt-crash-triage` | `python3.12 commands/crash_report.py --hash JSON` in a checkout |
| `reproduce-crash` in `spt-crash-triage`, with `REPRO_COMMAND` | `triage-log --log FILE --binary FILE --input FILE --require-repro`. It runs the program with the input as its only argument. There is no flag for another command, so put other arguments in a small script |
| `symbolize-stack` in `spt-crash-triage` | None. It only printed the file it was given |
| `run-replay` in `spt-replay-runner`, with `REPLAY_TARGET`, `CRASH_DIR`, `REPLAY_TIMEOUT` and `REPLAY_USE_VALGRIND` | `replay --target FILE --cases DIR [--timeout SECONDS] [--valgrind] [--baseline FILE]` |
| `manage-corpus` in `spt-corpus-tools`, with `CORPUS_MODE`, `CORPUS_DIR` and `CORPUS_TARGET` | `fixtures --mode deduplicate\|merge\|minimise --input DIR [--input DIR ...] [--target FILE] [--timeout SECONDS]` |

For example, to replay the crashes below `work`:

```bash
mkdir "$PWD/replay-1"
docker run --rm --network=none --user "$(id -u):$(id -g)" -e JOB_ID=replay-1 -e ARTIFACTS_DIR=/artifacts \
    -v "${work:?}:/workspace:ro" -v "$PWD/replay-1:/artifacts" \
    spt-qa-native replay --target /workspace/app --cases /workspace/crashes
```

What changes for all four:

- **Rebuild your programs.** A program built on Ubuntu 24.04 can need a
  newer C library than Rocky Linux 8 has (glibc 2.28), and then it does not
  start. Build it in `qa-native` or on Rocky Linux 8.
- `JOB_ID` is required, and `ARTIFACTS_DIR` must be a new or empty folder
  that the user of the container can write to. No input has a default path.
- Do not give symbolic links. The job refuses most of them. If `--binary` of
  `triage-log` is one, the job succeeds but does not run or hash the program.
- **Your program gets none of the container's environment variables.** The
  sanitizer options are fixed. Set what the program needs in a small script
  that starts it. AFL++ does not take a script as its target: see
  [below](#convert-a-fuzzing-experiment).

What changes for each:

- **fuzz.** Without `--timeout`, a campaign runs until you stop it, not for
  300 seconds. In a script, always give a time. An empty or missing corpus is an error unless you give
  `--allow-default-seed`. Your corpus is not changed: libFuzzer wrote new
  inputs into it, and they are now in `results/fuzzing/evidence/seeds/`. A
  libFuzzer job that finds a crash has not failed, so read
  `data.campaign.crash_count` in `job-report.json`. AFL++ needs no
  `--privileged` and no `seccomp:unconfined`.
- **triage-log.** With `--binary` and `--input` it runs the program, and once
  more under gdb if it crashes. The old image only hashed these files. It
  waits 15 seconds, not 30. An empty log or one with binary data fails the
  job. Findings are one for each error, not one `Crash triaged`. The report
  also lists every error of the log and has a crash key.
- **replay.** The exit code is not 0 if an input crashed, ran into the time
  limit or could not be run. The old image exited 0. To see whether an input
  crashed, read `data.replay.reproduced_count` in `job-report.json`. An input that
  runs into the time limit is `environment_error`. The old image called it
  `fixed`. The limit is 15 seconds for each input, not 30. A folder with
  no inputs is an error. More counts as a crash: any report of a sanitizer or
  of Valgrind, also if the program went on to its end or exited with 1.
- **fixtures.** There is no `CORPUS_OUT`: the result is in
  `results/corpus-tools/corpus-out/` below `ARTIFACTS_DIR`. All files are in
  that one folder, and names can change: special characters are replaced or
  dropped, a name that is taken gets its hash in front, and `minimise` puts a
  number in front of each. The old `merge` kept subfolders.
  Empty input is an error.

The results keep their folders, file names and schemas, so
`"${jobs[@]}" validate` reads old and new ones. Scripts that read these
fields need a change:

| File | v0.1.2 | 1.0 |
|---|---|---|
| `job-report.json` of a fuzz job | `engine`, `crash_count`, `hang_count`, `duration_seconds` | The same names in `data.campaign`, an object |
| `fuzz-campaign.json` | `target` is a path | It is the file name |
| `crashes.json` | `replay_command` has full paths | It has file names only |
| `job-report.json` of a replay | `crashes_total`, `crashes_reproduced` | `data.replay.case_count`, `data.replay.reproduced_count` |
| `replay-result.json` | `input` is a path, such as `/crashes/crash-1` | `input` is a name inside `--cases`, such as `crash-1` |
| `replay-result.json` | `exit_code` of a crash is 128 and the signal, such as 134 | It is the signal with a minus, such as -6 |
| `replay-result.json` | `status` is `fixed` or `still_repro` | `fixed` is now `not_reproduced`. It can also be `mixed` or `environment_error` |
| `crash-triage.json` | `input` and `binary` are paths | They are file names |
| `evidence/` of a replay | `crash-1` | `0001-crash-1`, numbered by input |
| `raw/replay-results.json` of a replay | `crash`, `reproduced` | `case`, `status` |
| `raw/replay-results.json` of a replay | `output` | The output is in `raw/case-0001.stdout.log` and `raw/case-0001.stderr.log`, numbered by input |
| `job-report.json` of a corpus job | `corpus_size`, `corpus_mode` | `data.fixtures`, an object |
| Corpus manifests | Text from `sha256sum` | JSON with `files` |
| Output of the program in a triage job | `logs/reproduce.stdout`, `logs/reproduce.stderr` | `raw/repro.log` |
| `raw/` of a triage job | `sanitizer.log`, the whole log | `crash.log`, the first 16 MiB and the last 1 MiB of a log over 17 MiB |

The example pipeline `fuzz-crash-replay.yaml` is removed. The `--smoke` names `fuzz-afl`, `fuzz-libfuzzer`,
`crash-triage`, `replay-runner` and `corpus-tools` of `"${jobs[@]}" validate`
are removed.

`make smoke-honggfuzz`, `HONGGFUZZ_REPO`, `HONGGFUZZ_REF`, `SKIP_HONGGFUZZ` and
`RESUME_FROM=honggfuzz-smoke` are removed. `make functional-smoke` no longer
fuzzes: the qualification of `qa-native` does.

### Convert a fuzzing experiment

Build the target again, in `qa-native`, then fuzz it. `work` is the folder
with your source and a `corpus` folder:

```bash
mkdir "$PWD/fuzz-1"
docker run --rm --network=none --user "$(id -u):$(id -g)" -v "${work:?}:/workspace" \
    --entrypoint afl-clang-fast spt-qa-native -g -O1 -o /workspace/target /workspace/target.c
docker run --rm --network=none --user "$(id -u):$(id -g)" -e JOB_ID=fuzz-1 -e ARTIFACTS_DIR=/artifacts \
    -v "${work:?}:/workspace:ro" -v "$PWD/fuzz-1:/artifacts" \
    spt-qa-native fuzz --engine afl --target /workspace/target --corpus /workspace/corpus --timeout 300
```

For libFuzzer, build with `--entrypoint clang` and
`-fsanitize=fuzzer,address,undefined`, and give `--engine libfuzzer`. For one
source file, `--build-source FILE` in place of `--target` does both steps.
`afl-gcc-fast`, `gcc` and `make` are there too. `cmake`, `ninja` and `git`
are not.

To fuzz for longer than an hour, mount a second folder that you can write to
and give its path as `--state-dir`. Then run the job again with `--resume`, the
same state folder and a new empty `ARTIFACTS_DIR`. For a dictionary there is
`--dictionary`, and for other options of the engine `--engine-arg`. A
libFuzzer campaign no longer ends with its first crash: give it a `--timeout`,
or `--stop-at-crash` to end it there. To set
variables for your program, start AFL++ directly. It then writes no SPT reports:

```bash
docker run --rm --network=none --user "$(id -u):$(id -g)" -e HOME=/tmp -e AFL_NO_UI=1 -e AFL_SKIP_CPUFREQ=1 \
    -e AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 -e MY_SETTING=1 \
    -v "${work:?}:/workspace:ro" -v "$PWD/fuzz-1:/artifacts" --entrypoint afl-fuzz \
    spt-qa-native -i /workspace/corpus -o /artifacts/afl-out -V 7200 -- /workspace/target @@
```

An experiment that ran `honggfuzz` itself does not convert: `qa-native` does
not have it. A harness for libFuzzer runs under AFL++ or libFuzzer instead.

## Image that qa-protocol replaces

`protocol-fuzzing` is no longer built. The Rocky Linux 8 image `qa-protocol`
does its work. `make qa-protocol` builds it on a connected host, and the
[SPT pack](docs/tasks/testing-pack.md) carries it to an offline one. The
commands below use a shorter name for it:

```bash
docker tag registry.internal/security-platform/spt-qa-protocol:latest spt-qa-protocol
```

| v0.1.2 command in `spt-protocol-fuzzing` | 1.0 command |
|---|---|
| `run-protocol-fuzzing` with its built-in target | `run --builtin-benign` |
| `run-protocol-fuzzing` or `run-boofuzz`, with `BOOFUZZ_SCRIPT` | `run --campaign FILE`. The script needs a [new form](docs/tasks/qa-rocky8.md#campaign-scripts) |
| `start-target` and `stop-target`, with `TARGET_START_CMD` | `run --target-script FILE` for a Python target. For any other, [`qa_protocol_target.py run`](docs/tasks/qa-rocky8.md#a-target-in-its-own-container) starts it in its own container and restarts it after a crash |
| `PROTOCOL_TARGET_HOST`, `PROTOCOL_TARGET_PORT`, `PROTOCOL_NAME` | `--host`, `--port`, `--protocol`. A host other than loopback also needs `--allow-non-loopback` |
| `capture-pcap`, with `PCAP_TIMEOUT` | `run --pcap`, for the whole campaign. It needs `--user 0:0`. As its own user the old image captured nothing either. `qa_protocol_target.py` refuses `--pcap`: [capture beside it](docs/tasks/qa-rocky8.md#look-at-traffic-by-hand). SPT also records the messages without a capture |
| `replay-boofuzz-case FILE` | `qa_protocol_target.py replay`, for a campaign whose target ran in its own container. It sends a finding's messages to a fresh target and says whether it fails again. To send one file: `socat -t 2 - TCP:HOST:PORT < FILE` |
| `emit-protocol-report` | None. `run` writes the report |
| `tshark` | None. [`tcpdump` and Scapy](docs/tasks/qa-rocky8.md#look-at-traffic-by-hand) are in the image. Open captures in Wireshark on another machine |
| `nc` | `socat` |
| `ps`, `ss`, `ip`, `killall`, `git`, `jq`, `wget`, `unzip` | None in this image |

What changes:

- A campaign script no longer opens connections or writes files. It defines
  `define_campaign(session, ctx)` and describes the messages. SPT connects,
  sends, records and reports.
- `JOB_ID` is required, and the output folder must be empty.
- Without `--timeout` or `--max-cases`, a campaign runs until you stop it or no
  case is left.
- Failed cases are findings in `tool-result.json` and in a SARIF file. The
  old report only counted them and left `findings` empty.
- `"${jobs[@]}" validate --smoke` no longer accepts `protocol-fuzzing`.
- The example pipeline `protocol-fuzzing.yaml` is removed.

## The Ubuntu base image

`spt-base` is no longer built. No SPT image uses Ubuntu as its base. An
image of your own that builds on it can use `spt-tools-base`, on Rocky
Linux 8.10, which has the same shared scripts, user and entrypoint:

- Install packages with `dnf`, not `apt-get`.
- `wget`, `unzip`, `perl`, `ps`, `diff`, `which`, `openssl` and the command
  `pip` are not installed. `pip3` is.
- The settings `DEBIAN_FRONTEND` and `PIP_BREAK_SYSTEM_PACKAGES` are gone.
- `make base` and the Compose service `base` are gone. Use `tools-base`, and
  `TOOLS_BASE_IMAGE` in place of `BASE_IMAGE` for `make`.

## Images that native-rocky8 replaces

`c-cpp-analysis`, `coverage-tools` and `harness-builder` are no longer built.
One Rocky Linux 8 image, `native-rocky8`, does their work, and also builds
and tests your project. `make native-rocky8` builds it on a connected host, and the
[SPT pack](docs/tasks/testing-pack.md) carries it to an offline one. The
commands below use a shorter name for it:

```bash
docker tag registry.internal/security-platform/spt-native-rocky8:latest spt-native-rocky8
```

| v0.1.2 command | 1.0 command |
|---|---|
| `run-analysis` in `spt-c-cpp-analysis`, with `CLANG_TIDY_CHECKS` | `analyze-source [--checks CHECKS]`. Without a `compile_commands.json` it fails, unless you add `--allow-missing-compile-commands` |
| `CPPCHECK_SEVERITY` | None. The old image ignored it |
| `bear make` in `spt-c-cpp-analysis` | [`build -- record-compile-commands make`](docs/tasks/native-build.md#record-compile_commandsjson) |
| `scan-build` in `spt-c-cpp-analysis` | None. `analyze-source` runs the same Clang analyzer checks (`clang-analyzer-*`) through clang-tidy, without the HTML report |
| `run-coverage-tools` in `spt-coverage-tools`, with `COVERAGE_ROOT` | `collect-coverage [--coverage-root SUBDIR]`. It fails without `.gcda` files, where the old image wrote an empty result |
| `gcovr`, `lcov`, `genhtml`, `llvm-cov` and `llvm-profdata` in `spt-coverage-tools` | None. The JSON, LCOV and Cobertura files are still written. Make HTML from `coverage.info` with `genhtml` on another machine |
| `run-harness-builder` in `spt-harness-builder`, with `HARNESS_ENGINE` | `qa-native fuzz --build-source FILE` builds and runs a harness. Copy a starting point from `images/native-rocky8/templates/` |
| `package-harness` in `spt-harness-builder` | `package-fixture` for unit-test harnesses. For fuzz builds, [`spt-fuzz-package`](docs/tasks/fuzz-build.md) |

For example, to check the project in `work`:

```bash
mkdir "$PWD/checks-1"
docker run --rm --network=none --user "$(id -u):$(id -g)" -e JOB_ID=checks-1 \
    -v "${work:?}:/workspace:ro" -v "$PWD/checks-1:/artifacts" \
    spt-native-rocky8 analyze-source
```

What changes:

- `compile_commands.json` must have been made with the project at
  `/workspace`, as in the old image. With other paths `analyze-source` fails.
- Results are in `results/native-ci/` in place of `results/c-cpp-analysis/`
  and `results/coverage-tools/`. Each job needs an empty output folder.
- `analyze-source` exits 1 when cppcheck or clang-tidy fails, for example on a
  file that Clang cannot parse. `run-analysis` wrote `failure` in its report
  and exited 0. Add `|| true` where a pipeline must go on.
- `native-rocky8` has no `git`, which `harness-builder` had.
- cppcheck runs its warning, style, performance and portability checks. The
  old image used `--enable=all`, which also lists unused functions and
  missing headers.
- `coverage.xml` has line counts only. The old one also had branches.
- Coverage comes from GCC builds, with the `gcov` of the GCC that built them.
  Build the project on Rocky Linux 8 with GCC 8.5 or 16. Files from another
  GCC version are refused.
- `"${jobs[@]}" validate --smoke` no longer accepts `c-cpp-analysis`,
  `coverage-tools`, `harness-builder-afl` or `harness-builder-libfuzzer`.

## Images that ghidra-reader replaces

`ghidra-base`, `ghidra-exporter` and `ghidra-mcp` are no longer built. One
Rocky Linux 8 image, `ghidra-reader`, does their work with Ghidra 12.2 and
Java 25. The old images had Ghidra 12.0.4 and Java 21. The
[SPT pack](docs/tasks/testing-pack.md) carries it, and
`make ghidra-reader` [builds it](docs/tasks/ghidra-reader.md#build-it).
A copy of an old image that you changed at your site keeps working. SPT no
longer builds the images that it starts from, so keep those too.

| v0.1.2 command | 1.0 command |
|---|---|
| `analyzeHeadless` in `spt-ghidra-base` or `spt-ghidra-mcp` | [Run Ghidra directly](#run-your-own-ghidra-script) in `ghidra-reader` |
| `run-ghidra-exporter` with `GHIDRA_EXPORT_MODE=headless-basic` | `analyze FILE --output DIR` |
| `run-ghidra-exporter` with `GHIDRA_EXPORT_MODE=direct-script` and `GHIDRA_POST_SCRIPT` | `run-script FILE --output DIR --script-dir DIR --post-script NAME.java` |
| `run-ghidra-exporter` with `GHIDRA_EXPORT_MODE=mcp-scripted` | `export`. The old mode only checked that a port answered, and exported nothing |
| `run-ghidra-mcp` with `GHIDRA_MCP_MODE=headless` | `headless --project-dir DIR`, for a local project only |
| `run-ghidra-mcp` with `GHIDRA_MCP_MODE=bridge` | `bridge --url URL`, for an address on the same host only |
| `run-ghidra-mcp` in its default `smoke` mode | `doctor` |

To read programs on a Ghidra Server, use [the read-only `mcp`
session](docs/tasks/ghidra-server.md). There is no command that writes to a
server. The commands for local files are in
[local Ghidra workflows](docs/tasks/ghidra-local.md).

`ghidra-base` and `ghidra-exporter` could not start Ghidra as SPT built them.
They had only a Java runtime, and Ghidra stops without a full JDK. The
exporter still exited 0, with `status` set to `failure` in its job report.

What changes for `ghidra-exporter`:

- Name one file. The old image also took a folder and used the first
  executable file in it.
- There is no time limit, where it was 120 seconds. Set one with `--timeout`. It
  now also covers your script: the import, the analysis and the script together
  get an hour more, and then the job stops with an error. To end a script that
  hangs, stop the container.
- A file over 128 MiB is refused unless you give `--max-file-mib`, up to 1024.
- `--script-dir` must hold the script. To run one of Ghidra's own scripts,
  copy it there first.
- A failed run exits 1, also when only your script fails.
- Results are directly in the output folder, not in
  `results/ghidra-exporter/`. Ghidra's log is `raw/analyzeHeadless.log`.

What changes for `ghidra-mcp`:

- `headless` always needs a token. It writes one to `.spt-headless-token` in
  the project folder unless you give `--auth-token-file` or set
  `GHIDRA_MCP_AUTH_TOKEN`.
- `--bind` and `--port` replace `GHIDRA_MCP_BIND_ADDRESS` and
  `GHIDRA_MCP_PORT`. An address outside the host needs `--allow-non-loopback`.
- Scripts need `--allow-scripts`. The variable `GHIDRA_MCP_ALLOW_SCRIPTS` has
  no effect.
- Java gets 2 GiB, not 4. Set it with `--heap-mb`. `JAVA_OPTS` has no effect.
- `bridge` speaks MCP over standard input and output only, not HTTP or SSE.

The Make targets and Compose services of the three images are removed. So are
the Make variables `GHIDRA_VERSION`, `GHIDRA_DATE`, `GHIDRA_MCP_REPO` and
`GHIDRA_MCP_REF`, and the `--smoke` name `ghidra-mcp` of
`"${jobs[@]}" validate`.

### Run your own Ghidra script

`run-script` takes one Java script from your folder. Any script works. There
is no fixed list. Let the script write its files to a path that you pass with
`--script-arg`:

```bash
mkdir out
docker run --rm --pull=never --network=none --read-only --user "$(id -u):$(id -g)" \
    --cap-drop=ALL --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \
    -v "$PWD/sample:/sample:ro" -v "$PWD/scripts:/scripts:ro" -v "$PWD/out:/artifacts" \
    "$image" run-script /sample/program --output /artifacts \
    --script-dir /scripts --post-script ListFns.java --script-arg /artifacts/functions.txt
```

**A script that fails ends the command with exit status 1.** The reason is
in `out/raw/analyzeHeadless.log`, after `SCRIPT ERROR`.

`run-script` copies only the named script. It cannot use a second class file
from your folder, run a script before the analysis, run several scripts, or
pass an argument that starts with `-`. For those, start Ghidra directly:

```bash
docker run --rm --pull=never --network=none --read-only --user "$(id -u):$(id -g)" \
    --cap-drop=ALL --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \
    -e HOME=/tmp -e JAVA_TOOL_OPTIONS=-Duser.home=/tmp \
    -v "$PWD/sample:/sample:ro" -v "$PWD/scripts:/scripts:ro" -v "$PWD/out:/artifacts" \
    --entrypoint /opt/ghidra/support/analyzeHeadless \
    "$image" /tmp project -import /sample/program -scriptPath /scripts \
    -preScript Before.java -postScript ListFns.java /artifacts/functions.txt -deleteProject
```

This way writes no SPT reports. With rootless Podman, use `podman` and
`--userns=keep-id:uid=1001,gid=1001` in place of `docker` and `--user`, and
add `,Z` to each `-v`.

To go on with a project that an old image saved, work on a copy, because
Ghidra 12.2 changes it. Ghidra opens a project only for the user who made it,
and in the old images that was `spt`. In the command above, use
`JAVA_TOOL_OPTIONS="-Duser.home=/tmp -Duser.name=spt"`, mount the folder of
the project with `-v "$PWD/projects:/projects"`, and replace
`/tmp project -import /sample/program` with
`/projects NAME -process PROGRAM`. **Leave out `-deleteProject`.**
To keep the saved analysis as it is, add `-noanalysis`.

- **Python scripts do not run** in either way, although `run-script` accepts
  a `.py` name. They need PyGhidra, which the image does not have. The old
  images could not run them either. Rewrite them in Java.
- A script can need a change for Ghidra 12.2.

## Replay results

`qa-native replay` writes a `crash_key` and a `comparison` for each input,
and fills `matched_prior_crash` and `signature_changed`, which v0.1.2 left
false. In builds of `main` before 1.0 its `matched_prior_crash` was true for
every input that crashed. It is now true only if the crash is the same as in
the file given with `--baseline`. To see whether an input crashed, read
`status`. The `summary` of its `fuzz` and `replay` jobs counted crashes and
now counts findings: several crashes of one bug are one finding, and an
error that did not stop the program is one too. See
[compare a replay with an earlier job](docs/tasks/crash-key.md#compare-a-replay-with-an-earlier-job).

## Removed with no replacement

### Semgrep, YARA, CodeQL and angr

These images have no known users, so SPT no longer builds them.

| v0.1.2 | 1.0 |
|---|---|
| `run-semgrep` in `spt-semgrep`, and the starter rules in `rules/semgrep/` | Removed |
| `run-yara` in `spt-yara` | Removed |
| `run-codeql` in `spt-codeql`, and the starter queries in `queries/codeql/` | Removed |
| `run-symbolic` in `spt-symbolic`, which ran angr | Removed |
| `make semgrep`, `make yara`, `make codeql` and `make symbolic`, and the Compose services | Removed |
| `yara-rules/`, `semgrep-rules/` and `codeql-packs/` in data bundles, set with `YARA_*`, `SEMGREP_RULES_REPO_URL` and `CODEQL_*` | Removed. `make data-fetch` no longer fetches them |
| The rule check in `make lint`, which needed Semgrep | Removed |

If you still need one of them:

- Run the tool outside SPT. To get its results in SPT's format, save the
  report as `semgrep.json` or as SARIF and use `"${jobs[@]}" convert`. It
  still reads both. See [convert saved
  reports](docs/tasks/file-conversion.md).
- For YARA from Python, install `yara-python` with pip.
- The starter rules, queries and image recipes are in the
  [v0.1.2 source](https://github.com/JonSmithTLT/security-platform-toolchain/tree/v0.1.2).
- Delete the three rule folders from your own data folder. Nothing reads
  them any more.

If you installed components from a later build, the `report-directory`
file job without them is revision 11 or higher. `"${jobs[@]}" validate --smoke` no longer
accepts `semgrep`, `yara` or `symbolic`.

### Images, data and commands that are gone

These were removed because nothing in SPT used their results any more, or
because they no longer worked. Keep the v0.1.2 media if you need one.

| v0.1.2 | What to use |
|---|---|
| Images `spt-intel-ingest` and `spt-rag-indexer` | The [always-running search](docs/tasks/program-search.md) finds text in documents, source and Ghidra exports. It has no import for the old files: point it at the documents |
| Image `spt-eval-runner` | None |
| Image `spt-dependency-review`, and the CVE index: `make cve-index`, `make cve-index-smoke`, `make cve-api` | [`run-osv-scanner` and `run-image-scanner`](docs/images/scanners.md), which compare versions and not only names |
| `make bundle`, `make load-bundle`, `make verify-offline` and every `make release-…` command | [`make testing-pack`](docs/tasks/testing-pack.md) |
| The checks `scripts/qualify…py`, the smoke scripts and the test programs in `examples/` | [`tests/containers/`](tests/containers/README.md) and `tests/fixtures/`. `make functional-smoke`, `make frontend-npm-smoke` and `make test-normalizers` work as before |
| `make data-bundle`, `data-bundle-sanitized`, `data-delta-bundle` and `data-bundle-sign` | The SPT pack carries the Grype and OSV databases in a folder of their own |
| Data from NVD, CWE, CAPEC, ATT&CK, CISA KEV, EPSS, the GitHub advisories and vendors | None. Only the CVE index and the old data bundle read it. OSV has the GitHub advisories |
| `make pipeline-…` and the examples in `examples/{pipelines,jenkins,cron,docker-compose,mcp}` | Start an image from your own CI as [its page](docs/images/README.md) shows. For agents, use the [always-running servers](docs/tasks/mcp-servers.md) |
| Python wheel groups other than `core-python` | Download the packages with pip on a connected machine |

### GitNexus

GitNexus is removed. Its licence is noncommercial, and the LadybugDB
search extensions it needs can no longer be fetched. SPT has
[no call graph](KNOWN_LIMITATIONS.md#no-call-graph).

| v0.1.2 | 1.0 |
|---|---|
| `run-gitnexus` in `spt-gitnexus`, with `GITNEXUS_MODE` | Removed. Make and Compose have no target for it |
| `make gitnexus`, `make gitnexus-ladybug-smoke` and `make gitnexus-git-smoke` | Removed. The two smoke scripts were never shipped, so those targets could not run |
| LadybugDB extensions under `ladybug-extensions/` in data bundles, set with `LADYBUG_EXTENSION*` | Removed. `make data-fetch` no longer fetches them |

Instead:

- For exact text, use [source-search](docs/tasks/source-search.md).
- For the callers of a C function and the uses of a field, use
  [source tracing](docs/tasks/source-trace.md).
- For other languages and for impact, search names with the `search_source` agent
  tool, follow a function with `git log -L`, and compare two commits
  with the `diff` command of the
  [`source-diff`](docs/tasks/file-diff.md) file job
  (`"${jobs[@]}" diff`). These read Git text only. None of them proves
  a call.

Later builds added the call checks `source_calls`, `source_readiness`
and `source_prepared`, and the `--smoke gitnexus` option of
`"${jobs[@]}" validate`. They are removed too. The `source-search` component is gone too: use the
[always-running server](docs/tasks/mcp-servers.md) or [the command](docs/tasks/source-search.md).

## Python 3.12

Nothing needs CPython 3.11 any more. Commands that run on your machine without
an image still accept it.

### Wheelhouse and `python-runtime`

Both images are removed.

| v0.1.2 | 1.0 |
|---|---|
| `spt-python-wheelhouse-py311`, CPython 3.11 wheels | `scripts/fetch_wheelhouse.py` downloads the CPython 3.12 wheels of `core-python`. The other groups are gone. Wheels tagged `cp311-cp311` do not install on 3.12 |
| `spt-python-runtime`, for file jobs | [`spt-search`](images/search/README.md). It has the same `core-python` packages, on Rocky Linux 8 with CPython 3.12, and it also runs the search servers |
| `spt-python-runtime`, as the base of your own images | Start from `spt-tools-base` and install the packages that you need |
| The group `api-future-fastapi`, with `orjson` | Removed. `core-python` has `pydantic_core.to_json` and `from_json`. If you still need `orjson`, install `orjson<3.12` from your own index, because 3.12 and 3.13 add a second heap overflow |

- **Delete the old wheels.** Nothing reads `python-wheels/py311` in your
  data folder any more.
- **Check glibc on the target.** The wheels need glibc 2.28 or newer, such
  as Rocky Linux 8. The v0.1.2 wheels needed 2.17.
- **Build your own images again** if they start from `python-runtime`.
  Python 3.12 has no `distutils` module, and a new environment has no
  `setuptools` or `wheel`. Use `dnf` in place of `apt-get`,
  with Rocky's package names.

### `native-rocky8` and `qa-native`

v0.1.2 had no Rocky 8 images. For them, "Before" is an earlier build from
`main`.

| Subject | Before | 1.0 |
|---|---|---|
| Project images built on `native-rocky8` | Call `python3.11` | Call `python3.12` |
| Type of `.md` and `.markdown` files in the `manifest.json` that `qa-native` writes | `application/octet-stream` | `text/markdown` |
| Type of `.rst` files in that `manifest.json` | `application/octet-stream` | `text/x-rst` |
| Type of `.js` and `.mjs` files in that `manifest.json` | `application/javascript` | `text/javascript` |

`native-rocky8` and `qa-native` no longer contain `python3.11`. In a
[project image](docs/tasks/native-build.md#make-a-project-image), and in
scripts that run inside one of these images:

- **Change the command name.** The image build stops with
  `python3.11: command not found` if a `RUN` line still calls it. Build
  mode ends with exit 127 when it cannot find its command. A shell script
  without `set -e` prints `python3.11: command not found` and goes on, so
  it can still end with exit 0.
- **Create tool environments again** with `python3.12 -m venv`. Get
  compiled wheels for CPython 3.12: a `cp311-cp311` wheel does not
  install.
- **Name `setuptools` if a tool needs it.** An environment made with
  `python3.12 -m venv` has only `pip`. Python 3.12 also has no
  `distutils` module.
- **To stay on 3.11 for now,** install the `python3.11` package with `dnf`
  in your project image, in each stage that uses it.

### Delivered components and file jobs

v0.1.2 had no components. For them, "Before" is an earlier build from
`main`. The guides of the Ghidra reader and the frontend images now use
`python3.12` on the host. The frontend images are the same as before.

A Ghidra reader built from this version has a new build fingerprint and tag,
because the manifest command in it changed. It cannot
[continue a checkpoint](docs/tasks/ghidra-recovery.md) of an earlier build, so
finish running exports with the old image first.

| Subject | Before | 1.0 |
|---|---|---|
| Python on the receiving machine | CPython 3.11 | CPython 3.12. Setup with another version stops with the error code `PYTHON` and writes nothing |
| glibc on the receiving machine | 2.17 or newer | 2.28 or newer, such as Rocky Linux 8 |
| `reporting` | Revision 1 or 2 | Revision 3, with wheels for 3.12 |
| File job components | Need `reporting` 1 or 2 | Each has a higher revision (`report-directory` 14, `report-convert` 6, the others 4) and needs `reporting` 3 |
| `documents`, `qa-checks`, `candidate-lookup`, `saved-jobs`, `source-search`, `ghidra-reader`, `frontend-build`, `frontend-browser`, `runtime-wheels`, `research-wheels`, `rag-wheels` | Components of their own | Gone. The images travel in the [SPT pack](docs/tasks/testing-pack.md) |
| Type of `.md`, `.rst` and `.js` files in a `manifest.json` | Depended on the Python version and the machine | Always `text/markdown`, `text/x-rst` and `text/javascript` |

- **Install Python 3.12 first.** On Rocky Linux 8, install the `python3.12`
  and `python3.12-pip` packages with `dnf`.
- **Install beside the old components, not over them.** Use a new folder
  and a new environment, and keep the old ones until your checks pass. See
  [upgrade an earlier installation](docs/tasks/file-jobs.md#upgrade-an-earlier-installation).
- **Build `spt-search` in place of the offline Python parent.**
  `make python-runtime-offline` and `scripts/build_python_runtime.py` are
  gone. See [the offline build](docs/tasks/offline-search-image.md), which
  is written for Docker only.

If you installed file jobs from an earlier build of 1.0 and `update` ends in
`VERSION_CONFLICT`, choose a new folder with `--root`, or move `~/.spt` away,
and run `init` again.

## The login of a Ghidra Server

SPT now asks for the login and keeps it in Docker's own storage. A folder with
`server.json`, `password` and `ca.crt` still works for single commands.

| Earlier | Now |
|---|---|
| `mcp-servers/setup.py --ghidra FOLDER` used the folder each time | Takes the login over once and offers to delete the plain password. Later, give `--ghidra` without a folder |
| A password file that other users can read worked | The reader stops with `PASSWORD_EXPOSED`. Run `chmod 700` on the folder, or [let SPT keep the login](docs/tasks/ghidra-server.md#where-the-login-is-kept) |
| The always-running server used your user and group | It uses your user and the group `60999` |

## Ghidra reader results

v0.1.2 had no Ghidra reader. This section is for callers of the reader
preview builds from `main`. Candidate `0.5.0-dev.1` steps the MCP result
schema from `spt.tool-result/1` to `spt.tool-result/2`. Candidate
`0.6.0-dev.1` changes `struct_layout` and keeps `/2`. Both can break a caller of an earlier candidate.
Candidate `0.12.0-dev.1` puts all tools in plain `mcp` and removes the
options `--research` and `--with-data`. Candidate `0.13.0-dev.1` answers in
[the one form of all SPT answers](docs/tasks/answers.md).
See [structured results](docs/contributing/ghidra-results.md).

| Change | From candidate | Earlier candidates | Now |
|---|---|---|---|
| `schema` value | `0.5.0-dev.1` | `spt.tool-result/1` | `spt.tool-result/2` |
| `error` keys | `0.5.0-dev.1` | `code` only | `code`, `session` (`open` or `ended`) and, on some errors, `reason`, a fixed sub-code |
| Session after an error | `0.5.0-dev.1` | Most errors ended it | Some errors keep it, for example an answered upstream error on a read route or a program with more than one address space |
| `repositories` or `browse` list cut short upstream | `0.5.0-dev.1` | An error | Status `truncated` with MCP `isError` false, the rows that came back and page `{"returned": N, "total": null, "truncated_by": "upstream"}` |
| `defined_data` past 4,096 blocks | `0.5.0-dev.1` | `DATA_BLOCK_LIMIT` | Pages through every block. `DATA_BLOCK_LIMIT` is no longer returned |
| Local `analyze` | `0.5.0-dev.1` | No timeout field | `analysis_timed_out` |
| `struct_layout` record keys | `0.6.0-dev.1` | No field count | Every record has `field_total` and `fields_complete`. Both are required |
| `struct_layout` over 256 fields | `0.6.0-dev.1` | Refused with `UNSUPPORTED_LAYOUT` | Status `ok` with one page of fields. `page.next_cursor` continues it |
| Options of `mcp` | `0.12.0-dev.1` | `--research` and `--with-data` added tools | Both are gone. `mcp` always offers every tool. Remove the option from your client, or `mcp` stops with a usage error |
| Advertised output schemas | `0.12.0-dev.1` | A full schema for each tool | One short schema for all tools. Replies are unchanged, and the reader still checks each against its full schema |
| Open programs | `0.12.0-dev.1` | 2 | 4 |
| Java memory of `mcp` | `0.12.0-dev.1` | 768 MB | 2048 MB. Set it with `--heap-mb` |
| Suggested `/tmp` size | `0.12.0-dev.1` | 768 MB | 1 GB |
| `program_info`, `find_function`, `at_address` | `0.9.0-dev.1` | Not available | Experimental. They [find functions](docs/tasks/ghidra-research.md#find-functions) by name or from a crash trace |
| `read_function`, `calls`, `references`, `find_string` | `0.12.0-dev.1` | Not available | Experimental. They [read and follow code](docs/tasks/ghidra-research.md#read-and-follow-code) |
| `find_global`, `find_field`, `find_type`, `find_number`, `read_data`, `field_accesses` | `0.12.0-dev.1` | Not available | Experimental. They [find data and follow a field of a global](docs/tasks/ghidra-globals.md) |
| Local project | `0.10.0-dev.1` | Not available | Experimental, with `mcp --local-project`. It [reads a project on disk](docs/tasks/ghidra-local.md#read-a-local-project-with-an-agent) without a server. `source` then has other keys |
| Form of every answer | `0.13.0-dev.1` | `spt.tool-result/2`, and `result` for the other commands | [`spt.answer/1`](docs/tasks/answers.md), for the tools and for every command. `records` is `data.rows`, and `source` is `data.source`. In a research tool, `records[0].rows` is `data.rows`, and the other keys are in `data` too. `query`, `basis`, `tool` and `kind` are gone |
| The next page | `0.13.0-dev.1` | `page.next_offset`, `page.next_cursor` or `more.next.arguments` | `next` has all arguments. The totals are in `data.total` |
| What is not known | `0.13.0-dev.1` | `unknown` with a `fact` and a `reason`, and `answer` | `gaps` with a `code`, which is the reason in capitals, and `status`: `empty` for `none`, and `unknown` or `partial` with gaps |
| A list that Ghidra cut short | `0.13.0-dev.1` | `truncated` | `partial` with the gap `UPSTREAM_CAP` |
| `error` | `0.13.0-dev.1` | A `message` on some | Always a `message` and `retry` |
| A tool that does not exist | `0.13.0-dev.1` | Only the text `UNKNOWN_TOOL` | An answer with this code |
| Tools without MCP | `0.13.0-dev.1` | Not available | [`/v1/TOOL`](docs/tasks/ghidra-server.md#ask-from-a-program) on the always-running server |

What a caller must do:

- **Read [the one form of all answers](docs/tasks/answers.md)** in place of
  `spt.tool-result/2`.
- **Check `status`, not only `isError`.** A `partial` list is not
  complete. Never treat it as complete.
- **Read `error.session`.** Reopen programs only when it is `ended`, or when
  `retry` is `restart`.
- **Check `fields_complete` on `struct_layout`.** On a large structure,
  an `ok` reply holds one page of fields. To read it all, follow
  `next` until it is null. See
  [compare data in two saved programs](docs/tasks/ghidra-data.md#more-than-256-fields).

To roll back, go back to an earlier reader delivery. Candidate
`0.12.0-dev.1` returns `spt.tool-result/2` and has the same tools.
`0.9.0-dev.1` cannot read a local project.
`0.5.0-dev.1` returns `/2` without the `struct_layout` changes. Earlier
ones return `/1`.

## From 1.0.0-rc.1 to rc.2: one form for all answers

A site or a script that reads these answers has to change its reader once. rc.2 gives them in
[one form with seven keys](docs/tasks/answers.md), and no longer in the old one. The answers of
the scans and the file jobs are as before.

| What | rc.1 | rc.2 |
|---|---|---|
| Answers of `spt-search`, its HTTP paths and `program_search` | `status`, `result`, `error` | The seven keys. What was in `result` is in `data` |
| `status` of a good answer there | `ok` | `ok`, `partial`, `empty`, `unknown` or `running` |
| `next_cursor`, `next_offset` | In `result` | Gone. `next` has all arguments of the next page |
| `incomplete`, `links_incomplete`, `not_indexed_yet`, `not_checked` | In `result` | Gone. `gaps` has `TOO_MANY_HITS`, `LINKS_LEFT_OUT`, `NOT_INDEXED_YET` and `NOT_CHECKED` |
| `done`, `total` and `error` of `/v1/import` and `/v1/job` | In `result` | `data.progress` while the import waits or runs, and `error` of the answer |
| Result of `program_search import` and `remove` | One collection | `data.collections`, a list with one, as with `import-files` |
| Answers of `trace_source`, `source_trace` and `source_search` | `status`, `result`, `error` | The seven keys. What was in `result` is in `data`, and `result.gaps` in `gaps` |
| `result.page` there | `offset`, `returned`, `total`, `next_cursor` | `data.total`, and `next` with all arguments of the next page |
| Status `ambiguous` of a trace | A status | The error `NAME_AMBIGUOUS`, with the `candidates` in `data` |
| Status `ok` of a trace with gaps, or of a search that left files out | `ok` | `partial` |
| Status `empty` of a search that left files out, such as binary ones | `empty` | `unknown`. `empty` now means that everything was searched |
| `list_repositories` | `repositories` and `skipped` at the top | In `data` |
| Questions to `spt-source` from a program | Only MCP | Also `/v1/search_source`, `/v1/trace_source` and `/v1/list_repositories` |
| Answers of `spt-ghidra`, and of `repositories`, `browse` and `read` | `spt.tool-result/2`: `records`, `page`, `unknown`, `more` | The seven keys. [What went where](#ghidra-reader-results) |
| Questions to `spt-ghidra` from a program | Only MCP | Also each tool at `/v1/TOOL` |
| Answers of the other commands of the reader image, such as `export-verbose`, `analyze` and `doctor` | `status`, `result`, `error` | The seven keys. What was in `result` is in `data` |
| `status` of an export that lacks something, or of an `analyze` that left something out | `ok` | `partial`. An export that ran to its end has `error` null and exit code 0 |
| `result.check.findings` of an export, and `result.findings` of `check-export` | `level`, `code`, `count`, `text` | In `gaps`, with the code in capitals and `text` as `message`. `check.json` in the export is as before |
| `heartbeat.json` of an export, and its lines on standard error | `spt.ghidra-verbose-heartbeat/1-draft`: `phase`, `step` and `progress` at the top | The seven keys with `status` `running`. `phase` is in `data`, `step` is `data.progress`, and `progress` is `data.records`. The last one has the end of the export |
| Codes `import_failed`, `batch_failed` and `runtime_failed` of the reader | Small letters | Capitals |
| Wrong options of the reader | Only a usage text | Also an answer with `INVALID_ARGUMENTS`, if standard output is no terminal |
| `/v1/health` and `server_status` | `spt.server-health/1`, the fields at the top | `spt.server-health/2`, the same fields in `data`, and `details_problem` |
| `spt servers --json` | The servers by name | The servers by name in `data.servers` |
| A request that a server refuses, such as one without the token | `{"error": "text"}` | The seven keys, with a code such as `WRONG_TOKEN` |
| `job-report.json` of fuzzing, replays, builds and tests, and its line on standard output | The facts at the top | The seven keys. The facts are in `data`, under the same names |
| `job_id`, `stage`, `timestamp`, `duration_seconds`, `exit_code`, `message` there | At the top | In `data.job`: `id`, `stage`, `started_at`, `seconds`, `exit_code`, `message` |
| `status` there | `success`, `failure` or `error` | `ok` or `partial`, or `error`. A replay whose inputs still crash has `error` null and exit code 1. Failed tests are the error `TESTS_FAILED` |
| `error_code` there | At the top, and missing for builds | `error.code`, for every job that failed |
| What such a job could not do | Only in words, or in its other files | Also in `gaps`, each with a code |
| Wrong options, or an output folder that is not empty | Only a text | Also an answer on standard output, if that is no terminal |
| `heartbeat.json` and `--heartbeat-file` of these jobs | The numbers at the top, and `finished` | The numbers in `data`. `finished` is gone: `status` is `running` until the end. `data.progress` has the step and how far it is |
| `doctor` of `qa-native` and `qa-protocol` | The facts at the top | In `data` |
| `qa_protocol_target.py` if the report of the fuzzer cannot be read | Exit code 0 | Exit code 1 and the error `REPORT_UNREADABLE` |
| `file_jobs.py validate` of a job of rc.2 | | Needs `report-directory` 13 |
| File job components | `report-convert` 4, `report-directory` 11 | `report-convert` 6, `report-directory` 14. `spt update` offers both |

HTTP status codes and the other exit codes are as before.

## From 1.0.0-rc.1 to rc.2: building images

This is only for people who build SPT's images themselves. The finished images are used as before.
All of them now start from one updated Rocky Linux 8, [`tools-base`](images/tools-base/README.md).

| What | rc.1 | rc.2 |
|---|---|---|
| Build one image from its recipe | `docker build -f images/native-rocky8/Dockerfile .` | `make native-rocky8`. It first builds the images that this one starts from |
| Another Rocky base for `native-rocky8` or `qa-native` | `--build-arg ROCKY_IMAGE=...` | `--build-arg COMPILERS_IMAGE=...`, with [the image `spt-compilers`](docs/tasks/offline-image-maintenance.md#put-the-compilers-in-the-local-registry) |
| Image in the pack for rebuilding those two | `rockylinux` | `compilers` |
| Python that builds the Ghidra reader | `python3.11` | `python3.12` |
| Python inside `ghidra-reader` and `qa-protocol` | 3.11 | 3.12. A protocol campaign from rc.1 goes on in rc.2, but not the other way round |
| Base of the Ghidra reader | `images/ghidra-reader/Dockerfile.base` | `images/tools-base/Dockerfile`. `make ghidra-reader` builds it |
| Lists in the Ghidra reader | `/opt/spt/rocky8-base-rpms.txt` and `rocky8-base-repos.txt` | `/opt/spt/tools-base-rpms.txt` and `tools-base-repos.txt` |
| `VOLUME /artifacts` in `spt-tools-base` | Yes | No. Add the line to your own image if you rely on it. `search` and `scanners` still have it |
