# Rocky Linux 8.10 QA (`qa-native` and `qa-protocol`)

Phase 12 P7 adds two opt-in Rocky Linux 8.10 images that cover the Group H QA workflows (IDs `25`–`29`) without altering any legacy Dockerfiles or the 26-name `Makefile` default:

| Image | Recipe | Covers | Key contents |
|---|---|---|---|
| `qa-native` | `images/fuzzing/Dockerfile.rocky8` | `25 fuzzing`, `27 crash-triage`, `28 replay-runner`, `29 corpus-tools` | Rocky 8.10 `clang`/`compiler-rt` (libFuzzer), pinned AFL++ `v5.03c` (LLVM mode and GCC 8.5 plugin), `gdb` 17 (`gcc-toolset-16-gdb`), `valgrind`, `strace`, stdlib `commands/qa_tools.py` |
| `qa-protocol` | `images/protocol-fuzzing/Dockerfile.rocky8` | `26 protocol-fuzzing` | Isolated `/opt/spt/venv` with `boofuzz==0.4.2` and `scapy==2.8.0`, `socat`, `sqlite`, `tcpdump`, stdlib `commands/qa_tools.py` |

## Building

Build both images with the repository root as context. Each first upgrades the packages of the pinned Rocky base, so it gets Rocky's current fixes, and lists what it installed in `/opt/spt/qa-native-rpms.txt` or `/opt/spt/qa-protocol-rpms.txt`. Compare two builds with `diff`. The upgraded files sit in a layer above the base's own copies, so in December 2026 the upgrade added about 160 MB to each of them, and to the Rocky base image (`images/base/Dockerfile.rocky8`). Like the [build image](offline-image-maintenance.md), each takes the site's dnf repository files with `--build-context site-repos=DIR` and names the repositories it used in `/opt/spt/qa-native-repos.txt` or `/opt/spt/qa-protocol-repos.txt`. Only dnf reads them: `qa-native` still downloads AFL++ from GitHub, and `qa-protocol` installs Boofuzz and Scapy from PyPI. The recipes need BuildKit (Docker 23 or later) or `podman build`.

`qa-native` takes gdb 17 from `gcc-toolset-16-gdb`. It installs under `/opt/rh/gcc-toolset-16`, off `PATH`, so the image links it to `/usr/local/bin/gdb`. Rocky's own gdb 8.2 is not installed.

`qa-native` compiles AFL++ against `llvm-devel` and removes it in the same layer, together with the packages it pulled in (`llvm-static`, `llvm-test`, `llvm-googletest`, `libzstd-devel` and `cmake-filesystem` on Rocky 8.10). Only the AFL++ build needs them. The main `RUN` of each image sets `pipefail` itself, because Podman ignores `SHELL` when it writes OCI images.

On the measured Rocky Linux 8.10 builder, rootless Podman 4.9 committed layers through `fuse-overlayfs` and briefly held about four copies of the largest layer. Measured peaks were 4.4 GB for `qa-native` and 0.7 GB for `qa-protocol`, with the base image already present. Keep at least 6 GB and 1.5 GB free for Podman's storage and `TMPDIR` together. If `~/.local/share/containers` sits on a small `/home`, pass `--root` and `--runroot`, and set `TMPDIR`, to a larger filesystem. On that builder, a `storage.conf` named by `CONTAINERS_STORAGE_CONF` did not move rootless Podman's store through `graphroot` alone: set `rootless_storage_path` too, and check the result with `podman info --format '{{.Store.GraphRoot}}'`.

## Engines and expansion

`ENGINE_REGISTRY` in `commands/qa_tools.py` keeps engine dispatch extensible:

- **`libfuzzer`** (`first-class`): Rocky 8.10 `clang` + `compiler-rt` (`-fsanitize=fuzzer,address,undefined`).
- **`afl`** (`first-class`): Pinned AFL++ `v5.03c` (`dbaf11913c1b2702dee5b4d3dcfffd52f1defe50`, SHA-256 verified at build time). Targets are built with `afl-clang-fast` (LLVM mode) or, for code that only builds with GCC, `afl-gcc-fast` / `afl-g++-fast` (the GCC plugin, built against Rocky's GCC 8.5).
- **`honggfuzz`** (`deferred`): Kept in the registry so future engines can be added cleanly; requesting it returns exit code `2` with `error_code: "ENGINE_DEFERRED"`.

`fuzz --build-source` keeps the binary it built and ran at `results/fuzzing/evidence/target/<engine>_target` (mode `0700`). `fuzz-campaign.json` names it in `built_target`, and `target_sha256` is its SHA-256. `built_target` is the path inside the job that built it. To reproduce a finding against the same bytes in a later job, mount the fuzz job's output (for example read-only at `/workspace`) and pass `/workspace/results/fuzzing/evidence/target/<engine>_target` to `triage-log --binary` or `replay --target`. Both run it in place, so on a `noexec` mount copy it to an executable directory first. The paths in `replay_commands` are relative to `results/fuzzing/evidence`. With `--target`, `built_target` is `null`, nothing is copied, and `replay_commands` holds bare file names. `--build-source` works with `--resume`: the same image and the same source, mounted at the same path, give the same binary, unless the code uses `__DATE__`, `__TIME__` or `__TIMESTAMP__`. When the binary differs, for example after a change to the source, its path or the image's compiler, the resume is refused (`RESUME_MISMATCH`); to continue the old campaign, pass the binary kept by the first job with `--target`.

## Optional QA commands (`qa-native`)

- **`triage-log`** (`27`): Deterministic parser for ASan, UBSan, TSan, MSan, Valgrind, and signal crash logs. Distinguishes `parsed`, `malformed` (empty / binary null bytes), and `unrecognized`. Emits an explicit `reproduction` object (`not_attempted`, `reproduced`, `not_reproduced`, `timeout`, or `execution_error`). A reproduced crash then runs once more under gdb, and the `debugger` object keeps where it stopped: `status` (`captured`, `no_stop`, `timeout`, `unavailable`, `execution_error` or `not_attempted`), `signal`, `top_frame` and up to 64 `frames`. gdb writes its own output to `raw/gdb.log` through its logging file; the target's output under gdb goes to `raw/gdb-run.log`. So a target that prints lines shaped like gdb's, for example by echoing a crafted input, cannot pass them off as gdb's stop line or backtrace, even from a child it forked. This guards against what the target prints, not against a target that opens `raw/gdb.log` by name and writes to it. gdb runs in batch mode with no init files, no scripts loaded from the binary and no debuginfod. Its result never changes the job's status, the frames read from the log or the hashes. `--no-gdb` skips it. A stopped job (`SIGTERM` or Ctrl-C) ends the gdb run within 5 seconds; the reproduction run before it still runs to its end or to `--repro-timeout`. gdb detaches any process the target forks, so a timed-out gdb run can leave those processes running; in the one-shot container they end with the job, but on a host run they do not. triage-log uses gcc-toolset-16's gdb when it is installed, else the first `gdb` on `PATH`. Never swallows reproduction failures with `|| true`. Scheduling and model-assisted review remain in the downstream orchestrator, outside SPT.
- **`replay`** (`28`): Replays every regular non-symlink file in `--cases` against `--target` (optional `--valgrind`). Emits a 1:1 entry per case in `replay-result.json`, distinguishing `fixed`, `still_repro`, and `environment_error` (including timeouts and zero-case directories).
- **`fixtures`** (`29`): Supports `--mode deduplicate`, `--mode merge`, and `--mode minimise` (`afl-cmin`). Operates on copies, disambiguates filename collisions deterministically, and verifies input directory immutability via before/after SHA-256 manifests.

`triage-log` names an ASan report by its own `ERROR: AddressSanitizer:` line (`attempting double-free` is `double-free`, `attempting free` is `bad-free`). `replay` and `triage-log`'s reproduction run targets with `ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0:handle_abort=1`, so in an ASan build `abort()` and a failed `assert()` print an ASan `ABRT` report with a stack; without `handle_abort=1` they leave no report and `triage-log` calls the empty log `malformed`. Fuzzing keeps ASan's defaults, so the same `abort()` in an ASan libFuzzer harness is `libfuzzer` / `deadly-signal` in the campaign log and `asan` / `ABRT` in `replay` output: compare such crashes by input or top frame, not by `crash_type`. In a campaign's own log, a crash that only libFuzzer's handler reports, such as `abort()` or a failed `assert()` in a harness, is `sanitizer: "libfuzzer"`, `crash_type: "deadly-signal"`. That line also counts as a reproduced crash, because libFuzzer exits 77 without a signal.

### Planted-bug campaign target

`examples/qa/native/campaign_bugs.h` is a benign target with eight planted bugs, each behind its own three-byte key. `campaign_libfuzzer.c` and `campaign_file.c` are its libFuzzer and file-input (AFL++, replay) entry points, and `-DSPT_FIXED` builds a patched copy. `scripts/qualify_qa.py` (`PLANTED_BUGS`) runs real campaigns against it and checks the whole path: each sanitizer-visible bug is found, saved, named by `triage-log`, and reproduced; libFuzzer and AFL++ each find planted bugs from harmless seeds and save nothing unexpected; and every AFL++ crash replays against the plain build and is `fixed` against the patched build.

What the target shows about the image:

| Key | Bug | libFuzzer (ASan + UBSan) | AFL++ (`afl-clang-fast`, no sanitizer) | AFL++ (`afl-gcc-fast`, GCC ASan) |
| --- | --- | --- | --- | --- |
| `HOF` | heap read overflow | `asan` / `heap-buffer-overflow` | not detected | `asan` / `heap-buffer-overflow` |
| `UAF` | read after free | `asan` / `heap-use-after-free` | not detected | `asan` / `heap-use-after-free` |
| `SBO` | stack read overflow | `asan` / `stack-buffer-overflow` | not detected | `asan` / `stack-buffer-overflow` |
| `DFR` | double free | `asan` / `double-free` | crash (glibc abort) | `asan` / `double-free` |
| `NUL` | write through NULL | `asan` / `SEGV` | crash | `asan` / `SEGV` |
| `DIV` | integer divide by zero | `asan` / `FPE` | crash | `asan` / `FPE` |
| `ABR` | `abort()` | `libfuzzer` / `deadly-signal` | crash | `asan` / `ABRT` |
| `LOP` | endless loop | not built | hang | not built |

`qa-native fuzz --engine afl --build-source` compiles without a sanitizer, so AFL++ campaigns miss memory bugs that do not fault on their own. When those matter, build the AFL++ target with a sanitizer first and pass it with `--target`: built with `AFL_USE_ASAN=1 afl-clang-fast` inside the image, the planted target let AFL++ find `UAF` and `SBO` in 30-second campaigns, at about a fifth of the speed. On the lab Docker host AFL++ ran about 3,000 executions a second; every campaign that ran its full time found between one and three of its four crashing bugs in 30 seconds and between two and four in 60 seconds. The qualification runs it for 60 seconds, for slower CI runners, and requires at least one; libFuzzer found a bug in under a second every time.

#### Code that only builds with GCC

libFuzzer needs clang. For code that only builds with GCC, use AFL++'s GCC plugin with GCC's AddressSanitizer, and keep the libFuzzer-style harness: `-fsanitize=fuzzer` makes `afl-gcc-fast` link AFL++'s own driver (`libAFLDriver.a`), which runs many inputs in one process.

```bash
# inside qa-native, or any image with the same GCC and AFL++ build
export AFL_USE_ASAN=1
afl-gcc-fast -g -O1 -fno-delete-null-pointer-checks -fsanitize=fuzzer harness.c -o bin/harness_gcc  # fuzz this
afl-gcc-fast -g -O1 -fno-delete-null-pointer-checks replay_main.c -o bin/replay_gcc                 # replay and triage
qa-native fuzz --engine afl --target bin/harness_gcc --corpus seeds --timeout 3600
```

On the lab Docker host the planted harness build ran 11,000 to 18,000 executions a second and found six or seven of its seven reachable bugs in each of three 30-second campaigns, including all three that only ASan sees (eight earlier campaigns found five or six of six: they were built without `-fno-delete-null-pointer-checks`, when the planted write through NULL still needed it). A file-input build of the same code (one process per input) ran about 1,300 a second and found two or three. The qualification (`qualify_planted_gcc`) requires the campaign to find at least three bugs (`PLANTED_GCC_MIN_CRASH_KEYS`), one of them ASan-only, and replays every crash against the GCC ASan file build and its patched copy. It then replays each of the seven bugs from its own key and checks the name `triage-log` gives it from the output replay captured.

GCC removes a plain store through a pointer it can prove is NULL as undefined behaviour, even at `-O1`, so real code can lose that crash. `-fno-delete-null-pointer-checks` keeps such stores. The planted write is `volatile`, so it fires with or without the flag and does not test it.

AFL++ `v5.03c` does not build its GCC plugin against GCC releases before 10 (it reads a coroutine field GCC 8 lacks). The Dockerfile replaces that one check with `false`, which is exact for GCC 8 (no coroutines), and builds the plugin with `gcc`/`g++`; the plugin's own instrumentation self-test runs during the image build.

### Image chain

`scripts/qualify_chain.py` (CI: `chain-qualification.yml`) runs the same target through native-rocky8, qa-native and `scripts/file_jobs.py`. Fuzz, triage and replay jobs read the earlier job directory as it was produced. Native fixtures and crash inputs are unpacked or copied on the host first, and checked against their recorded SHA-256s. The script checks each hand-off:

- **Native fixtures.** native-rocky8 packages the target with `package-fixture --from-workspace`: plain and patched `unit-sanitized` builds and a plain `unit-derived` build. Each unpacked binary must match `binary_sha256`.
- **libFuzzer per key.** For each sanitizer-visible key, `fuzz --build-source` saves its binary. `triage-log` and `replay` then use that saved binary from the fuzz job directory, with the same SHA-256s. Triage of the replay log must name the same bug, except that `ABR` becomes `asan` / `ABRT` because replay runs with `handle_abort=1`.
- **Native replays.** The libFuzzer inputs replay against the native fixtures: all reproduce on the sanitized plain build and all are `fixed` on the patched build. On `unit-derived`, exactly the bugs listed above as "not detected" are `fixed`. The gcc fixture's triage must name each bug as triage of the clang harness's replay does, `abort()` included.
- **AFL++.** The AFL++ `--build-source` campaign must run its whole budget (`ended_early` false). Its crashes replay against its saved binary and against both sanitized fixtures.
- **File jobs.** Every job directory passes `file_jobs.py validate --mode job` against the producer's manifest digest. `convert` turns the AFL++ crashes and every one of the fixture's sanitizer logs into findings. qa-protocol takes no part in the planted-bug hand-offs: it runs its own built-in clean campaign, which must report no failures, and its job directory is validated with the rest.

Gaps the script records but does not assert:

- `stack_hash` differs between a fuzz run and its replay.
- For `DFR` the top frame is sanitizer code inside the binary, so `dedup_hash` includes the binary's path, which differs between fuzzing and replay.
- For `ABR` the crash type differs (`deadly-signal` while fuzzing, `ABRT` in replay). In replay the top frame is also in libc at a randomised address, so `dedup_hash` changes on every replay, even of the same binary from the same path.

`triage-log` and `fixtures --mode deduplicate|merge` use only the Python 3.11 standard library and can also run directly on a host without a container. In host mode, `--log` and `--input` accept explicit caller paths directly (container deployments rely on read-only `/workspace` mounts to bound access):

```bash
JOB_ID=host-triage python3.11 commands/qa_native.py triage-log \
  --log ./crash.log --artifacts-dir ./out-triage
```

## Rootless Podman and SELinux flags

Both images run as non-root `1001:1001` with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m`:

- Rootless Podman: add `--userns=keep-id:uid=1001,gid=1001`.
- Docker: add `--user "$(id -u):$(id -g)"`.
- ASan runs with `detect_leaks=0` because LeakSanitizer requires `ptrace` under `--cap-drop=ALL`.
- `qa-native` runs AFL++ with `AFL_SKIP_CPUFREQ=1`, `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1`, `AFL_NO_AFFINITY=1`, `AFL_NO_UI=1`, and a private `AFL_TMPDIR` under `/tmp` so `--privileged` is not required.

## Protocol QA (`qa-protocol`)

`qa-protocol run` runs a real **Boofuzz** campaign against a local TCP target. SPT builds the boofuzz `Session` itself: the target connection, the results database, the logger, the case window, the time budget and the stop handling. The campaign script only describes the protocol.

### Campaign scripts

A campaign script defines `define_campaign(session, ctx)`. In it, the script adds its messages with boofuzz's `s_initialize`/`s_*` blocks, connects them with `session.connect(...)`, and may add a reply check with `session.register_post_test_case_callback(...)`. It must not create a `Session`, `Target` or connection, or call `session.fuzz()`. `ctx` gives `host`, `port`, `protocol` (`--protocol`) and `mode` (`--mode`).

- Start from `examples/qa/protocol/campaign_template.py`. It fuzzes `examples/qa/protocol/stateful_target.py`, a small multi-threaded key-value server on TCP and UDP that keeps its state across connections. In the image both are in `/opt/spt/examples/qa/protocol/`. Relative `--campaign` and `--target-script` paths are taken from `/workspace`:

  ```bash
  JOB_ID=demo qa_protocol.py run --campaign /opt/spt/examples/qa/protocol/campaign_template.py \
    --target-script /opt/spt/examples/qa/protocol/stateful_target.py --max-cases 0 --timeout 60
  ```

  On the lab host the template's whole case space (about 2,000 cases, after boofuzz skipped the elements that failed three times) took from about 4 seconds to more than 15 seconds, depending on the host's load. A run that gets through all of it ends as `completed` with `exhausted: true`, before the budget.

- The script is loaded from its own file, so keep it in one file. A script may set some session settings through a module-level `SESSION_OPTIONS` dict and the socket timeouts through `CONNECTION_OPTIONS`. The template lists the allowed keys. Any other key is refused (`CAMPAIGN_OPTION_INVALID`).
- Errors stop the job with an error code: `CAMPAIGN_HOOK_MISSING` (no `define_campaign`), `CAMPAIGN_SCRIPT_ERROR` (the script failed to load, the hook raised, or it called `session.fuzz()`), `CAMPAIGN_EMPTY` (no messages connected), `BOOFUZZ_ERROR` (boofuzz itself raised).
- SPT's defaults: `web_port=None`, 2-second send and receive timeouts, `receive_data_after_fuzz=True`, and `restart_sleep_time` 0.5 seconds. With no restart handler, boofuzz sleeps that long after every failing case. Its own default is 5 seconds.
- `--builtin-benign` runs the built-in hook script `benign_boofuzz_campaign.py` against `benign_tcp_target.py`.
- The Session's results database is always `raw/boofuzz-results/run-boofuzz.db`. Boofuzz's own default path is not used, so a script can no longer end with `BOOFUZZ_DB_MISSING`.

### Counts, logs and database size

- SPT's quiet logger counts the cases and failures. It writes one line per failure or error to `raw/boofuzz.log`, not boofuzz's hex dump of every case. `--log-max-bytes` caps that log (default 16 MiB). Despite its name, it counts characters, not bytes; the log is mostly ASCII, so the two are close. `log_truncated` records a cut.
- The session child writes `campaign-summary.json` (counts, `failure_groups`, `last_case_index`, `stopped_early`, `forced_stop`, `exhausted`, `connect_retries`, `target_unreachable`) and, about once a second, `progress.json`, which the heartbeat reads.
- There is no liveness check yet. A target that stops accepting connections does not fail the job: boofuzz retries the connect until the budget ends, and the job still ends with status `success`. The campaign record, `job-report.json` and the final heartbeat then say `target_unreachable: true`, and the report's `message` says so too. `tool-result.json` gets one `high` finding, `target-unreachable`, which the summary counts. `connect_retries` counts boofuzz's failed connects. With `reuse_target_connection`, boofuzz instead ends its run when the connection is lost, as if it had run out of cases. SPT notices this: the run is then not `exhausted`, and `target_unreachable` is true.
- The database keeps every case by default. On the lab host the template campaign wrote about 2.5 MB for 1,400 cases. For long runs, pass `--db-pass-cases N`: the database then keeps only the N passing cases before each failure, while the counts stay exact. `failing_case_ids` lists at most 1,000 cases. `failing_case_ids_truncated` says when there were more. `failing_cases` lists the same failures with boofuzz's case name, which names the message and the mutated element.
- `--max-cases` is the size of the case window, not a count of cases run. After `crash_threshold_element` (3) failures on one element, boofuzz skips that element's other cases. A window of 8 cases can then end after 5 cases. `last_case_index` records where the run ended.
- After such a skip, the case numbers are approximate. In the lab, a template campaign that had skipped elements ended at case 7,824 with `exhausted: true`, yet a session started after that number still found 2 cases. So after a skip, `last_case_index` and `failing_case_ids` may not match boofuzz's own numbering, and a resume after a budget end or a stop may repeat a few cases. Use the case name in `failing_cases` to find a failing message. Exact numbering across a skip is not handled yet.

### Findings and SARIF

A failed check becomes a finding in `tool-result.json` and a result in `normalized/protocol-fuzzing.sarif` (SARIF 2.1.0). Each finding is a lead, not a confirmed bug: one check failed in one or more test cases, and nothing was replayed. So its `severity` is `high` and its `confidence` is `low`. The job still exits 0. `protocol-summary.md` lists the first 20 findings.

- **One finding for each kind of failure in one place.** Repeats are counted, not listed again. The key is the check that failed, the message path (such as `set->get`) and the changed field (such as `get.String6`). A finding holds:
  - `occurrences`, the number of cases that failed this check here;
  - `first_case`, and `example_cases` with at most 10 cases. `example_cases_omitted` counts the others;
  - `check`, `message_path` and `fields`.
- **Several changed fields.** After every single field, boofuzz changes two or more fields at once. Such a case counts in the finding of one of its fields if that field alone already failed the same check. `cases_with_other_fields` counts these cases. Otherwise the fields together are the place. A resumed job knows only its own failures, so it can report such a case as a finding of its own.
- **Counts.** `summary` counts findings, not cases. The campaign record has both: `failure_count` is the number of failing cases and `finding_count` the number of findings. A case that fails two different checks counts in both findings, so `failed_check_count` can be above `failure_count`.
- **Limit.** One job lists at most 200 kinds of failure (`finding_limit`). Further kinds are only counted, in `failed_checks_beyond_finding_limit` and in one extra finding, `failures-beyond-finding-limit`.
- **No target data.** The text of a check can quote what the target sent, so it is not copied into findings or SARIF. A finding names the check by the fixed words of the campaign script: the longest string literal inside a `log_fail(...)` or `BoofuzzFailure(...)` call that the text starts with. For `log_fail(f"internal error reply: {reply!r}")` the check is `internal error reply`. So start each text with fixed words, written inside the call. A text that starts with a value, or that is built before the call, becomes `unnamed-check`. The full text and the bytes are in `raw/`, and the text is also in `logs/protocol-fuzzing.log`: treat both as sensitive.
- **Rule IDs.** `check-<words>` for the script's own checks, `boofuzz-connection-reset`, `boofuzz-connection-lost`, `boofuzz-connect-failed` and `boofuzz-no-reply` for boofuzz's, plus `unnamed-check`, `target-unreachable` and `failures-beyond-finding-limit`.
- **SARIF.** `logicalLocations` name the message and the field, `occurrenceCount` is the number of cases, and `partialFingerprints` has `sptProtocolFailure/v1`. The fingerprint is made from `--protocol`, the rule ID, the message path and the field. It has no case number, port or job ID, so the same problem has the same fingerprint in another job. Name the fields in the script: boofuzz numbers unnamed ones (`String3`), and that number changes when a field is added before them. Findings are not yet grouped across jobs.
- **Errors.** A job that ends with status `error` writes no SARIF file, because an empty one would look like a clean run. A session summary whose failures do not add up is an error (`BOOFUZZ_FAILED`).

### Guardrails and capture

- **Loopback guardrail:** Non-loopback `--host` values are refused (`LOCAL_TARGET_ONLY`) unless `--allow-non-loopback` is explicitly supplied. The internal `session-child` command checks the host again, so starting it directly does not skip the guardrail. The guardrail is a safe default, not a security boundary.
- **Optional packet capture:** Passing `--pcap` attempts `tcpdump -i lo` and records `pcap_status: "unavailable_unprivileged"` cleanly when running without `CAP_NET_RAW`. Pass `--require-pcap` to fail explicitly if capture is unavailable.
- **Limits:** `--max-cases` runs from 0 to 1,000,000,000, and 0 means no case limit: the campaign runs to its time budget. `--timeout` runs from 1 second to 72 hours (259,200 seconds). These ceilings are fixed; each run sets its own values within them. The defaults stay small (8 cases, 45 seconds) for quick checks.

## Campaign lifecycle (orchestrator / site supervision)

Both `qa-native doctor` and `qa-protocol doctor` advertise `"lifecycle": {"graceful_sigterm": true, "state_resume": true, "heartbeat_jsonl": true}`:

- **Graceful `SIGTERM` flush:** Sending `SIGTERM` (e.g., `podman kill --signal TERM`) during `qa-native fuzz` or `qa-protocol run` stops the engine and still writes valid campaign JSON, `job-report.json` (`status: "success"`, `cancelled: true`) and SHA-256 `manifest.json`. `stop_reason` is `"cancelled"`, unless a crash or hang was saved before the stop, in which case it stays `"crash_found"` or `"hang_found"` with `cancelled: true`. `qa-native` passes the stop on to the engine: `SIGTERM` to `afl-fuzz`, `SIGUSR1` to libFuzzer (see **Time budget**). A libFuzzer log that shows a crash report with no saved crash file is `crash_unsaved` even when the job was cancelled. For `qa-protocol`, SPT's session stops every campaign script the same way. It finishes the test case in flight and returns, so `campaign-summary.json` records `stopped_early: true`. If the target no longer accepts connections, the next failed connect ends the run instead of boofuzz retrying forever. A case still running 3 seconds after the stop (a long `sleep_time`, receive timeout or restart sleep) is interrupted, and the summary records `forced_stop: true`. A case that never reached the target, or that was interrupted before its checks ended, is not counted, and a resume repeats it. A child that is still running after 5 seconds is killed. Allow at least 15 seconds of stop grace (`podman stop -t 15`) so the manifest is written before the engine's own `SIGKILL`.
- **Time budget (`qa-protocol`):** reaching `--timeout` is the planned end of the campaign. SPT sends SIGTERM to its session, which finishes the case in flight, or interrupts it after 3 seconds, and must exit within 10 seconds. The job then reports `stop_reason: "completed"` with `budget_reached: true`, writes its state and exits 0. A session that has to be killed is an error (`BOOFUZZ_STOP_TIMEOUT`), and so is a budget that ends with no case run (`ZERO_TEST_CASES`), except on a resume that finds no case left, which ends as `completed` with `exhausted: true`. `exhausted: true` means boofuzz ran out of cases before the window or the budget ended.
- **Time budget:** `qa-native` ends a campaign at `--timeout` on the monotonic clock. AFL++ gets no `-V`, because AFL++ measures `-V` on the wall clock: when the host clock stepped (here, a WSL clock resync), campaigns ended after 3 to 5 seconds or ran 7 seconds over. The budget covers the whole engine run, including AFL++'s seed calibration. At the budget `qa-native` sends SIGTERM to `afl-fuzz` alone, which stops its target, writes its stats and `fastresume.bin` and exits; `afl-fuzz` gets 15 seconds before it is killed, and whatever is left of its process group is killed once it exits. A run stopped before calibration finished (its log never reached `Entering queue cycle` or `Fuzzing test case #`) never fuzzed, and one that had to be killed may leave stale stats: both are `stop_reason: "timeout"` with job status `error` (the killed one has `engine_signal: "SIGKILL"`), not `completed`. `exit_code` 124 means `qa-native` stopped the engine at its budget. A cancellation (`SIGTERM` to the job) still gives the engine 5 seconds. libFuzzer measures `-max_total_time` on the wall clock too (in the lab a 5-second campaign ended by itself after 2.6 seconds), so `qa-native` sets it to twice the budget plus a minute, as a backstop only, and at the budget (or on cancellation) sends libFuzzer SIGUSR1, to the fuzzer process alone. libFuzzer then finishes the input in hand, prints its final stats and exits; it gets 5 seconds before it is killed. SIGTERM is not used because libFuzzer exits on it at once, even while it is still reporting a crash, before writing the `crash-*` file. A libFuzzer log that shows a crash report with no saved crash file is `stop_reason: "crash_unsaved"`, job status `error`.
- **Early ends:** `fuzz-campaign.json` records `planned_seconds`, `engine_seconds`, `exit_code`, `engine_signal` and `ended_early`. `ended_early` is true when the engine stopped by itself well before its budget, with no cancellation, no run limit (`--max-runs`) and, for libFuzzer, no finding (libFuzzer stops at its first). Findings from such a run are kept, so `stop_reason` can still be `crash_found`: check `ended_early` to know whether the campaign covered its whole budget. The log and `fuzz-summary.md` say so too, and the final heartbeat carries `engine_seconds` and `ended_early`. An AFL++ run that exits by itself without a run limit and without saving a finding is `engine_error`.
- **Persistent `--state-dir` / `--resume`:** Mount a writable directory at `--state-dir` to persist `campaign-state.json` (`protocol-state.json` for `qa-protocol`), plus AFL++ `afl-state/` (resumed with `AFL_AUTORESUME=1` and `-i -`) or libFuzzer `libfuzzer-corpus/`. `qa-native` records the engine and target SHA-256 before the engine starts; `qa-protocol` records the protocol, mode, campaign script SHA-256 and `last_case_index` after each completed or cancelled run, so a protocol run that fails or is killed is repeated from the last completed index. After a crash-threshold skip that index is approximate, so a resume may repeat a few cases (see **Counts, logs and database size**). `protocol-state.json` also records `exhausted`: a `--resume` of a campaign that ran out of cases starts no target and no session, and ends as `completed` with 0 cases and `exhausted: true` (exit 0), so a chain of jobs can tell the end of the campaign from a failure. Every later run verifies the recorded identity and refuses a mismatch (`RESUME_MISMATCH`). A directory that already holds a campaign needs `--resume` (`STATE_EXISTS`), and engine data without a state file is refused (`STATE_UNVERIFIED`). Use an empty directory for a new campaign. On resume, AFL++ moves earlier `crashes/` and `hangs/` aside to timestamped backups in `afl-state/default/`. Each job reports only its own findings, even when it is stopped before AFL++ starts, with one exception: findings saved by a job that was killed before it could report them (its state still says `running`) are reported by the next job, with `,from-killed-job` added to their names. New `--corpus` seeds are added to a resumed libFuzzer corpus, compared by content: a seed edited under the same name is added, and one already in the corpus is not added again. A resumed AFL++ job reports `exec_count` for the whole campaign, because AFL++ restores its execution count, while `crash_count` covers only that job. `qa-protocol --resume` works for any campaign script, because SPT sets the session's first case. A changed script is refused (`RESUME_MISMATCH`), because its case numbers would name other messages. A state file written before the script SHA-256 was recorded is accepted as it is.
- **Live JSONL heartbeat:** Pass `--heartbeat-file <path> --heartbeat-interval <seconds>` (minimum `0.5s`, default `5.0s`) to append compact JSON status lines (exec/case counts, crashes/failures, elapsed time, `state`) without scraping stdout. A symlink is refused at start. The heartbeat is best effort: a write failure during the run is logged, further heartbeats stop, the campaign continues, and the error is recorded in `heartbeat_error`. `qa-protocol` writes `starting` once the arguments and the state are checked, before it starts the target, then `running`. Every exit path ends with one final line: its `state` is the stop reason (`completed`, with `budget_reached`, `exhausted` and `target_unreachable`, or `cancelled`), or `error` with the `error_code` and a `message`. That includes errors in the arguments or the state, which write only that line, a used `ARTIFACTS_DIR` and unexpected errors, whose `error_code` is empty.

## Legacy hold

All five legacy Ubuntu Dockerfiles (`images/fuzzing/Dockerfile`, `images/protocol-fuzzing/Dockerfile`, `images/crash-triage/Dockerfile`, `images/replay-runner/Dockerfile`, `images/corpus-tools/Dockerfile`) and the 26 remaining `Makefile` entries stay until explicit retirement approval.
