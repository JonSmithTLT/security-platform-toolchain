# Rocky Linux 8.10 QA (`qa-native` and `qa-protocol`)

Phase 12 P7 adds two opt-in Rocky Linux 8.10 images that cover the Group H QA workflows (IDs `25`–`29`) without altering any legacy Dockerfiles or the 32-name `Makefile` default:

| Image | Recipe | Covers | Key contents |
|---|---|---|---|
| `qa-native` | `images/fuzzing/Dockerfile.rocky8` | `25 fuzzing`, `27 crash-triage`, `28 replay-runner`, `29 corpus-tools` | Rocky 8.10 `clang`/`compiler-rt` (libFuzzer), pinned AFL++ `v5.03c` (LLVM source-only mode), `gdb`, `valgrind`, `strace`, stdlib `commands/qa_tools.py` |
| `qa-protocol` | `images/protocol-fuzzing/Dockerfile.rocky8` | `26 protocol-fuzzing` | Isolated `/opt/spt/venv` with `boofuzz==0.4.2` and `scapy==2.8.0`, `socat`, `sqlite`, `tcpdump`, stdlib `commands/qa_tools.py` |

## Engines and expansion

`ENGINE_REGISTRY` in `commands/qa_tools.py` keeps engine dispatch extensible:

- **`libfuzzer`** (`first-class`): Rocky 8.10 `clang` + `compiler-rt` (`-fsanitize=fuzzer,address,undefined`).
- **`afl`** (`first-class`): Pinned AFL++ `v5.03c` (`dbaf11913c1b2702dee5b4d3dcfffd52f1defe50`, SHA-256 verified at build time).
- **`honggfuzz`** (`deferred`): Kept in the registry so future engines can be added cleanly; requesting it returns exit code `2` with `error_code: "ENGINE_DEFERRED"`.

`fuzz --build-source` keeps the binary it built and ran at `results/fuzzing/evidence/target/<engine>_target` (mode `0700`). `fuzz-campaign.json` names it in `built_target`, and `target_sha256` is its SHA-256. Pass it to `triage-log --binary` or `replay --target` to reproduce a finding against the same bytes. With `--target`, `built_target` is `null` and nothing is copied.

## Optional QA commands (`qa-native`)

- **`triage-log`** (`27`): Deterministic parser for ASan, UBSan, TSan, MSan, Valgrind, and signal crash logs. Distinguishes `parsed`, `malformed` (empty / binary null bytes), and `unrecognized`. Emits an explicit `reproduction` object (`not_attempted`, `reproduced`, `not_reproduced`, `timeout`, or `execution_error`). Never swallows reproduction failures with `|| true`. Scheduling and model-assisted review remain in **Revelations**, outside SPT.
- **`replay`** (`28`): Replays every regular non-symlink file in `--cases` against `--target` (optional `--valgrind`). Emits a 1:1 entry per case in `replay-result.json`, distinguishing `fixed`, `still_repro`, and `environment_error` (including timeouts and zero-case directories).
- **`fixtures`** (`29`): Supports `--mode deduplicate`, `--mode merge`, and `--mode minimise` (`afl-cmin`). Operates on copies, disambiguates filename collisions deterministically, and verifies input directory immutability via before/after SHA-256 manifests.

`triage-log` names an ASan report by its own `ERROR: AddressSanitizer:` line (`attempting double-free` is `double-free`, `attempting free` is `bad-free`). A crash that only libFuzzer's handler reports, such as `abort()` or a failed `assert()` in a harness, is `sanitizer: "libfuzzer"`, `crash_type: "deadly-signal"`. That line also counts as a reproduced crash, because libFuzzer exits 77 without a signal.

### Planted-bug campaign target

`examples/qa/native/campaign_bugs.h` is a benign target with eight planted bugs, each behind its own three-byte key. `campaign_libfuzzer.c` and `campaign_file.c` are its libFuzzer and file-input (AFL++, replay) entry points, and `-DSPT_FIXED` builds a patched copy. `scripts/qualify_qa.py` (`PLANTED_BUGS`) runs real campaigns against it and checks the whole path: each sanitizer-visible bug is found, saved, named by `triage-log`, and reproduced; libFuzzer and AFL++ each find planted bugs from harmless seeds and save nothing unexpected; and every AFL++ crash replays against the plain build and is `fixed` against the patched build.

What the target shows about the image:

| Key | Bug | libFuzzer (ASan + UBSan) | AFL++ (`afl-clang-fast`, no sanitizer) |
| --- | --- | --- | --- |
| `HOF` | heap read overflow | `asan` / `heap-buffer-overflow` | not detected |
| `UAF` | read after free | `asan` / `heap-use-after-free` | not detected |
| `SBO` | stack read overflow | `asan` / `stack-buffer-overflow` | not detected |
| `DFR` | double free | `asan` / `double-free` | crash (glibc abort) |
| `NUL` | write through NULL | `asan` / `SEGV` | crash |
| `DIV` | integer divide by zero | `asan` / `FPE` | crash |
| `ABR` | `abort()` | `libfuzzer` / `deadly-signal` | crash |
| `LOP` | endless loop | not built | hang |

`qa-native fuzz --engine afl --build-source` compiles without a sanitizer, so AFL++ campaigns miss memory bugs that do not fault on their own. When those matter, build the AFL++ target with a sanitizer first and pass it with `--target`: built with `AFL_USE_ASAN=1 afl-clang-fast` inside the image, the planted target let AFL++ find `UAF` and `SBO` in 30-second campaigns, at about a fifth of the speed. On the lab Docker host AFL++ ran about 3,000 executions a second and found between one and four of its four crashing bugs in 30 seconds, so the qualification requires at least one; libFuzzer found a bug in under a second every time.

### Image chain

`scripts/qualify_chain.py` (CI: `chain-qualification.yml`) runs the same target through native-rocky8, qa-native, qa-protocol and `scripts/file_jobs.py`. Fuzz, triage and replay jobs read the earlier job directory as it was produced. Native fixtures and crash inputs are unpacked or copied on the host first, and checked against their recorded SHA-256s. The script checks each hand-off:

- **Native fixtures.** native-rocky8 packages the target with `package-fixture --from-workspace`: plain and patched `unit-sanitized` builds and a plain `unit-derived` build. Each unpacked binary must match `binary_sha256`.
- **libFuzzer per key.** For each sanitizer-visible key, `fuzz --build-source` saves its binary. `triage-log` and `replay` then use that saved binary from the fuzz job directory, with the same SHA-256s. Triage of the replay log must name the same bug.
- **Native replays.** The libFuzzer inputs replay against the native fixtures: all reproduce on the sanitized plain build and all are `fixed` on the patched build. On `unit-derived`, exactly the bugs listed above as "not detected" are `fixed`. The gcc fixture's triage must name each bug as the clang harness does.
- **AFL++.** The crashes from an AFL++ `--build-source` campaign replay against its saved binary and against both sanitized fixtures.
- **`abort()`.** In the gcc fixture `abort()` prints nothing. Its replay must end in SIGABRT, and `convert` must refuse the empty log.
- **File jobs.** Every job directory passes `file_jobs.py validate --mode job` against the producer's manifest digest. `convert` turns the AFL++ crashes and the fixture's sanitizer logs into findings.

Gaps the script records but does not assert:

- `stack_hash` differs between a fuzz run and its replay.
- For `DFR` and `ABR` the top frame is runtime code, so `dedup_hash` includes the binary's path, and the path differs between fuzzing and replay.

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

`qa-protocol run` executes a real **Boofuzz** campaign (`FuzzLoggerDb`, `Session`, `Target`, `TCPSocketConnection`, `web_port=None`) against a local TCP target and inspects the emitted SQLite database to confirm `test_case_count > 0`.

- **Loopback guardrail:** Non-loopback `--host` values are refused (`LOCAL_TARGET_ONLY`) unless `--allow-non-loopback` is explicitly supplied.
- **Optional packet capture:** Passing `--pcap` attempts `tcpdump -i lo` and records `pcap_status: "unavailable_unprivileged"` cleanly when running without `CAP_NET_RAW`. Pass `--require-pcap` to fail explicitly if capture is unavailable.

## Campaign lifecycle (Revelations / site supervision)

Both `qa-native doctor` and `qa-protocol doctor` advertise `"lifecycle": {"graceful_sigterm": true, "state_resume": true, "heartbeat_jsonl": true}`:

- **Graceful `SIGTERM` flush:** Sending `SIGTERM` (e.g., `podman kill --signal TERM`) during `qa-native fuzz` or `qa-protocol run` stops the engine and still writes valid campaign JSON, `job-report.json` (`status: "success"`, `cancelled: true`) and SHA-256 `manifest.json`. `stop_reason` is `"cancelled"`, unless a crash or hang was saved before the stop, in which case it stays `"crash_found"` or `"hang_found"` with `cancelled: true`. libFuzzer and AFL++ handle `SIGTERM` themselves. The built-in Boofuzz campaign finishes the test case in flight and returns, so its summary records `stopped_early: true`. A child that is still running after 5 seconds is killed. Allow at least 15 seconds of stop grace (`podman stop -t 15`) so the manifest is written before the engine's own `SIGKILL`.
- **Persistent `--state-dir` / `--resume`:** Mount a writable directory at `--state-dir` to persist `campaign-state.json` (`protocol-state.json` for `qa-protocol`), plus AFL++ `afl-state/` (resumed with `AFL_AUTORESUME=1` and `-i -`) or libFuzzer `libfuzzer-corpus/`. `qa-native` records the engine and target SHA-256 before the engine starts; `qa-protocol` records the protocol, mode and next case index after each completed run, so a protocol run that fails or is killed is repeated from the last completed index. Every later run verifies the recorded identity and refuses a mismatch (`RESUME_MISMATCH`). A directory that already holds a campaign needs `--resume` (`STATE_EXISTS`), and engine data without a state file is refused (`STATE_UNVERIFIED`). Use an empty directory for a new campaign. On resume, AFL++ moves earlier `crashes/` and `hangs/` aside to timestamped backups in `afl-state/default/`. Each job reports only its own findings, even when it is stopped before AFL++ starts, with one exception: findings saved by a job that was killed before it could report them (its state still says `running`) are reported by the next job, with `,from-killed-job` added to their names. New `--corpus` seeds are added to a resumed libFuzzer corpus. A resumed AFL++ job reports `exec_count` for the whole campaign, because AFL++ restores its execution count, while `crash_count` covers only that job. `qa-protocol --resume` requires `--builtin-benign` (`RESUME_UNSUPPORTED`), because a custom campaign script cannot continue from a case index.
- **Live JSONL heartbeat:** Pass `--heartbeat-file <path> --heartbeat-interval <seconds>` (minimum `0.5s`, default `5.0s`) to append compact JSON status lines (exec/case counts, crashes/failures, elapsed time, `state`) without scraping stdout. A symlink is refused at start. The heartbeat is best effort: a write failure during the run is logged, further heartbeats stop, the campaign continues, and the error is recorded in `heartbeat_error`.

## Legacy hold

All five legacy Ubuntu Dockerfiles (`images/fuzzing/Dockerfile`, `images/protocol-fuzzing/Dockerfile`, `images/crash-triage/Dockerfile`, `images/replay-runner/Dockerfile`, `images/corpus-tools/Dockerfile`) and all 32 `Makefile` entries remain intact until explicit retirement approval.
