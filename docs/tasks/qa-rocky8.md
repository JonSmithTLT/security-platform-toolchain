# Rocky Linux 8.10 QA (`qa-native` and `qa-protocol`)

Phase 12 P7 adds two opt-in Rocky Linux 8.10 images that cover the Group H QA workflows (IDs `25`–`29`) without altering any legacy Dockerfiles or the 32-name `Makefile` default:

| Image | Recipe | Covers | Key contents |
|---|---|---|---|
| `qa-native` | `images/fuzzing/Dockerfile.rocky8` | `25 fuzzing`, `27 crash-triage`, `28 replay-runner`, `29 corpus-tools` | Rocky 8.10 `clang`/`compiler-rt` (libFuzzer), pinned AFL++ `v5.03c` (LLVM source-only mode), `gdb`, `valgrind`, `strace`, stdlib `commands/qa_tools.py` |
| `qa-protocol` | `images/protocol-fuzzing/Dockerfile.rocky8` | `26 protocol-fuzzing` | Isolated `/opt/spt/venv` with `boofuzz==0.4.2` and `scapy==2.8.0`, `socat`, `sqlite`, `tcpdump`, stdlib `commands/qa_tools.py` |

## Building

Build both images with the repository root as context. `qa-native` compiles AFL++ against `llvm-devel` and removes it in the same layer, together with the packages it pulled in (`llvm-static`, `llvm-test`, `llvm-googletest`, `libzstd-devel` and `cmake-filesystem` on Rocky 8.10). Only the AFL++ build needs them. The main `RUN` of each image sets `pipefail` itself, because Podman ignores `SHELL` when it writes OCI images.

On the measured Rocky Linux 8.10 builder, rootless Podman 4.9 committed layers through `fuse-overlayfs` and briefly held about four copies of the largest layer. Measured peaks were 4.4 GB for `qa-native` and 0.7 GB for `qa-protocol`, with the base image already present. Keep at least 6 GB and 1.5 GB free for Podman's storage and `TMPDIR` together. If `~/.local/share/containers` sits on a small `/home`, pass `--root` and `--runroot`, and set `TMPDIR`, to a larger filesystem. On that builder, a `storage.conf` named by `CONTAINERS_STORAGE_CONF` did not move rootless Podman's store through `graphroot` alone: set `rootless_storage_path` too, and check the result with `podman info --format '{{.Store.GraphRoot}}'`.

## Engines and expansion

`ENGINE_REGISTRY` in `commands/qa_tools.py` keeps engine dispatch extensible:

- **`libfuzzer`** (`first-class`): Rocky 8.10 `clang` + `compiler-rt` (`-fsanitize=fuzzer,address,undefined`).
- **`afl`** (`first-class`): Pinned AFL++ `v5.03c` (`dbaf11913c1b2702dee5b4d3dcfffd52f1defe50`, SHA-256 verified at build time).
- **`honggfuzz`** (`deferred`): Kept in the registry so future engines can be added cleanly; requesting it returns exit code `2` with `error_code: "ENGINE_DEFERRED"`.

## Optional QA commands (`qa-native`)

- **`triage-log`** (`27`): Deterministic parser for ASan, UBSan, TSan, MSan, Valgrind, and signal crash logs. Distinguishes `parsed`, `malformed` (empty / binary null bytes), and `unrecognized`. Emits an explicit `reproduction` object (`not_attempted`, `reproduced`, `not_reproduced`, `timeout`, or `execution_error`). Never swallows reproduction failures with `|| true`. Scheduling and model-assisted review remain in **Revelations**, outside SPT.
- **`replay`** (`28`): Replays every regular non-symlink file in `--cases` against `--target` (optional `--valgrind`). Emits a 1:1 entry per case in `replay-result.json`, distinguishing `fixed`, `still_repro`, and `environment_error` (including timeouts and zero-case directories).
- **`fixtures`** (`29`): Supports `--mode deduplicate`, `--mode merge`, and `--mode minimise` (`afl-cmin`). Operates on copies, disambiguates filename collisions deterministically, and verifies input directory immutability via before/after SHA-256 manifests.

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

## Legacy hold

All five legacy Ubuntu Dockerfiles (`images/fuzzing/Dockerfile`, `images/protocol-fuzzing/Dockerfile`, `images/crash-triage/Dockerfile`, `images/replay-runner/Dockerfile`, `images/corpus-tools/Dockerfile`) and all 32 `Makefile` entries remain intact until explicit retirement approval.
