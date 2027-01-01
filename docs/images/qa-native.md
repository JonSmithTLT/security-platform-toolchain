# qa-native

**Bottom line:** runs your C or C++ code with millions of odd inputs until it
breaks, with AFL++ or libFuzzer. It tells you which bugs it found and in which
line, and keeps the inputs.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-qa-native:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user. [native-rocky8](native-rocky8.md) to compile your own program |
| **Network** | None to run it. Building the image needs internet |
| **Size** | 1.4 GB, or 500 MB to transfer |

## Use it for

**In your project:** [`spt run fuzz`](../tasks/runs.md).

- Fuzzing a function, or a program that reads a file and ends
- Seeing how many different bugs are behind a pile of crashes, and where they are
- Checking that a fix works, with the inputs that crashed before

For a server that waits for connections, take [qa-protocol](qa-protocol.md).

## Get it

From the [SPT pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load native-rocky8 qa-native
```

Or build it, in 5 to 15 minutes, with internet:

```bash
make qa-native
```

`docker image ls | grep qa-native` shows it when it is there.

## First run

This fuzzes a small function with a planted bug, from the image. It takes seconds.

```bash
try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/examples/qa-native
# Keep an earlier result under another name.
if [ -e $try/result ]; then mv $try/result $try/result.$(date +%s); fi
mkdir -p $try/result
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -e JOB_ID=first-run -v "$try/result:/artifacts" \
    registry.internal/security-platform/spt-qa-native:latest \
    fuzz --engine libfuzzer --allow-default-seed --timeout 10 \
    --build-source /opt/spt/examples/qa/native/libfuzzer_target.c > $try/job.json
```

A good run finds the bug and names its line:

```text
- Stop reason: crash_found
...
- Crashes: 1
...
## Different bugs: 1
...
| 1     | out-of-bounds | libfuzzer_target.c:17 | LLVMFuzzerTestOneInput | raw/libfuzzer.log |
```

## Use it on your own work

Start in your project's folder. Put a few small, valid input files in `seeds/`.

**1. Compile it for fuzzing and pack it.** Change `src/*.c` to your files. For
CMake, Make, or a harness for one function, see
[the fuzz build guide](../tasks/fuzz-build.md#3-compile-and-pack).

```bash
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD:$PWD" -w "$PWD" \
    registry.internal/security-platform/spt-native-rocky8:latest build -- sh -c '
        afl-gcc-fast -g -O1 -fsanitize=address src/*.c -o app-fuzz &&
        spt-fuzz-package --target app-fuzz --output fuzz-package'
```

**2. Fuzz it.** It runs until Ctrl+C, and keeps everything.
Bugs take hours or days: `--timeout 3d` sets an end, `--cores all` uses all cores, not half. [Two more builds](../tasks/fuzz-build.md#builds-for-several-cores)
are much faster. [A settings file](../tasks/settings.md) keeps such choices.

```bash
results=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/results/$(basename "$PWD")
mkdir -p "$results/fuzz" "$results/state"
docker run --rm -it --network none --user "$(id -u):$(id -g)" \
    -v "$PWD:/workspace:ro" -v "$results/fuzz:/artifacts" \
    -v "$results/state:/state" \
    registry.internal/security-platform/spt-qa-native:latest \
    fuzz --package fuzz-package --corpus seeds \
    --state-dir /state
```

It shows [a dashboard](../tasks/qa-rocky8.md#the-dashboard). Scripts omit `-it`.
To go on later, run it again without `--corpus` and with `--resume`. The older
results [move to `earlier/1`](../tasks/qa-rocky8.md#run-a-job-again). If your program takes options, see
[`--target-arg`](../tasks/qa-rocky8.md#engines-and-expansion).

**3. Replay the crashes.** The job ends with the command for that. It says how
many different bugs there are, and where. After a fix, pack the new build and replay them:

```bash
results=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/results/$(basename "$PWD")
mkdir -p "$results/replay"
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -v "$PWD:/workspace:ro" -v "$results/replay:/artifacts" \
    -v "$results/fuzz:/job:ro" \
    registry.internal/security-platform/spt-qa-native:latest \
    replay --package fuzz-package \
    --cases /job/results/fuzzing/evidence/crashes
```

## Read the result

The job prints its summary at the end. For a program,
`heartbeat.json` in the output folder has [its progress](../tasks/qa-rocky8.md#progress-for-a-program).
These are below
`results/fuzzing/`, or `results/replay-runner/` for a replay:

| Where | What it has |
|---|---|
| `reports/` | The same summary |
| `evidence/crashes/` | The inputs that crash your program. After a replay, `evidence/` has them |
| `tool-result.json` | All findings, for a script |
| `normalized/*.sarif` | The same for tools that read SARIF |

| Exit code | `fuzz` | `replay` |
|---|---|---|
| 0 | It ran, **with or without crashes** | Nothing crashed this time |
| 1 | It failed. The last lines say why | An input still crashes, or did not run to its end |
| 2 | A wrong option | No input ran to its end, or a wrong option |

## When it goes wrong

| You see | Why | Do this |
|---|---|---|
| `another job is still writing to` | Two jobs share a folder | Wait, or use another |
| `has something that no SPT job made` | The output folder has your files | Use another |
| `cannot write to` a folder | It is root's, or isn't yours | Make it first, with `mkdir -p` |
| `EMPTY_CORPUS` | There are no example inputs | Add `--corpus seeds` |
| `PACKAGE_NOT_INSTRUMENTED` | A normal compiler built the program | Compile with `afl-gcc-fast` or `afl-g++-fast` |
| `fuzz-package exists` | It is an older one | Give `--output` a new name |
| `STATE_EXISTS` | The state folder has a campaign | Add `--resume`, or use a new folder |
| `RESUME_MISMATCH` | You compiled the program again | Use a new state folder. [`--from-campaign`](../tasks/qa-rocky8.md#engines-and-expansion) brings the old inputs along |
| `error while creating mount source path` | Docker can't open your folder | [Use another](README.md#when-a-container-cant-use-your-folder) |

## Limits

- The program must end by itself after each input.
- Without `-fsanitize=address`, many memory errors go unnoticed.
- No crash doesn't mean no bug. Give it more time and better examples.
- Tried with one small C++ program, not with a large one, nor for many hours.

## More

- [Compile a fuzz build](../tasks/fuzz-build.md), also with your own libraries
- [All commands and options](../tasks/qa-rocky8.md), with
  [several CPU cores](../tasks/qa-rocky8.md#several-cpu-cores) and
  [huge memory requests](../tasks/qa-rocky8.md#huge-memory-requests)
- [Explain a crash log with `triage-log`, or merge and shrink inputs with `fixtures`](../tasks/qa-rocky8.md#optional-qa-commands-qa-native)
- [Compare two crashes](../tasks/crash-key.md)
- [The recipe](../../images/qa-native/README.md)
