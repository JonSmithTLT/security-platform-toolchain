# qa-native

**Bottom line:** runs your C or C++ code with millions of odd inputs until it
breaks, with AFL++ or libFuzzer. It tells you which bugs it found and in which
line, and keeps the inputs.

| | |
|---|---|
| **Image** | `registry.internal/security-platform/spt-qa-native:latest` |
| **Needs** | Docker on Linux x86-64, or in WSL on Windows. Access to Docker for your own user. [native-rocky8](native-rocky8.md) to compile your own program |
| **Network** | None to run it. Building the image needs internet |
| **Size** | 1.4 GB, or 520 MB to transfer |

## Use it for

- Fuzzing a function, or a program that reads a file and ends
- Seeing how many different bugs are behind a pile of crashes, and where they are
- Checking that a fix works, with the inputs that crashed before

For a server that waits for connections, take [qa-protocol](qa-protocol.md).

## Get it

From the [testing pack](../tasks/testing-pack.md), in the pack's folder:

```bash
bash spt-pack.sh load native-rocky8 qa-native
```

Or build it, which takes 5 to 15 minutes and needs internet:

```bash
docker build -f images/qa-native/Dockerfile \
    -t registry.internal/security-platform/spt-qa-native:latest .
```

`docker image ls | grep qa-native` shows it when it is there.

## First run

This compiles and fuzzes a small function with a planted bug. The function is in
the image. It takes a few seconds.

```bash
try=~/spt-try/qa-native
# Keep an earlier result under another name.
if [ -e $try/result ]; then mv $try/result $try/result.$(date +%s); fi
mkdir -p $try/result
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -e JOB_ID=first-run -v "$try/result:/artifacts" \
    registry.internal/security-platform/spt-qa-native:latest \
    fuzz --engine libfuzzer --allow-default-seed --timeout 60 \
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

**2. Fuzz it.** It runs until you press Ctrl+C, and keeps everything.
Finding bugs takes hours or days: `--timeout 3d` sets an end, `--cores all` uses
all CPU cores, not half. [Two more builds](../tasks/fuzz-build.md#builds-for-several-cores)
are much faster. [A settings file](../tasks/settings.md) keeps such choices.

```bash
mkdir -p fuzz/job-1 fuzz/state
docker run --rm --network none --user "$(id -u):$(id -g)" -e JOB_ID=job-1 \
    -v "$PWD:/workspace:ro" -v "$PWD/fuzz/job-1:/artifacts" \
    -v "$PWD/fuzz/state:/state" \
    registry.internal/security-platform/spt-qa-native:latest \
    fuzz --engine afl --package fuzz-package --corpus seeds \
    --state-dir /state > fuzz/job-1.json
```

[The table](../tasks/qa-rocky8.md#the-table-of-a-running-campaign) shows AFL++'s
own numbers. To go on later, use a new `JOB_ID` and output folder, leave out
`--corpus` and add `--resume`. If your program takes options, see
[`--target-arg`](../tasks/qa-rocky8.md#engines-and-expansion).

**3. Replay the crashes.** The job ends with the command for that. It says how
many different bugs there are, and where. After a fix, pack the new build and replay the same crashes on it:

```bash
mkdir -p fuzz/replay-1
docker run --rm --network none --user "$(id -u):$(id -g)" -e JOB_ID=replay-1 \
    -v "$PWD:/workspace:ro" -v "$PWD/fuzz/replay-1:/artifacts" \
    registry.internal/security-platform/spt-qa-native:latest \
    replay --package fuzz-package \
    --cases fuzz/job-1/results/fuzzing/evidence/crashes > fuzz/replay-1.json
```

## Read the result

The job prints its summary at the end. For a program that watches the job,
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
| `mount a fresh empty output directory` | The output folder has an older job | Use a new folder |
| `Permission denied: '/artifacts/logs'` | Docker made the output folder, as root | Make it yourself first, with `mkdir -p` |
| `set JOB_ID` | The job has no name | Add `-e JOB_ID=NAME` |
| `EMPTY_CORPUS` | There are no example inputs | Add `--corpus seeds`, or `--allow-default-seed` for a poor start |
| `PACKAGE_NOT_INSTRUMENTED` | A normal compiler built the program | Compile with `afl-gcc-fast` or `afl-g++-fast` |
| `fuzz-package exists` | An older package is there | Give `--output` a new name |
| `STATE_EXISTS` | `fuzz/state` has a campaign | Add `--resume`, or use a new folder |
| `RESUME_MISMATCH` | You compiled the program again | Use a new state folder. [`--from-campaign`](../tasks/qa-rocky8.md#engines-and-expansion) brings the old inputs along |

## Limits

- The program must end by itself after each input.
- Without `-fsanitize=address`, many memory errors go unnoticed.
- No crash doesn't mean no bug. Look at the number of executions, and give it
  more time and better examples.
- Tried with one small C++ program, not with a large C++ project. Not tried for campaigns of many hours.

## More

- [Compile a fuzz build](../tasks/fuzz-build.md), also with your own libraries
- [All commands and options](../tasks/qa-rocky8.md), with
  [several CPU cores](../tasks/qa-rocky8.md#several-cpu-cores) and
  [huge memory requests](../tasks/qa-rocky8.md#huge-memory-requests)
- [Explain a crash log with `triage-log`, or merge and shrink inputs with `fixtures`](../tasks/qa-rocky8.md#optional-qa-commands-qa-native)
- [Compare two crashes](../tasks/crash-key.md)
- [The recipe](../../images/qa-native/README.md)
