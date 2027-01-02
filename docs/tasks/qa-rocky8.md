# Fuzzing reference: every option of `qa-native` and `qa-protocol`

To start, use the image pages: [qa-native](../images/qa-native.md) fuzzes a program, and [qa-protocol](../images/qa-protocol.md) fuzzes a server over the network. This page explains each command, option and result of both. Limits that stay the same for your project can go in [its settings file](settings.md).

| Image | Recipe | Covers | Key contents |
|---|---|---|---|
| `qa-native` | `images/qa-native/Dockerfile` | Fuzzing, crash triage, replay, and care of the saved inputs | Rocky 8.10 `clang`/`compiler-rt` (libFuzzer), pinned AFL++ `v5.03c` (LLVM mode and GCC 8.5 plugin), `gdb` 17 (`gcc-toolset-16-gdb`), `valgrind`, `strace`, stdlib `commands/qa_tools.py` |
| `qa-protocol` | `images/qa-protocol/Dockerfile` | Protocol fuzzing and its replay | Isolated `/opt/spt/venv` with `boofuzz==0.4.2` and `scapy==2.8.0`, `socat`, `sqlite`, `tcpdump`, stdlib `commands/qa_tools.py` |

## Building

`make qa-native` and `make qa-protocol` build them. `qa-native` starts from [`spt-compilers`, and `qa-protocol` from `spt-tools-base`](../../images/tools-base/README.md), which Make builds first. Each build installs Rocky's current fixes and lists all packages in `/opt/spt/qa-native-rpms.txt` or `/opt/spt/qa-protocol-rpms.txt`. Compare two builds with `diff`. Like the [build image](offline-image-maintenance.md), each takes the site's dnf repository files with `SITE_REPOS=DIR` and names the repositories it used in `/opt/spt/qa-native-repos.txt` or `/opt/spt/qa-protocol-repos.txt`. Only dnf reads them. `make qa-native AFLPP_SOURCE=DIR` takes the AFL++ source from a folder, as the [build image](offline-image-maintenance.md#get-the-afl-source) does, and otherwise downloads it from GitHub. `qa-protocol` installs Boofuzz, Scapy and what they need from PyPI, each with a [fixed version and checksum](../dependencies.md#update-the-packages-of-the-protocol-fuzzer). The recipes need BuildKit (Docker 23 or later) or `podman build`.

`qa-native` takes gdb 17 from `gcc-toolset-16-gdb`. It installs under `/opt/rh/gcc-toolset-16`, off `PATH`, so the image links it to `/usr/local/bin/gdb`. Rocky's own gdb 8.2 is not installed.

`qa-native` compiles AFL++ against `llvm-devel` and removes it in the same layer, together with the packages it pulled in (`llvm-static`, `llvm-test`, `llvm-googletest`, `libzstd-devel` and `cmake-filesystem` on Rocky 8.10). Only the AFL++ build needs them. The main `RUN` of each image sets `pipefail` itself, because Podman ignores `SHELL` when it writes OCI images.

On the measured Rocky Linux 8.10 builder, rootless Podman 4.9 committed layers through `fuse-overlayfs` and briefly held about four copies of the largest layer. Measured peaks were 4.4 GB for `qa-native` and 0.7 GB for `qa-protocol`, with the base image already present. Keep at least 6 GB and 1.5 GB free for Podman's storage and `TMPDIR` together. If `~/.local/share/containers` sits on a small `/home`, pass `--root` and `--runroot`, and set `TMPDIR`, to a larger filesystem. On that builder, a `storage.conf` named by `CONTAINERS_STORAGE_CONF` did not move rootless Podman's store through `graphroot` alone: set `rootless_storage_path` too, and check the result with `podman info --format '{{.Store.GraphRoot}}'`.

## Engines and expansion

`ENGINE_REGISTRY` in `commands/qa_tools.py` keeps engine dispatch extensible:

- **`libfuzzer`** (`first-class`): Rocky 8.10 `clang` + `compiler-rt` (`-fsanitize=fuzzer,address,undefined`).
- **`afl`** (`first-class`): Pinned AFL++ `v5.03c` (`dbaf11913c1b2702dee5b4d3dcfffd52f1defe50`, SHA-256 verified at build time). Targets are built with `afl-clang-fast` (LLVM mode) or, for code that only builds with GCC, `afl-gcc-fast` / `afl-g++-fast` (the GCC plugin, built against Rocky's GCC 8.5).
- **`honggfuzz`** (`deferred`): Kept in the registry so future engines can be added cleanly; requesting it returns exit code `2` with the code `ENGINE_DEFERRED` in `error`.

`fuzz --build-source` keeps the binary it built and ran at `results/fuzzing/evidence/target/<engine>_target` (mode `0700`). `fuzz-campaign.json` names it in `built_target`, and `target_sha256` is its SHA-256. `built_target` is the path inside the job that built it. To reproduce a finding against the same bytes in a later job, mount the fuzz job's output (for example read-only at `/workspace`) and pass `/workspace/results/fuzzing/evidence/target/<engine>_target` to `triage-log --binary` or `replay --target`. Both run it in place, so on a `noexec` mount copy it to an executable directory first. The paths in `replay_commands` are relative to `results/fuzzing/evidence`. With `--target`, `built_target` is `null`, nothing is copied, and `replay_commands` holds bare file names. `--build-source` works with `--resume`: the same image and the same source, mounted at the same path, give the same binary, unless the code uses `__DATE__`, `__TIME__` or `__TIMESTAMP__`. When the binary differs, for example after a change to the source, its path or the image's compiler, the resume is refused (`RESUME_MISMATCH`); to continue the old campaign, pass the binary kept by the first job with `--target`, in the same image.

A resume also compares the shared libraries that the loader maps when the target starts, with the system's own such as `libc.so.6`. `fuzz-campaign.json` lists their SHA-256 in `target_libraries`. When one changed, is new or is gone, the resume is refused (`RESUME_MISMATCH`) and the message names it. An image with updated system libraries therefore refuses it too. Three cases are not noticed:

- A library that the target opens itself with `dlopen`. Link the harness to it instead.
- Anything that a script used as `--target` runs. The job says so in `limitations`.
- A change made before the first job with this check, when the campaign is older than the check. That job says so in `limitations` and records the libraries.

A new build is another product, so give it its own campaign and let it start from what the old one learned:

```bash
qa-native fuzz --engine afl --target bin/decoder-v2 --state-dir /state/v2 --from-campaign /state/v1 --timeout 3600
```

`--from-campaign` takes the state directory of the earlier campaign, of either engine, and only reads it. Each of its inputs runs once with the new target. One that the target survives is used for fuzzing, also when the target prints a sanitizer report and goes on, or rejects the input. One that crashes the target or does not end in time is a finding, since the old build survived it, and fuzzing goes on without it. `from_campaign` in `fuzz-campaign.json` has the counts. Who tries the inputs differs:

- **AFL++ does it itself,** with those from `--corpus`, [before it fuzzes](#inputs-that-the-target-does-not-survive). The state directory keeps the bad ones too, so a later build that is repaired gets them back.
- **For libFuzzer SPT does it first,** with up to 10 seconds for each input, because libFuzzer would stop at a bad one. It copies those to `results/fuzzing/evidence/rejected-seeds/`, and `rejected` in `from_campaign` lists them. This may take as long as `--timeout`, before the campaign's own time starts. Inputs left after that are not used, and `not_checked_count` counts them. When no input is left, the job ends with `EMPTY_CORPUS` and still reports the findings. A job that is stopped meanwhile ends as a success with `cancelled: true`. Its `fuzz-campaign.json` has no executions and says in `limitations` that the engine did not start. Neither writes to `--state-dir`, so the same command can start again. Seeds from `--corpus` are added without this check.

Points to know:

- This tells whether the new build can run an input, not whether the input still makes sense to it. The engine sorts that out by coverage.
- The crashes of the old campaign are not used as seeds. Run them on the new build with `replay`, for example `--cases` on the `evidence/crashes` folder of the old job. Its hangs are in `evidence/hangs`.
- Use it in the first job only. Later jobs of the new campaign use `--resume`.

Pass an argument to the target with `--target-arg`, once for each: `--target bin/decoder --target-arg=--strict --target-arg=--in=@@`. `@@` is the input file. Without `@@` the input file goes last. Write `--target-arg=-x`, with the equals sign, for one that starts with a dash. The target runs in a private directory, so give files as absolute paths. `triage-log`, `replay` and `fixtures --mode minimise` take the same option: give them the arguments that the campaign had. `replay_commands` shows them. A libFuzzer target gets the arguments after `-ignore_remaining_args=1`, so only its `LLVMFuzzerInitialize` reads them, and `@@` is refused. To replay an input with such a target, pass `--target-arg=@@ --target-arg=-ignore_remaining_args=1` before them. A resume with other arguments is refused (`RESUME_MISMATCH`).

`fuzz`, `triage-log` and `replay` report each crash as a finding, in `tool-result.json` and in a SARIF file: see [Findings](crash-key.md#findings). A libFuzzer campaign also counts the errors that did not stop it, such as UBSan's: see [Errors that did not stop a campaign](crash-key.md#errors-that-did-not-stop-a-campaign). `summary` counts findings, not crashes: several crashes of one bug are one finding.

For a real project, compile the target on the build side and pass it with `--package`: see [Compile a fuzz build in your project image](fuzz-build.md). `qa-native` checks the package against its manifest and runs the target with the packaged libraries. In `fuzz-campaign.json`, `package` holds the manifest's SHA-256, and `compiler`, `instrumentation` and `sanitizers` then describe the package's build.

### Run a job again

Give the same command again, with the same output folder. SPT moves the results of the job before to `earlier/1` in
that folder, the next to `earlier/2` and so on, unchanged, so the newest are always in the same place. This is so for
`fuzz`, `replay`, `minimize`, `triage-log`, protocol fuzzing and its replays, and for `native-ci` too. SPT refuses the folder, and changes nothing in it,
when another job still writes there, when it has a file that no SPT job made, or when the new job reads
from it. The crashes of an older job stay with it, such as in `earlier/1/results/fuzzing/evidence/crashes`, and you can
replay them from there. On a network drive that cannot lock a
folder, SPT looks at the job's heartbeat and files instead. That can miss a job on another machine whose last sign is
more than a minute old, or 10 minutes for a build. Nothing is ever deleted, so remove what you don't need from `earlier/` yourself.

`JOB_ID` is for a program that has to know the run by name. Without it, SPT makes a name with the date and time.

### Several CPU cores

`fuzz` runs one engine process on each core, and gives one result. `--cores`, or `cores` in [`spt.toml`](settings.md), says how many:

| `--cores` | What it takes |
| --- | --- |
| `half` (default) | Half of the machine's logical CPUs, so that the machine stays usable. If Docker limits the container's CPUs (`--cpus`, `--cpuset-cpus`), all that the limit leaves |
| `all` | All of them |
| A number | That many, up to 1024 |

A campaign never gets more processes than there are cores, or than fit in the free memory of the machine or the container, and always at least one. The job says at its start how many it takes and why, and so do `limitations` and the summary if it is fewer than asked for:

```text
It uses 4 of 8 CPU cores, with one fuzzing process on each. --cores all uses them all, and --cores NUMBER as many as you say. Of memory, each needs about 160 MB, and 11.8 GB is free.
```

**On a computer that you also use**, leave the default. Fuzzing keeps its cores fully busy for as long as it runs, so the machine gets warm and loud, and one with weak cooling, such as a laptop, slows itself down. More cores are for a machine that has nothing else to do. The dashboard shows how busy the fuzzing processes are (`CPU`) and how busy everything on that Linux is (`All of Linux`). On Windows, that is only the WSL part, so Windows itself can show more.

To measure the memory, the job runs the target on up to five inputs. An input that makes the target take much more later is not foreseen. If memory runs out, the system ends programs in the container, and the summary says how many.

**What each process does.** With AFL++, the first is the main one. It takes every input that another one kept, and each of the others takes what the main one has, once a minute. They differ in the way they choose and change inputs, as AFL++'s own guide for many cores says. `workers` in `fuzz-campaign.json` has the job of each. With a [package that has more builds](fuzz-build.md#builds-for-several-cores), the main one runs the build with the sanitizer, the second and the ninth the one with CMPLOG, and the others the plain one. An input of the last minute before the end may not have reached the main one yet: it does when the campaign goes on with `--resume`.

libFuzzer processes share one folder of inputs.

**One result.** The runs, the speed and the crashes are those of all processes together. With different builds, `Edges` is the number of the build that reached the most. Each AFL++ process saves its own crashes, so the same one is often there several times. The job runs each saved input once more and leaves out those that reach no code that the others together do not reach, which is AFL++'s own rule within a process. `duplicate_count` says how many, and they are in `left-out-crashes` and `left-out-hangs` in the folders of `raw/afl-out/`. These runs use the target itself, with its sanitizer and its memory limit, and give a hang at least five seconds: `took_seconds` in `crashes.json` is there if it ended then, and else `waited_seconds`. `limitations` says how many hangs had no such run, or none that is longer than the time limit of AFL++: at the end of the job, or with an `--input-timeout` of five seconds or more. For libFuzzer, see [Go on after a crash](#go-on-after-a-crash).

**When AFL++ and the target do not agree.** A faster build has no sanitizer and no memory limit, so a huge memory request can only take long there, and AFL++ rightly saves a hang. If the target itself crashes with that input, the result counts a crash, with its cause, its place and a full report in `raw/hang-that-crashes-*.log`. What AFL++ said stays beside it: `engine_report` in `crashes.json` has the kind, the process and the build, `run_again` has what the target did, and the summary and the finding say both. The file stays in `raw/afl-out/*/hangs`. The other way round, a saved crash that the target does not repeat stays a crash, and the same two fields say so.

One case needs care: each input is compared in the build with the sanitizer. If that build stops at a known bug before it gets to another one that only the plain build reached, the input counts as a copy. After you fix a bug, run the left out inputs on the new build with `replay` too.

**The logs.** `raw/afl.log` and `raw/afl-core-*.log` have one of AFL++'s status lines for each minute, and the last one before each end of a process. AFL++ prints several a second, which in a run of a night can be hundreds of megabytes. All other lines stay.

**When a process ends by itself** without a finding, for example because memory ran out, the others go on. If it had begun to fuzz, it is started again with its inputs. After short runs the wait before that grows, up to ten minutes. The campaign ends only when no process runs and each of them ended six times in a row within a minute. The summary names it, and `workers` has its exit code and its log.

**Go on with another number.** `--resume` works with any `--cores`, also for a campaign that began on one core. All inputs found so far are used, also after a job that was killed while AFL++ moved them to go on. If they can't be brought back at the start of a job, it ends with `STATE_NOT_RECOVERED` and starts nothing. If the state directory has none and the campaign begins again with the seeds, `limitations` says so.

- `--max-runs` is the limit of all processes together. Each gets the same share.
- Each process and its targets have a working directory of their own. A target that writes to a fixed path or listens on a fixed port is started several times at once, so use `--cores 1` for it.
- `replay`, `triage-log` and `fixtures` use one core.

**The state directory stays smaller.** Each process keeps nearly all inputs of the others too. When an AFL++ job on several cores ends, it stores equal inputs once, as hard links: one file with a name in the queue of each process. AFL++ keeps the links when it goes on. It replaces an input that it shortens, so the other processes keep theirs.

- Copy the directory with `cp -a`, `rsync -aH` or `tar`. Other ways can write each link as a file of its own, which is right too but larger.
- With `--engine-arg=-N`, AFL++ writes into its files instead of replacing them, and a custom mutator (`AFL_CUSTOM_MUTATOR_LIBRARY`, `AFL_PYTHON_MODULE`) can do the same. SPT then gives each process its own copies again before it starts. If you use the directory with your own `afl-fuzz` and one of these, make a copy with `cp -r` first, which has no links.
- This takes a minute at most, or 5 seconds after Ctrl+C or `docker stop`, and the next job does the rest. Start the next job when this one has ended: AFL++ refuses a folder that is in use.
- Where the file system has no hard links or no locks, the copies stay. A job that was killed leaves them too, and the next one that ends stores them once.

#### Why each crash happens

AFL++ does not say why an input crashes. So `qa-native` runs each saved crash once more on the target itself, on one core or on several. The summary then names the different bugs with their places, and `raw/crash-*.log` has the full report of each crash in the result.

- With several cores this happens while the campaign runs. With one core it happens at the end, so that the target never runs twice at the same time.
- What is left at the end runs on all cores of the campaign, for at most five minutes. A job that was told to stop takes about five more seconds for it at most.
- Crashes without a known cause can remain: there was no time, the crash did not come back, or the target has no sanitizer and prints nothing. If the summary names other bugs, it then says "maybe more" after their number, and how many crashes are not listed. Replay them to find out.
- The inputs that are left out as repeats run too. AFL++'s rule compares the code that they reach with that of all kept inputs together, so one that crashes in another place can be among them. It is then put back into the result. If there was no time to run all of them, `limitations` says how many did not run.

### Go on after a crash

A campaign goes on until its time is over or you stop it, whatever it finds. `--stop-at-crash` ends it with the first crash instead, and with libFuzzer also with the first hang.

A libFuzzer process always ends at a crash, so `qa-native` starts it again, with all inputs that the campaign has. Each different crash is in the result once, with its own log: `raw/libfuzzer.log` for the first one, then `raw/libfuzzer-crash-2.log` and so on. `duplicate_count` says how many more inputs were saved and left out, because they crashed with the same [key](crash-key.md) or because there were too many without one. The first ten of each crash are in `raw/libfuzzer-out/left-out/`.

- An input of your corpus that crashes the target, or takes longer than `--input-timeout`, [is a finding too](#inputs-that-the-target-does-not-survive). One that was too slow is tried once more first if the limit is at most 10 seconds, because a busy machine can be the reason. With `--state-dir` the input moves to `libfuzzer-crashing/` there, and otherwise to `raw/libfuzzer-crashing/`. `--from-campaign`, which reads a state directory, tries it with the new build.
- Hangs, and crashes whose report has no usable stack, have no key. Of each of the two, the first ten are in the result and the next ten in `left-out/`. `limitations` says how many more there were. Those were not kept, although they can be other bugs.
- If the target ends before it fuzzes, whatever inputs it begins with, libFuzzer can't go on, and the campaign ends early.
- A process starts with a run of all kept inputs. If there are 500 or more, it goes on after a crash with some of them, drawn at random, and takes all of them again after about ten times as long as they take to run. What it finds meanwhile joins the others once a minute. So a bug that is easy to reach takes less of the time. It still takes some: fix such a bug first.

### Inputs that the target does not survive

An input of your corpus, or of [an earlier campaign](#engines-and-expansion), can crash the target or take longer than `--input-timeout`. Then it shows a bug before the fuzzing starts. So it is a finding like one that the fuzzer made, in `evidence/crashes` or `evidence/hangs`. Fuzzing goes on without it, and your folder stays as it is.

- Repeats are left out here too. Of several inputs that crash in the same way, AFL++ saves only the first. On several cores, [the rule for all processes](#several-cpu-cores) also leaves out hangs. So `crash_count` and `hang_count` can be lower than the number of inputs that the target does not survive.
- A campaign tells this once. A job that goes on with `--resume` does not repeat it, unless the job before was killed.
- AFL++ runs all of these inputs before it fuzzes, and each one that is too slow takes the whole `--input-timeout`. If a job ends before that, the next one with `--resume` goes on with the inputs that are left. They get at most half of its time, and the rest is for fuzzing. `limitations` says how many still wait, and `raw/afl-first-inputs.log` has what AFL++ said of them.
- If the target survives none of them, AFL++ has nothing to fuzz with. The job ends soon, and so does each one that goes on with this campaign. `limitations` says so, with what helps. The findings are there all the same.
- To see where the target is when an input is too slow, replay `evidence/hangs`. The summary ends with the command, with the limit of the campaign, if the job found no crash.

### Dictionaries, time limits and other options of the engine

| Option | What it does |
| --- | --- |
| `--dictionary FILE` | Words of the input format, which the engine puts into inputs. AFL++ and libFuzzer read the [same format](https://github.com/AFLplusplus/AFLplusplus/tree/v5.03c/dictionaries). Can be given several times |
| `--input-timeout TIME` | How long one input may take, such as `0.2` or `5`. What takes longer is a hang. Without it AFL++ takes a limit from the speed of the seeds, up to a second, and a hang is what takes longer than a second. libFuzzer allows 20 minutes then, and rounds up to whole seconds |
| `--engine-arg ARG` | Any other argument of `afl-fuzz` or libFuzzer. One that the engine does not know is refused. Repeat it for each, also for an option and its value: `--engine-arg=-G --engine-arg=4096`, or `--engine-arg=-max_len=4096` |
| `--engine-env AFL_NAME=VALUE` | Any other [variable of AFL++](https://github.com/AFLplusplus/AFLplusplus/blob/v5.03c/docs/env_variables.md) |

```bash
docker run --rm -it --network none --user "$(id -u):$(id -g)" -e JOB_ID=fuzz-xml \
    -v "$PWD":/workspace:ro -v "$PWD/out":/artifacts "$IMAGE" \
    fuzz --engine afl --package pk-xml --corpus seeds --timeout 3600 \
    --dictionary xml.dict --input-timeout 0.5 --engine-arg=-G --engine-arg=4096
```

They hold for all processes of a campaign. A file that an `--engine-arg` or `--engine-env` names needs its full path in the container. `qa-native` refuses the options that it sets itself, such as `-o` or `-fork`, and names its own option for the same thing. `engine_options` in `fuzz-campaign.json` has what you gave.

### What a job prints

This holds for `qa-native`, `qa-protocol` and `qa_protocol_target.py`. A job says on stderr what it starts and how long that takes. While it fuzzes or replays, it prints a line every 5 seconds in the first minute, then every 30 seconds, and after an hour every 5 minutes. For a campaign these lines are [a table](#the-table-of-a-running-campaign), and in a terminal there is [a dashboard](#the-dashboard) instead. Ctrl+C or `SIGTERM` ends it early and keeps the results, and the summary then says so. Use `docker stop -t 60`: after 10 seconds, plain `docker stop` kills a job that is still writing its results. A killed `qa-native` campaign has no result, but the inputs that it learned stay: with `--state-dir`, run it again with `--resume`. Without it, give a new campaign `--corpus` with `evidence/seeds/` of a libFuzzer job, or with the folder `queue/` of a process in `raw/afl-out/` of an AFL++ job. A replay of `qa-native` gives no result for the input that runs then.

At the end the job prints its summary, which is also in `reports/` below its results folder. The summary names the different bugs with their place and where the files are. If a campaign found something, it ends with the command that replays it.

That command has the folders, the package or target and its arguments filled in. A container can't always see which folder of the host is mounted in it, for example when the folder is on another disk than Docker's own files. The command then has names such as `FOLDER_AT_WORKSPACE`, and a line under it says what to put there. To have them filled in, start the job with `-e HOST_WORKSPACE="$PWD"` and the same for `HOST_ARTIFACTS`. A job of [`spt run`](runs.md) ends with its own short command instead: `spt run replay fuzz 3`. The name of the image is always SPT's own: if yours has another name, change it. `qa_protocol_target.py` does not print the values that `-e` sets for your program, because they can be passwords.

If stdout is no terminal, the job prints [one line for a program](#read-the-result-in-a-program) there, and then the summary on stderr. With `docker run -t`, or when `qa_protocol_target.py` runs in a terminal, there is only the result for you: the outcome in a band, what went wrong and where, the most telling numbers, and the command that replays it. The whole summary is in its file. A terminal without colors, such as `TERM=dumb`, gets the summary itself. `job-report.json` is written in both cases.

The summary of a campaign does not repeat what an engine can never tell:

- AFL++ keeps nothing that the target prints. So its campaigns cannot say which errors the target reported and survived. [SPT finds out itself](#why-each-crash-happens) why the saved inputs crash.

### The dashboard

In a terminal, `fuzz` and a protocol campaign fill the window with a dashboard that you can leave open for days. With `docker run`, that needs `-it`. `qa_protocol_target.py` needs no option. It is there if stderr is a terminal, so `> result.json` still takes the JSON. If there is none, the job's first line says why, and what to change. At the end the terminal is as it was before, and the summary follows there.

The colored band at the top says how the campaign is:

| Band | What it means |
| --- | --- |
| Green, `RUNNING` | It works, and found nothing new in the last 10 minutes |
| Red, `NEW CRASH` or `NEW PROBLEM` | The last new one is less than 10 minutes old. A problem of a protocol is new if its check or its message field is, also compared with the earlier jobs of a campaign that goes on. Only a problem of several fields changed at once is new in each job |
| Red, `TARGET DOWN` | The server accepts no connection, or its container has not run for more than 10 seconds since its last start |
| Blue-green, `PLATEAU` | AFL++ found no new input for more than half of the run, once the run is over 10 minutes. It goes on as before. That is normal: a campaign often finds nothing for hours and then gets further |
| Yellow, `NOTHING NEW` | For more than 10 minutes, almost since the start, AFL++ has found no new input. The target may not read its input, or it is so small that all was found at once. A job that goes on with `--resume` shows `PLATEAU` instead |
| Yellow, `STUCK EARLY` | The fuzzer has reached 50 edges or fewer after 10,000 runs, or after 1,000 runs and 5 minutes of a slow program, and that is less than 5% of all. [Most often the program rejects every input](#a-campaign-that-gets-almost-nowhere) |
| Yellow, `VERY SLOW` | For a minute, AFL++ has had less than 5% of a speed that it held before. With a long `--heartbeat-interval`, for three intervals |
| Yellow, `STUCK` or `NO NEWS` | No new run or test case for 30 seconds, or no word from the fuzzer for a minute. With a long `--heartbeat-interval`, three intervals. libFuzzer has no `STUCK`: an input that takes longer than `--input-timeout`, or 20 minutes without it, is a hang, and the process starts again |
| Yellow, `PROCESS ENDED` | One of several fuzzing processes ended, and the others go on. [It can be started again](#several-cpu-cores) |
| Red, `NO PROCESS RUNS` | All of them ended |
| `STARTING`, `STOPPING`, `TIME IS UP`, `ENDED` | It tries the first inputs, or it has ended and saves the results |

Below it are the numbers of [the table](#the-table-of-a-running-campaign), the speed and the progress over the whole run, and what happened, the last first. In a small window the less important parts are left out. The crashes of the single processes can add up to more than the total, which leaves out the copies. The places of the crashes are in the summary at the end. libFuzzer says its count of runs only now and then, so `Runs` is then the least that it can be.

`Ctrl+C` stops the campaign and keeps the results. `Ctrl+Z` does nothing. If the terminal takes no more text, as on a computer that sleeps, the campaign goes on and writes its results. The job then ends once the terminal takes the summary. Docker keeps what a container prints until it is removed, which is about 65 to 100 MB for each day of a dashboard. `--log-driver none` after `docker run` avoids that. For the table instead of the dashboard, set `TERM=dumb`, with Docker as `-e TERM=dumb`. `NO_COLOR=1` turns the colors off. If a job was killed and the terminal stays odd, type `reset`.

### The table of a running campaign

```text
  Time             Runs   Runs/s  Crashes  Hangs    Edges   Inputs    New input
  0:40 of 1:00    9,762      245       40      0    1,811      199     0:00 ago
```

| Column | What it means |
| --- | --- |
| `Runs` | How often the target ran |
| `Runs/s` | The speed: of the last minute, or the average before the first one is over. Below about 100, look for something slow in the target |
| `Crashes` | Saved inputs that crash the target. AFL++ keeps one for each new path to a crash, so many of them can be the same bug |
| `Hangs` | Saved inputs that did not finish in time |
| `Edges` | How many branches of the program's code the inputs reached so far. As long as it grows, the campaign still learns |
| `Inputs` | The inputs kept because each reached something new. AFL++ calls them the corpus |
| `New input` | How long ago the last of these was found. Hours without one are normal in a long run. If it stays so, better seeds may help |

A `-` means that the engine did not say it yet, or, as with libFuzzer and `New input`, that it never does. The summary has the last values, and with AFL++ also the full rounds through the inputs and the stability. A stability well below 100% means that the same input does not always take the same way through the target, for example because of threads or random numbers, and AFL++ then works worse.

AFL++'s own screen is off, also in a terminal: it would make a log unreadable. These numbers come from the file that AFL++ writes for this purpose, `fuzzer_stats`. The complete file is in `raw/afl-out/default/` of the results, and those of the other processes are beside it. There is no percentage of code covered: AFL++'s own one (`bitmap_cvg`) is of its table of 65,536 entries and not of your program.

For a protocol, the columns are the test cases, the cases per second, the failing cases, how often the target died (with a target in its own container), and the message field that the current case changes.

### Read the result in a program

`job-report.json` has the [form of every SPT answer](answers.md), and stdout has the same as one line if it is no terminal. A job that did not start, for example because of a wrong option, prints such a line too, with an `error`, and leaves no file. If `qa_protocol_target.py` itself fails after the fuzzer wrote its report, such as `CONTAINERS_LEFT`, only the line has that error.

| Field | What it says |
| --- | --- |
| `data.job` | The `id` of the job, its `stage`, `started_at`, `seconds`, `exit_code`, and a `message` for a person |
| `data.campaign`, `data.replay`, `data.triage` or `data.fixtures` | The counts and facts of the job. The files in `normalized/` have the same and more |
| `data.stop_reason`, `data.cancelled` | Why a campaign ended, and whether somebody stopped it |
| `gaps` | What the job could not do. Crashes and other findings are no gaps, but crashes whose cause is not known are |
| `error` | Why the job failed. With exit code 1 and `error` null, a replay did its work, and an input still crashes or did not run to its end in time |

| Code in `gaps` | Meaning |
| --- | --- |
| `STOPPED_EARLY`, `TIME_IS_UP` | Somebody stopped a job that had a limit, or a protocol replay reached its `--timeout`. A campaign without a limit lacks nothing when you stop it |
| `ENGINE_ENDED_EARLY` | The engine stopped by itself, see **Early ends** in [the lifecycle](#campaign-lifecycle-orchestrator--site-supervision) |
| `CRASHES_NOT_EXPLAINED` | Saved crashes without a report of their cause, so there can be more different bugs than the job names. [AFL++ crashes run once more](#why-each-crash-happens) to find it, so some stay only if that did not work. Replay them |
| `LIMITATION` | Something else that this job could not do or check. Only `message` says what |
| `INPUTS_NOT_RUN`, `INPUTS_TIMED_OUT`, `INPUTS_FAILED_TO_RUN` | Inputs that a replay says nothing about: it ended before them, they took longer than `--timeout` or `--slow-after`, or the program could not start |
| `OUTPUT_SHORTENED` | Inputs for which a replay kept only the start and the end of [what the target printed](#optional-qa-commands-qa-native) |
| `CHANGED_LINES_NOT_KNOWN` | Bugs for which a replay with `--change` [can't tell whether the changed lines ran](crash-key.md#did-the-changed-lines-run) |
| `LOG_NOT_UNDERSTOOD`, `INPUT_NOT_RUN`, `DEBUGGER_FAILED` | What `triage-log` could not read or run |
| `TARGET_UNREACHABLE`, `CASES_SKIPPED`, `FINDINGS_NOT_LISTED`, `EARLIER_JOBS_LOST` | What a protocol campaign did not reach or cannot list |
| `RECORDS_STOPPED`, `RECORDS_LOST`, `RECORDS_NOT_COPIED`, `NO_PACKET_CAPTURE` | Traffic that is not in the output |
| `STATE_CHECKS_OFF`, `STATE_CHECK_GIVEN_UP`, `STATE_CHECK_NOT_ASKED`, `MESSAGES_NOT_TRIED`, `MEMORY_NOT_COMPARED` | Damage that the job may not have seen |
| `TARGET_FILES_INCOMPLETE`, `TARGET_LOGS_NOT_KEPT`, `TARGET_MEMORY_NOT_READ`, `TARGET_STATE_NOT_READ`, `TARGET_STOP_NOT_CONFIRMED` | What is missing of the target's own container |
| `TARGET_LOG_NOT_READ`, `TARGET_LOG_INTERRUPTED`, `TARGET_THREADS_NOT_READ` | Signs of the target that SPT did not see, so a finding from its log or its threads can be missing |
| `GAPS_NOT_KNOWN` | The image with the fuzzer is older than the host command, and does not list its gaps |
| `FINDINGS_NOT_RUN`, `FINDINGS_NOT_REPLAYABLE` | Findings that a protocol replay did not try or cannot try |

| Code in `error` | Meaning |
| --- | --- |
| `INVALID_ARGUMENTS`, `JOB_NOT_STARTED` | The options are wrong, or the job could not begin, for example because another job still writes to the output folder |
| `NO_INPUTS`, `NO_INPUT_RAN` | A replay had no input, or none of them ran to its end in time |
| `LOG_MALFORMED`, `CRASH_NOT_REPRODUCED` | `triage-log` could not use the log, or the input does not crash the program that it was given |
| `FUZZER_FAILED`, `CRASH_NOT_SAVED` | The engine did not end as it should or did not get to fuzz, or it found a crash and could not save its input |
| `STOPPED`, `CANCELLED` | Somebody stopped the job before it had a result |
| `FUZZER_DIED`, `FUZZER_STUCK`, `CONTAINERS_LEFT`, `REPORT_UNREADABLE` | `qa_protocol_target.py`: what went wrong with the containers, also after the fuzzer wrote its report |
| `REPORT_NOT_WRITTEN`, `INTERNAL_ERROR`, `JOB_FAILED` | The job could not leave its report, a fault in SPT, or another failure that only `message` explains |

Other codes are of one option or file, such as `BAD_MAX_RUNS`. Their `message` says what to change.

### Progress for a program

A site or a script that watches a job reads `heartbeat.json` in the output folder. Every `fuzz`, `replay`, `triage-log`, `fixtures` and protocol job writes it. It always holds the last state in the [form of every SPT answer](answers.md), and is replaced in one step, so a reader never sees half of it.

While the job runs, `status` is `running`. After that it is `ok`, or `error` with the reason. It says how the job ended only once `job-report.json` is in its place, and `saving` is true until then. If a report does not fit on a full disk, there is none, and the heartbeat ends with `REPORT_NOT_WRITTEN`. The gaps are only in `job-report.json`. These fields are in `data`:

| Field | What it says |
| --- | --- |
| `progress` | The step in words, and `done`, `total` and `percent` of it. They are null if the job has no end or does not know. Null in the last heartbeat |
| `timestamp` | When it was written. A running job writes every few seconds. If `state` is `running` and this is over a minute old, the job was probably killed. A larger `--heartbeat-interval` makes this slower |
| `state` | `starting`, `checking_seeds` or `running`, and at the end the stop reason, `completed`, `cancelled` or `error` |
| `interval_seconds` | How many seconds can be between two heartbeats while the job runs |
| `elapsed_seconds`, `planned_seconds` | How far the job is. `planned_seconds` is 0 for a campaign that runs until it is stopped. `planned_runs` or `planned_cases` are there if the job has such a limit. With `--resume`, AFL++ counts the runs of the earlier jobs in `exec_count`. `job_exec_count` has those of this job, which count for `planned_runs` |
| `exec_count`, `crash_count`, `hang_count` | The counts of `fuzz`. In a resumed AFL++ job, `exec_count` goes on from the earlier jobs |
| `execs_per_second`, `edges_found`, `corpus_count`, `seconds_since_new_input` | The other columns of its table |
| `huge_request_count`, `huge_request_max_bytes`, `huge_requests` | The number of different [huge memory requests](#huge-memory-requests) so far, the largest one, and the last 10 of them: `requested_bytes`, `place` (file and line), `functions`, and `saved_as`. That is `hang` if the engine took the input for a slow one. They are there with libFuzzer, and with AFL++ on several cores. There, SPT runs each saved input once more to find out |
| `edges_total`, `few_edges` | About how many edges the program has, and whether the campaign [gets almost nowhere](#a-campaign-that-gets-almost-nowhere). For `afl-gcc-fast`, SPT counts the blocks of code in the program. `edges_total` is 0 if the fuzzer can see none of the code that runs. Both are missing if the size is not known |
| `corpus_waiting`, `rounds_done`, `timeout_count`, `stability_percent` | More from AFL++: the inputs that wait for their first turn, the full rounds, the runs that took too long, and the stability |
| `test_case_count`, `failure_count`, `cases_per_second`, `changing`, `target_deaths` | The columns of a protocol campaign. `changing` is a list |
| `problem_count`, `problems` | The different problems of a protocol campaign so far, and the last 10 of them: the `check` that failed, the `message` and the `field` that was changed, how many `times`, and whether it is `known` from an earlier job of the campaign. The last heartbeat has only the count |
| `saving` | True once the work is done and the job saves the results |
| `findings_done`, `replay_reproduced`, `replay_flaky`, `replay_changed`, `replay_not_reproduced`, `replay_not_replayable`, `replay_not_run` | How far a `replay` of `qa-protocol` is, and how many findings had each result. `replay_not_run` are those that it did not try, for example because its time was up |
| `passed_over`, `resumes_at` | Only at the start of a protocol campaign that goes on: how far it is on the way to its next case. This took 50 seconds after 3.4 million cases, and it counts towards `--timeout` |
| `cores`, `workers` | How many processes `fuzz` has, and a list of them. Each has `name`, `job`, `state` (`starting`, `running` or `ended`) and, once known, its own `execs_per_second`, `crash_count`, `corpus_count`, `seconds_since_new_input` and `cpu_percent` (100 is one core) |
| `cpu_percent`, `memory_bytes`, `memory_limit_bytes` | What `fuzz` uses: the part of the CPU cores that it may use, the memory of its container, and the limit of that if there is one |
| `machine_cpu_percent`, `machine_cores` | How busy all CPUs of the machine are with everything that runs on it, and how many there are. In a virtual machine, such as WSL, it is that of the virtual one |
| `inputs_done`, `inputs_total`, `reproduced_count` | How far a `replay` of `qa-native` is |

A field that is not known yet is missing. If the file cannot be written, for example because the disk is full, the next heartbeat tries again. A `--heartbeat-file` with this same path gets its lines, as before, and there is no such object then. If there is no file, the job stopped before it could use the output folder, and its last lines say why. To keep every heartbeat and not only the last, add `--heartbeat-file`: see [the lifecycle](#campaign-lifecycle-orchestrator--site-supervision).

### A campaign that gets almost nowhere

Many programs check an input first, and drop it if anything is wrong. A fuzzer can then make a million runs and test only these checks. SPT says so, in the dashboard, in the lines and in the summary: `The fuzzer gets almost nowhere: 1,000,000 runs reached 8 edges, and the program has about 1,514.` For a program, it is a gap of the answer, `few_edges` in the heartbeat, and a text in `limitations` of `fuzz-campaign.json`.

It says so after 10 seconds and 10,000 runs, or for a slow program after 5 minutes and 1,000 runs, if the campaign has reached 50 edges or fewer and less than 5% of all. So a small program gets no warning. A job that found a crash gets none either, because the crash can be what stops it. If the fuzzer gets past 50 edges later, the lines and the dashboard say that too. What helps:

1. Give it valid inputs with `--corpus`, such as recorded messages or the inputs of your tests.
2. Leave out a checksum or signature in the build that you fuzz. Changed inputs never have the right one.
3. If both are fine, look whether the harness passes the input to the code that you mean. A harness for a small part of a large library can also reach few edges, and then nothing is wrong.

If the fuzzer can see none of the code that runs, SPT says `The fuzzer runs blind`, also in a job that found a crash. The program was then linked for the fuzzer but [compiled with another compiler](fuzz-build.md#is-the-code-compiled-for-the-fuzzer). `edges_total` is 0.

Without the warning, the campaign can still miss much: compare the edges with the size in the summary. Code that no fuzzer's compiler built, such as a ready-made library, is not in these numbers.

### Huge memory requests

An input that makes a program ask for a huge amount of memory is a security problem: whoever sends it can use up the memory of the machine. The operating system decides what happens next. One machine refuses the request and the program crashes. Another one grants it, and the program becomes slow, which looks like a hang, or works as if nothing had happened.

So `fuzz`, `replay` and `triage-log` end a target when it asks for more than 1024 MiB at once. That is a crash on every machine, with a finding of its own: rule `crash-huge-allocation`, severity `high`, `CWE-789`. It names the size and the place in the code that asked.

With libFuzzer, and with AFL++ on several cores, the job says so while it runs, in the dashboard and in the lines: `An input is slow because of memory: it asks for 1.5 GiB at once in read_header at parse.c:88`. A program reads the same in [`huge_requests`](#progress-for-a-program). AFL++ itself only says that an input crashes or is slow. SPT knows the reason, because it [runs each one again](#why-each-crash-happens) on the target itself.

- `--max-allocation-mb MB` changes the limit, for example for a program that takes one large pool when it starts. `0` turns it off. Give a replay the limit of its campaign.
- The target must be built with AddressSanitizer. Without it, a huge request can be listed as a hang, or not at all: replay the hangs against a build that has it. `max_allocation_mb` in `fuzz-campaign.json` and `replay-result.json` is `null` if there was no limit. Under `--valgrind` there is none.
- It is the size of one request that counts. A program that takes much memory in small pieces is not noticed. If AddressSanitizer itself reports that memory ran out at a request under 16 MiB, the kind is `out-of-memory`.
- A target of clang holds its own AddressSanitizer. The limit then acts only after the memory was taken, so the machine can still refuse it first. The finding is the same, but the size can be missing.
- libFuzzer has limits of its own. `qa-native` sets them to match: `-malloc_limit_mb` to the same value, and `-rss_limit_mb`, for all memory in use, to twice that and at least 2048. They also hold for a target without AddressSanitizer. A replay of such a target has no limit, so a huge request found there may not come back.

## Optional QA commands (`qa-native`)

- **`triage-log`** (`27`): Deterministic parser for ASan, UBSan, TSan, MSan, Valgrind, and signal crash logs. Distinguishes `parsed`, `malformed` (empty / binary null bytes), and `unrecognized`. Emits an explicit `reproduction` object (`not_attempted`, `reproduced`, `not_reproduced`, `timeout`, or `execution_error`). A reproduced crash then runs once more under gdb, and the `debugger` object keeps where it stopped: `status` (`captured`, `no_stop`, `timeout`, `unavailable`, `execution_error` or `not_attempted`), `signal`, `top_frame` and up to 64 `frames`. gdb writes its own output to `raw/gdb.log` through its logging file; the target's output under gdb goes to `raw/gdb-run.log`. So a target that prints lines shaped like gdb's, for example by echoing a crafted input, cannot pass them off as gdb's stop line or backtrace, even from a child it forked. This guards against what the target prints, not against a target that opens `raw/gdb.log` by name and writes to it. gdb runs in batch mode with no init files, no scripts loaded from the binary and no debuginfod. Its result never changes the job's status, the frames read from the log or the hashes. It can decide which report counts as fatal, the `confidence`, and whether there is a [crash key](crash-key.md). `--no-gdb` skips it. A stopped job (`SIGTERM` or Ctrl-C) ends the gdb run within 5 seconds; the reproduction run before it still runs to its end or to `--repro-timeout`. gdb detaches any process the target forks, so a timed-out gdb run can leave those processes running; in the one-shot container they end with the job, but on a host run they do not. triage-log uses gcc-toolset-16's gdb when it is installed, else the first `gdb` on `PATH`. Never swallows reproduction failures with `|| true`. Scheduling and model-assisted review remain in the downstream orchestrator, outside SPT.
  `crash-triage.json` also lists every report of the log, a crash key that stays the same between a campaign and its replay, and, with `--campaign DIR`, the fuzzing job that found the input: see [Compare two crashes](crash-key.md).
- **`replay`** (`28`): Replays every regular non-symlink file in `--cases` against `--target` (optional `--valgrind`). Emits a 1:1 entry per case in `replay-result.json`, distinguishing `not_reproduced`, `still_repro`, and `environment_error` (including timeouts and zero-case directories). For an input that does not end in time, a program with AddressSanitizer also says where it was then, and the summary counts these places. Each such input takes the whole `--timeout`, so `--max-timeouts N` ends the job after N of them. Without it all inputs run. `--slow-after TIME` is how long the fuzzer allowed for one input. What ends later, but within `--timeout`, runs once more, because a busy machine can be the reason. If it is too slow again, it counts as one that did not end in time, and `took_seconds` says how long it took. Without the option, a program that is as slow as before looks repaired. An input that was saved for a crash, whose name begins with `crash-`, is not measured. `not_reproduced` means that the input did not crash this time, which does not prove that the bug is fixed. The exit code is 0 if no input crashed, 1 if one did or if some did not run to their end in time, and 2 if none did, so a script can use it as a regression check. With `--baseline FILE` each crash is also compared with the earlier one of the same input: see [Compare a replay with an earlier job](crash-key.md#compare-a-replay-with-an-earlier-job). After a change to the program it says which bugs no longer crash: see [Try a fix](crash-key.md#try-a-fix). `--keep-going` shows what comes [after the first error](crash-key.md#see-past-the-first-error).
  Of what the target prints for one input, `raw/case-NNNN.stdout.log` and `raw/case-NNNN.stderr.log` each keep up to 20 MB: most of it from the start, and the end. A line in the file says how much is missing between them, and `output_cut` of the input in `replay-result.json` has the size before and after. The outputs of the `--control` input and of the runs under gdb are cut in the same way. `--max-output-mb MB` changes the limit, or `max-output-mb` in the `[replay]` part of [`spt.toml`](settings.md). `0` keeps everything. The least is 18, because a crash report is read from the first 16 MB and the last one.
- **Core dumps:** `qa-native` turns core dumps off for everything it runs, by setting the core limit to 1. A limit of 0 does not turn off dumps that go to a program of the host, such as `systemd-coredump`, and a crash then ends only when that program has read the dump. If the container starts with a hard limit of 0 (`--ulimit core=0`), `qa-native` cannot change it. `replay` and `triage-log` then wait up to 60 seconds longer for a program that is writing a core dump, but AFL++ can save a slow crash as a hang. Use `--ulimit core=1` or leave the option out.
- **`fixtures`** (`29`): Supports `--mode deduplicate`, `--mode merge`, and `--mode minimise` (`afl-cmin`). Operates on copies, disambiguates filename collisions deterministically, and verifies input directory immutability via before/after SHA-256 manifests.

`triage-log` names an ASan report by its own `ERROR: AddressSanitizer:` line (`attempting double-free` is `double-free`, `attempting free` is `bad-free`). `replay` and `triage-log`'s reproduction run targets with `ASAN_OPTIONS=abort_on_error=1:symbolize=1:detect_leaks=0:handle_abort=1:disable_coredump=0:verify_asan_link_order=0`, so in an ASan build `abort()` and a failed `assert()` print an ASan `ABRT` report with a stack; without `handle_abort=1` they leave no report and `triage-log` calls the empty log `malformed`. Fuzzing keeps ASan's defaults, so the same `abort()` in an ASan libFuzzer harness is `libfuzzer` / `deadly-signal` in the campaign log and `asan` / `ABRT` in `replay` output: compare such crashes by input or [crash key](crash-key.md), not by `crash_type`. In a campaign's own log, a crash that only libFuzzer's handler reports, such as `abort()` or a failed `assert()` in a harness, is `sanitizer: "libfuzzer"`, `crash_type: "deadly-signal"`. That line also counts as a reproduced crash, because libFuzzer exits 77 without a signal.

### Planted-bug campaign target

`examples/qa/native/campaign_bugs.h` is a benign target with eight planted bugs, each behind its own three-byte key. `campaign_libfuzzer.c` and `campaign_file.c` are its libFuzzer and file-input (AFL++, replay) entry points, and `-DSPT_FIXED` builds a patched copy. `tests/containers/qualify_qa.py` (`PLANTED_BUGS`) runs real campaigns against it and checks the whole path: each sanitizer-visible bug is found, saved, named by `triage-log`, and reproduced; libFuzzer and AFL++ each find planted bugs from harmless seeds and save nothing unexpected; libFuzzer's find has the same crash key in the campaign's log and in its replay, which `--baseline` calls `same`; and every AFL++ crash replays against the plain build and is `not_reproduced` against the patched build.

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

`tests/containers/qualify_chain.py` (CI: `chain-qualification.yml`) runs the same target through native-rocky8, qa-native and `scripts/file_jobs.py`. Fuzz, triage and replay jobs read the earlier job directory as it was produced. Native fixtures and crash inputs are unpacked or copied on the host first, and checked against their recorded SHA-256s. The script checks each hand-off:

- **Native fixtures.** native-rocky8 packages the target with `package-fixture --from-workspace`: plain and patched `unit-sanitized` builds and a plain `unit-derived` build. Each unpacked binary must match `binary_sha256`.
- **libFuzzer per key.** For each sanitizer-visible key, `fuzz --build-source` saves its binary. `triage-log` and `replay` then use that saved binary from the fuzz job directory, with the same SHA-256s. Triage of the replay log must name the same bug, except that `ABR` becomes `asan` / `ABRT` because replay runs with `handle_abort=1`.
- **Native replays.** The libFuzzer inputs replay against the native fixtures: all reproduce on the sanitized plain build and all are `not_reproduced` on the patched build. On `unit-derived`, exactly the bugs listed above as "not detected" are `not_reproduced`. The gcc fixture's triage must name each bug as triage of the clang harness's replay does, `abort()` included.
- **AFL++.** The AFL++ `--build-source` campaign must run its whole budget (`ended_early` false). Its crashes replay against its saved binary and against both sanitized fixtures.
- **File jobs.** Every job directory passes `file_jobs.py validate --mode job` against the producer's manifest digest. `convert` turns the AFL++ crashes and every one of the fixture's sanitizer logs into findings. qa-protocol takes no part in the planted-bug hand-offs: it runs its own built-in clean campaign, which must report no failures, and its job directory is validated with the rest.

For every planted bug the crash key must be the same in the campaign's log, its replay, the gcc fixture and, for the bugs AFL++ found, the replay of AFL++'s input. No two planted bugs may share a key. The triage record must name the campaign, with the same input, binary and build ID.

Gaps in the older hashes that the script records but does not assert:

- `stack_hash` differs between a fuzz run and its replay.
- For `DFR` the top frame is sanitizer code inside the binary, so `dedup_hash` includes the binary's path, which differs between fuzzing and replay.
- For `ABR` the crash type differs (`deadly-signal` while fuzzing, `ABRT` in replay). In replay the top frame is also in libc at a randomised address, so `dedup_hash` changes on every replay, even of the same binary from the same path.

`triage-log` and `fixtures --mode deduplicate|merge` need only Python 3.11 or later with its standard library, and can also run directly on a host without a container. In host mode, `--log` and `--input` accept explicit caller paths directly (container deployments rely on read-only `/workspace` mounts to bound access):

```bash
JOB_ID=host-triage python3.12 commands/qa_native.py triage-log \
  --log ./crash.log --artifacts-dir ./out-triage
```

## Rootless Podman and SELinux flags

Both images run as non-root `1001:1001` with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m`:

- Rootless Podman: add `--userns=keep-id:uid=1001,gid=1001`.
- Docker: add `--user "$(id -u):$(id -g)"`.
- ASan runs with `detect_leaks=0` because LeakSanitizer requires `ptrace` under `--cap-drop=ALL`.
- `qa-native` runs AFL++ with `AFL_SKIP_CPUFREQ=1`, `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1`, `AFL_NO_AFFINITY=1`, `AFL_NO_UI=1`, and a private `AFL_TMPDIR` under `/tmp` so `--privileged` is not required.

## Protocol QA (`qa-protocol`)

### What is boofuzz, and what is SPT

The fuzzer is [boofuzz](https://github.com/jtpereyra/boofuzz), an open source protocol fuzzer and the successor of Sulley. It takes the messages that your script describes, changes one or more fields at a time, sends them and keeps a database. Your script uses boofuzz's own words, so its manual holds here too. The job's first lines, its summary and `boofuzz_version` in the campaign record say which version runs.

SPT adds what is around it: it tries [boundary values](#boundary-values-first-in-every-field) first in every field, starts your program [in its own container](#a-target-in-its-own-container) and again after a crash or hang, notices [damaged data](#state-checks) and [huge memory requests](#messages-that-take-a-lot-of-memory), sorts the failures into findings, and [replays](#replaying-findings) them.

`qa-protocol run` runs a real **Boofuzz** campaign against a local target over TCP, UDP or TLS. SPT builds the boofuzz `Session` itself: the target connection, the results database, the logger, the case window, the time budget and the stop handling. The campaign script only describes the protocol.

### Campaign scripts

A campaign script defines `define_campaign(session, ctx)`. In it, the script adds its messages with boofuzz's `s_initialize`/`s_*` blocks, connects them with `session.connect(...)`, and may add a reply check with `session.register_post_test_case_callback(...)`. It must not create a `Session`, `Target` or connection, or call `session.fuzz()`. `ctx` gives `host`, `port`, `transport` (`--transport`), `protocol` (`--protocol`) and `mode` (`--mode`).

- Start from `examples/qa/protocol/campaign_template.py`. It fuzzes `examples/qa/protocol/stateful_target.py`, a small multi-threaded key-value server on TCP and UDP that keeps its state across connections. In the image both are in `/opt/spt/examples/qa/protocol/`. Relative `--campaign` and `--target-script` paths are taken from `/workspace`:

  ```bash
  JOB_ID=demo qa_protocol.py run --campaign /opt/spt/examples/qa/protocol/campaign_template.py \
    --target-script /opt/spt/examples/qa/protocol/stateful_target.py --max-cases 0 --timeout 60
  ```

  On the lab host the template's whole case space (about 2,000 cases, after boofuzz skipped the elements that failed three times) took from about 4 seconds to more than 15 seconds, depending on the host's load. A run that gets through all of it ends as `completed` with `exhausted: true`, before the budget.

- The script is loaded from its own file, so keep it in one file. A script may set some session settings through a module-level `SESSION_OPTIONS` dict and the socket timeouts through `CONNECTION_OPTIONS`. The template lists the allowed keys. Any other key is refused (`CAMPAIGN_OPTION_INVALID`). `STATE_CHECKS` names known-good requests that show silent damage (see **State checks**).
- For a length-prefixed field (a length then that many bytes) use `ctx.text(...)`, and for a fixed-width integer `ctx.integer(...)`, rather than `s_size`/`s_string`: these try the field's extreme values first and send the empty, oversized and mismatched lengths a plain `s_size` + `s_string` field never can (see **Boundary values**).
- Errors stop the job with an error code: `CAMPAIGN_HOOK_MISSING` (no `define_campaign`), `CAMPAIGN_SCRIPT_ERROR` (the script failed to load, the hook raised, or it called `session.fuzz()`), `CAMPAIGN_EMPTY` (no messages connected), `BOOFUZZ_ERROR` (boofuzz itself raised), `KNOWN_FAILURES_INVALID` (the list of earlier failures given to a resumed session cannot be read).
- SPT's defaults: `web_port=None`, 2-second send and receive timeouts, `receive_data_after_fuzz=True`, and `restart_sleep_time` 0.5 seconds. With no restart handler, boofuzz sleeps that long after every failing case. Its own default is 5 seconds.
- `--builtin-benign` runs the built-in hook script `benign_boofuzz_campaign.py` against `benign_tcp_target.py`.
- The Session's results database is always `raw/boofuzz-results/run-boofuzz.db`. Boofuzz's own default path is not used, so a script can no longer end with `BOOFUZZ_DB_MISSING`.

### Boundary values (first, in every field)

Almost every field should try its extremes — a huge negative value, 0, a huge positive value, and for text an empty field and a very long one — and should try them first, not buried tens of thousands of cases into a run. SPT does this by default.

- **A first pass runs the extremes before the ordinary fuzzing.** `--boundary-first` is `on` by default (`off` turns it off). Before boofuzz's normal depth-first run, SPT walks every message and, for each field it can classify, sends that field's extreme values once: for an integer 0, 1, the minimum and maximum and their off-by-ones; for a plain string empty and a long run; for a length-prefixed helper field the shapes below. The ordinary run then follows and is unchanged. The first pass is a stable, deterministic prefix, so the case numbering that `--resume`, the traffic records and the state checks depend on is preserved. `--boundary-first` is part of the campaign identity, so a resume cannot flip it (`RESUME_MISMATCH`).
- **Plain integer fields get their extremes first.** For the integer family (`s_byte`/`s_word`/`s_dword`/`s_qword`) boofuzz already carries 0, 1, the minimum and the maximum and their off-by-ones, and SPT runs those first (matched to boofuzz's own case numbering, so hang tracking and replay stay consistent). A plain `s_string` is *not* forced first — its value library is large and its one long value is a megabyte, and its empty value already appears near the front of boofuzz's order; for text extremes-first, and for the length cases below, use `ctx.text`. A bare `s_size` is a computed length tied to its block, so it is left to boofuzz's ordinary run rather than driven to extremes on its own.
- **A length-prefixed field needs the helper.** A field built the usual way as `s_size` + a block holding `s_string` always renders the *true* length of its content, so it can never be sent empty, with an oversized length, or with a length that disagrees with the content — and those are the shapes that break real parsers (an empty MQTT topic is CVE-2021-34432). For a length-prefixed field use `ctx.text(name, valid, length_bytes=2, endian=">")` instead. It renders its own length prefix and emits, first: an empty field; the longest content the length can describe; an oversized length with tiny content (a mismatch); a truncated length (says N, sends nothing); a few non-text boundary values; then boofuzz's ordinary string library with correct lengths. `ctx.integer(name, width, valid, signed=False, endian=">")` is the matching helper for a fixed-width integer. Both are attached to `ctx` by SPT before `define_campaign`, so the script stays one file importing only boofuzz and the standard library.
- **SPT warns about a length prefix without the helper.** When it recognises the `s_size` + `s_string` idiom it prints a `CAMPAIGN WARNING` (also in the job summary's `warnings`) naming the field, because that field will miss its length extremes. The warning does not stop the job; it is best effort and only sees the idiom it can recognise.

### UDP and TLS targets

`--transport udp` or `--transport tls` says how the target is reached. The default is `tcp`. The campaign script stays the same, and so do the traffic records, `--resume`, the target container and the replays. The transport belongs to the campaign, so a resume with another one is refused.

- **UDP.** Each message is one datagram of at most 65,507 bytes, and each case has a socket of its own. A receive takes one datagram from the target's address and port.
  - *Silence is normal.* A server may drop a wrong message without a word, and a datagram can get lost. SPT counts neither as a failure. A check of your own script still can: the template has its "no reply" check only when `ctx.transport` is not `udp`. A case without an answer takes as long as `recv_timeout`, so set that low in `CONNECTION_OPTIONS` for a server that seldom answers.
  - *Is it there?* UDP has no connection that shows it. On this host the kernel says whether a UDP socket is open at the port, and SPT asks it at the start, before each case, after a case without an answer and at the end. This sends nothing. When no socket is seen for a target that SPT did not start, its port can be forwarded, for example by Docker. Then SPT treats it like a target on another host (see below).
  - *Does it read?* The kernel also says how many bytes wait in that socket. With a target container, SPT gives the target up to half a second to read each case before the next one, so a slow target does not lose messages.
  - *A hang* (`target-not-answering`, with a target container) means that the target read nothing for `--target-silence-seconds` although at least 10 cases came, and that a target of this job had read before. The case that it read last is the first suspect, and `attribution.unread_after` is true. **Hang skipping** works from that case.
  - *A crash* is seen as with TCP. Cases that the target was seen to read before the last one are not among the suspects, answered or not.
- **TLS.** SPT makes a normal handshake and fuzzes the data inside the connection. The handshake itself is not fuzzed. The certificate is not checked, because the target is the program under test. `--tls-server-name NAME` sends a server name (SNI). The records hold the messages in plain text, and `--pcap` holds only what is encrypted. A handshake gets 5 seconds. In a case it gets three times what the slowest one until then took, but 2 to 5 seconds, or the script's `recv_timeout` if that is longer. After three failed tries in a row, the next gets the 5 seconds again. A target that needs more than 5 seconds never gets ready. With a target container, a target that finishes none for 10 seconds after the first try failed, and in at least 4 tries, counts as hanging (about 20 seconds in a test with a server that serves one client at a time), whatever `--target-silence-seconds` says.
- **Try it.** The bundled server speaks UDP on the port that `--transport udp` picks. For TLS, start it with `--tls-cert FILE --tls-key FILE`. `--target-script` passes no such options, so use a target container, or start the server yourself in the network of the fuzzer.
- **The wrong transport.** When the target does not get ready, the message says what else answers at the port, for example that a UDP socket is open there.
- **Not covered.**
  - DTLS, client certificates, and servers that only speak TLS 1.1 or older.
  - A UDP server that goes on reading while the thread that does the work hangs. It looks healthy, unless the script has a state check (see **State checks**) or its log or its thread count shows it (see **Signals of a target that lives**).
  - A UDP server that ties its socket to its first client. Its port then looks closed to everybody else.
  - UDP over IPv6.
  - A UDP target without a target container that ends while the script reuses its connection (`reuse_target_connection`). The rest of the cases go nowhere, and only the end of the job says that the target is unreachable.
  - The last case before you stop a job yourself. SPT then reports a UDP target as gone only when it refused a message, because Ctrl-C can have ended a target that you started yourself in the same terminal.
  - A UDP target on another host (`--allow-non-loopback`) or behind a forwarded port: SPT cannot see whether it reads. It notices the end only when that host refuses a datagram, so the last case named can be one too late. Before the first case and after a refusal, SPT asks with an empty datagram whether the target is there, and sends no case until it no longer refuses. That datagram is not in the traffic records; the job's log names the first one. SPT also asks this way when a datagram is refused although a socket is open here, for example one that takes only IPv6.
  - A second datagram in answer to the same message is only received when the script asks for it with another `target.recv(...)`.

### Counts, logs and database size

- SPT's quiet logger counts the cases and failures. It writes one line per failure or error to `raw/boofuzz.log`, not boofuzz's hex dump of every case. The line names the case, the check and the number of the traffic record that holds the full text. The text itself is not logged, because it can quote the target. For an error, the line has boofuzz's own words, the exception class and the place in the script. `--log-max-bytes` caps that log (default 16 MiB). Despite its name, it counts characters, not bytes; the log is mostly ASCII, so the two are close. `log_truncated` records a cut.
- The session child writes `campaign-summary.json` (counts, `failure_groups`, `last_case_index`, `stopped_early`, `forced_stop`, `exhausted`, `connect_retries`, `target_unreachable`, `last_sent_case`, `fuzzing_seconds`, `recording`) and, about once a second, `progress.json`, which the heartbeat reads. On a resume, `known-failures.json` next to it lists the failures that earlier jobs reported (see **Several changed fields**).
- Without a target container there is no liveness check (see **A target in its own container** for one). A target that stops accepting connections does not fail the job: boofuzz tries again until the target is back, at most 10 minutes, and the job still ends with exit code 0. Its answer is `partial`, with the gap `TARGET_UNREACHABLE`. Start the target again and go on with `--resume`. The campaign record, `job-report.json` and the final heartbeat then say `target_unreachable: true`, and the report's `message` says so too. `tool-result.json` gets one `high` finding, `target-unreachable`, which the summary counts. It names the last case that sent data (`last_case`), and SPT keeps that case's records as it keeps those of a failing case: its bytes, the failed connects after it and what led to it (`evidence`). A target can die later than the message that broke it, so an earlier case may be the cause. If such a job is killed, the next one reports the finding (see **After a kill or an error**). `connect_retries` counts boofuzz's failed connects. With `reuse_target_connection`, boofuzz instead ends its run when the connection is lost, as if it had run out of cases. SPT notices this: the run is then not `exhausted`, and `target_unreachable` is true.
- A database with every case grows fast. On the lab host the template campaign wrote about 2.5 MB for 1,400 cases. So by default (`--db-pass-cases 100`) it keeps only the 100 passing cases before each failure, while the counts stay exact. With `--db-pass-cases 0` it keeps every case, and a 72-hour run at 128 cases a second would write about 60 GB. The limits on the traffic records do not cover the database. `failing_case_ids` lists at most 1,000 cases. `failing_case_ids_truncated` says when there were more. `failing_cases` lists the same failures with boofuzz's case name, which names the message and the mutated element.
- `--max-cases` is the size of the case window, not a count of cases run. After `crash_threshold_element` (3) failures on one element, boofuzz skips that element's other cases. A window of 8 cases can then end after 5 cases. `last_case_index` records where the run ended.
- After such a skip, the case numbers are approximate, and the campaign record says `case_numbers: "approximate"`. In the lab, a template campaign that had skipped elements ended at case 7,824 with `exhausted: true`, yet a session started after that number still found 2 cases. So after a skip, `last_case_index` and `failing_case_ids` may not match boofuzz's own numbering, and a resume after a budget end or a stop may repeat a few cases. Use the case name in `failing_cases` to find a failing message. Exact numbering across a skip is not handled yet.

### Findings and SARIF

A failed check becomes a finding in `tool-result.json` and a result in `normalized/protocol-fuzzing.sarif` (SARIF 2.1.0). Each finding is a lead, not a confirmed bug: one check failed in one or more test cases, and nothing was replayed (see **Replaying findings**). So its `severity` is `high` and its `confidence` is `low`. The job still exits 0. `protocol-summary.md` has a table of the first 20 findings, and below it what each of them says.

- **One finding for each kind of failure in one place.** Repeats are counted, not listed again. The key is the check that failed, the message path (such as `set->get`) and the changed field (such as `get.String6`). A finding holds:
  - `occurrences`, the number of cases that failed this check here;
  - `first_case`, and `example_cases` with at most 10 cases. `example_cases_omitted` counts the others;
  - `check`, `message_path` and `fields`.
- **Several changed fields.** After every single field, boofuzz changes two or more fields at once. Such a case counts in the finding of one of its fields if that field alone already failed the same check. `cases_with_other_fields` counts these cases. Otherwise the fields together are the place. A resumed job no longer runs the cases with one field, so `protocol-state.json` keeps the fingerprints of single-field failures (`known_failures`, at most 1,000). The resumed job counts its cases under the same finding and fingerprint as the first job. `known_failures_dropped` counts those past the limit. A job without the earlier state cannot do this: it can report such a case as a finding of its own.
- **Counts.** `summary` counts findings, not cases. The campaign record has both: `failure_count` is the number of failing cases and `finding_count` the number of findings. A case that fails two different checks counts in both findings, so `failed_check_count` can be above `failure_count`.
- **Limit.** One job lists at most 200 findings of their own (`finding_limit`), each for one kind of failure in one place. Further failed checks are only counted, in `failed_checks_beyond_finding_limit` and in one extra finding, `failures-beyond-finding-limit`.
- **No target data.** The text of a check can quote what the target sent, so it is not copied into findings or SARIF. A finding names the check by the fixed words of the campaign script: the longest string literal inside a `log_fail(...)` or `BoofuzzFailure(...)` call that the text starts with. For `log_fail(f"internal error reply: {reply!r}")` the check is `internal error reply`. So start each text with fixed words, written inside the call. A text that starts with a value, or that is built before the call (a constant or a helper function), becomes `unnamed-check`. Different checks can then share one finding. A `BoofuzzFailure` counts as a failure only when a message callback (`session.connect(a, b, callback)`) raises it. boofuzz logs one raised in a post-test-case callback, where the template has its check, as an error, so it gives no finding. The full text and the bytes are in `raw/` (see **Traffic records**): treat it as sensitive.
- **Rule IDs.** `check-<words>` for the script's own checks, with a short hash at the end when the words are long or hold more than letters, digits and spaces (`status != 200`). Checks whose words differ only in case, or in the colon, comma, bracket or quote that leads to a value, share a rule ID. The other IDs are `boofuzz-connection-reset`, `boofuzz-connection-lost`, `boofuzz-connect-failed` and `boofuzz-no-reply` for boofuzz's, plus `unnamed-check`, `target-unreachable` and `failures-beyond-finding-limit`. A target container adds those in **A target in its own container**.
- **SARIF.** `logicalLocations` name the message and the field, `occurrenceCount` is the number of cases, and `partialFingerprints` has `sptProtocolFailure/v1`. The fingerprint is made from `--protocol`, the rule ID, the message path and the field. It has no case number, port or job ID, so the same problem has the same fingerprint in another job. Name the fields in the script: boofuzz numbers unnamed ones (`String3`), and that number changes when a field is added before them. Findings are not yet grouped across jobs.
- **Errors.** A job that ends with status `error` writes no SARIF file, because an empty one would look like a clean run. It can still have findings: the failures that the session counted before the error. They come from its summary or, if it wrote none, from the traffic records. With `--record off` they then come from the last checkpoint in the state directory, which can be 5 seconds old: a resume runs the cases after it again. Without a state directory they come from the boofuzz database, which can lack the case in flight. So check `error` in `job-report.json` as well as the findings. If neither can be read, the `message` in `job-report.json` says so. A session error, such as `BOOFUZZ_ERROR` or `BOOFUZZ_STOP_TIMEOUT`, leaves no campaign record. With `--state-dir`, the state keeps the progress of the job, and its failures stay listed as not reported. The next job that ends well reports them again, marked as this job's (see **After a kill or an error**). So a reader of SARIF files alone misses nothing. A campaign that fails before its first case leaves no state, and can start again without `--resume`. A session summary whose failures do not add up is an error (`BOOFUZZ_FAILED`).

### Traffic records

`qa-protocol` records what was really sent to and received from the target. After a failure, the job holds the exact bytes in order, from the start of the target to the failing case. Recording is on by default. `--record off` turns it off.

- **What is recorded.** Everything that goes through the connection of the session's target: opens, failed opens, closes, sends, receives and socket errors, with the case number and name, the connection number and the UTC time. A send is recorded as the bytes that the system took, which can be fewer than boofuzz gave it. That is not proof that the target read them. Each message says whether it belongs to the fuzz case or to a probe, which is a message that the script's callbacks or SPT itself sent. Check texts and error texts are recorded in full. A socket that a script opens itself is not recorded.
- **Segments.** A segment is everything from one start of the target to the next. Its start is `clean` only when SPT started the target process in this job, nothing answered on the port before that, and the process was still running once the port answered. Any other start is `unknown`, with a reason: `external_target`, `port_already_open` or `exited_before_ready`. With `--target-script`, each job is one segment. With a target container, each start of it is a segment, with the reason `container_started_by_spt` (clean) or `container_with_kept_data` (unknown). A target that SPT did not start keeps its segment over a chain of jobs, with a gap marked between them.
- **Files.** With `--state-dir`, the records stay in `STATE_DIR/segments/seg-NNNNNN/part-NNNNNN.spr` for the whole chain. Next to them, `segments/cases-NNNNNN.spr` has a copy of each failing case that one job lists, made when the case ends. Each job copies its evidence into its own artifacts, in `raw/segments/`: `cases.spr` has the records of every failing case that the job lists, the part files have what led to them, and `index.json` describes the segments, the gaps, everything that was dropped and how far back the copies go. So with `--state-dir`, a job's artifacts have only the segments that led to a failure (after an error, also the end of the last one), `index.json` lists all that the campaign still keeps, and the others are only in the state directory. Without `--state-dir`, the parts themselves are in `raw/segments/`. All files are readable by their owner only.
- **References.** Each finding has `evidence`: the segment, the first and last record of its first case, the file with its SHA-256, whether the start was clean, and `sequence`. That is `complete` (every record since the segment started), `window` (the records just before the case) or `case_only`. `example_cases` and `failing_cases` have the same reference. If a case is not in the artifacts, `file_omitted` says why. SARIF has the same reference, and nothing else of the records.
- **Reading them.** `qa_protocol.py records --file cases.spr [--case N]` lists records as JSON lines. It needs no `JOB_ID`. It prints bytes and texts only with `--hex`.
- **Treat them as secret.** The records hold everything that was exchanged, credentials included. So `raw/` and the state directory are sensitive. Findings, SARIF, heartbeats and the campaign record hold no target data. Neither do the logs, unless the campaign script prints it.
- **Limits.** `--record-max-bytes` limits the records in the state directory (default 8 GiB, from 64 MiB to 1 TiB). `--record-artifact-max-bytes` limits one job's copies (default 256 MiB, from 16 MiB to 64 GiB). A case of the bundled example takes about 760 bytes, so 8 GiB holds about 11 million cases: 72 hours at 43 cases a second. A faster campaign fills it sooner, and SPT then drops old records. A message is kept up to 16 MiB and marked when it was longer. The size can pass the limit by the last part file at most.
- **What is dropped.** When the limit comes near, or the disk is nearly full, SPT drops whole part files, the oldest first, and only as many as it needs. What is needed least goes first:
  1. ended segments without a failure. At most 100 are kept in any case, and at most 4,096 segments in all;
  2. the current segment, except its last 256 MiB (an eighth of the limit, if that is less);
  3. what led to failures that are already reported;
  4. what led to failures that no job has reported yet, except the last 256 MiB before each;
  5. copies of failing cases that the artifacts of an earlier job have too;
  6. the last 256 MiB before a failure, for a finding's further cases before its first case.
- **What that means for a failure.** A failing case that a job lists is never dropped before it is reported. What led to it can go, the oldest first, and its reference then says `window` or `case_only` instead of `complete`. The last part before a finding's first case goes last, and only for the limit: never because the disk is full. So give a campaign with a long way to its failures a larger limit. A job lists at most 1,000 failing cases, and 10 examples for each finding. Every drop is counted in `recording` and listed in `index.json`.
- **When there is no more room.** If failing cases alone fill the limit, or the disk is nearly full (below 256 MiB, or 5% of a small file system) and nothing is left to drop, a campaign with `--state-dir` stops early, as `completed` with `recording.campaign_stopped: true`. A disk that is full of other files never costs a finding the last part before its first case. The job reports its failures, so their copies can go, and the campaign can usually be resumed at once. If not, the resume is refused (`RECORD_LIMIT` or `RECORD_NO_SPACE`) until there is room: raise the limit or free some space. A job without `--state-dir` goes on without records instead, and `records_lost` counts them. If a record or the state cannot be written, the campaign stops after the case in flight and the job ends with `RECORD_WRITE_FAILED`. It still reports its findings.
- **When the disk of the artifacts is full.** The copies leave room for the reports. When there is no more, copying ends, and the job still ends well: `copy_cut_reason` is `no_space`, `file_omitted` names the cases that are missing, and the job's `message` says so. With `--state-dir`, the state directory still has their records.

The file format is a row of frames. Each has a 64-byte little-endian header and a body. The function `encode_frame` in `commands/qa_protocol_record.py` describes it. A reader can use every part file alone.

### After a kill or an error

SPT saves the state every 5 seconds, and within about a second after a failing case. The records themselves are written as they happen. So a job that is killed loses at most the record that was being written. The next `--resume` does this:

- It reads the records after the last checkpoint. A last record that was cut short is reported (`torn_bytes`), and so are records that cannot be read (`damaged_records`). Neither stops the resume. The file stays as it is, and the segment goes on in a new part.
- It goes on after the last case that ended. A case that was in flight runs again, unless it had already failed.
- It reports the failures that the killed job had found, with `-from-killed-job` at the end of their finding IDs and with `carried_from`. If the last case could not connect and sent nothing, the target was gone, and it reports that too (`target-unreachable-from-killed-job`). The fingerprints do not change. `carried_over` in the campaign record has the killed job's counts. The new job's own counts leave them out, except `finding_count`.

A job that ended with status `error` is handled the same way, with `-from-failed-job`. Its own `tool-result.json` has the findings too. The state keeps at most 50 such jobs, and `unreported_dropped` counts the rest.

Failures that no job has reported are only in the state directory. While there are any, the message of every job that ends in an error names those jobs and the directory. Do not delete the directory or start again with an empty one then. Resume the campaign once with the image and the options that it had, for example before you change the image or the script, because a changed one is refused (`RESUME_MISMATCH`).

One job at a time can use a state directory. A second one is refused (`STATE_BUSY`). If the run command alone is killed, its session stops by itself and frees the directory. On a file system without locks, `state_lock` is `unavailable` and nothing keeps a second job out.

### A target in its own container

`commands/qa_protocol_target.py` runs a campaign against a target in its own Docker container. It starts the target, notices when it ends, keeps the evidence and starts a new one, so a campaign goes on by itself after a crash. It is a host command: an orchestrator or a person starts it instead of the `qa-protocol` container, and reads the same job directory afterwards. After `--` comes the line that starts the target today:

```bash
JOB_ID=app-0007 python3.12 commands/qa_protocol_target.py run \
  --fuzzer-image spt/qa-protocol:1.2 --artifacts-dir /srv/jobs/app-0007 --state-dir /srv/campaigns/app --resume \
  --workspace /srv/campaigns/scripts --campaign app_campaign.py --port 9000 --max-cases 0 --timeout 28800 \
  -- docker run -d --name app --restart always -p 9000:9000 -e MODE=prod \
     -v /srv/app/conf:/etc/app:ro example/app:1.4 --listen 0.0.0.0:9000
```

With Compose, only the last part changes: `-- docker compose -f compose.yaml up -d app`.

- **What it needs.** Python 3.11 or 3.12, the Docker CLI with an engine on the same host, and this repository at the version of the image. Another version is refused (`TARGET_HANDSHAKE_VERSION`). An image from before this command existed ends the job with `FUZZER_DIED` and exit code 2. Both images must be on the host already. The directory that holds `--artifacts-dir` must exist and be writable, because SPT makes the private directory `ARTIFACTS_DIR.target` beside it. The target must listen at `--port`, on `127.0.0.1` or on all addresses of its container.
- **Options.** `--artifacts-dir` (an empty directory or [one with older results](#run-a-job-again); SPT makes it with mode `0700` if it does not exist), `--state-dir` (made in the same way for a new campaign; `--resume` needs an existing one), `--workspace` and `--heartbeat-file` are paths of the host. Without `--workspace`, the fuzzer sees the folder that you start in, or the one of a campaign script elsewhere, and takes its `spt.toml`. A replay without `--from-job` takes the newest job with findings that you started in the same folder without `--artifacts-dir`. All other options go to `qa_protocol.py run`. Options that name another target are refused (`TARGET_OPTION_CONFLICT`): `--host`, `--port 0`, `--target-script`, `--builtin-benign`, `--allow-non-loopback`. So are `--pcap` and `--require-pcap`, because the fuzzer's container cannot capture packets. The options for the target have defaults that suit a server that starts within seconds:

  | Option | Default | Meaning |
  |---|---|---|
  | `--target-ready-seconds` | 60 | How long a start may take until the port answers, for UDP until it is open, for TLS until a handshake works. Raise it for a program that starts slowly |
  | `--target-reset-seconds` | 600, or 20 times what the last replacement took if that is more. The first target gets 600 | Replace a target that lives this long, between two cases. 0: never. A shorter time leaves fewer cases that can be the cause of a late crash. A longer time finds damage that builds up slowly |
  | `--target-stop-seconds` | 10 | What the target gets to stop in order at the end of the job |
  | `--target-silence-seconds` | 30 | Replace a target that gave no answer for this long and to 10 cases, or up to 5 more, although a target of this job had answered. For UDP: a target that read nothing for this long (see **UDP and TLS targets**). 0: never |
  | `--target-memory-mb` | 1024 | Report a message after which the target asked for this many MiB more, or used a quarter of that more (see **Messages that take a lot of memory**). 0: do not look at its memory. Also for `replay`, where only 0 matters: the limit is that of the job with the findings |
  | `--target-log-file PATH` | none | Also read this log file inside the target's container, for a server that does not log to its output |
  | `--target-log-text NAME=TEXT` | none | A text of your own. A line of the log that holds it is the finding `target-log-NAME`. At most 20 times |
  | `--target-signal-off NAME` | none | Do not look at `log`, at `threads`, or for one of the names in **Signals of a target that lives**. `hang-skip` runs also the values that keep hanging the target. Can be given more than once |

- **Three containers.** A holder owns a network that has only a loopback interface. The target and the fuzzer join it, so the target reaches no other network, and nothing else reaches the target. SPT mounts the engine's socket into no container. It refuses a target (`TARGET_REFUSED`) with a mount that leads to the socket or to the host's `/proc`, also through a symlink or a volume, with one that leads where you cannot look, and with a writable one that overlaps the job's own directories. **This finds mistakes. It is not a security boundary:** extra capabilities, devices and other mounted sockets of the host can open a way out. Run a target that you do not trust on a host of its own.
- **What SPT changes in the line.** SPT owns the target's name, network, restarts and removal, and the job names each option that it drops (`dropped_options`):
  - dropped: `-d`, `--name`, `--rm`, `--cidfile`, `--restart`, `--pull`, `--init` (SPT sets it, so that an exit code shows the real signal), published and exposed ports, DNS options, `--network` `bridge`, `default` or `none`, and health checks, because their traffic would not be in the records;
  - moved to the holder: `--hostname`, `--domainname`, `--add-host` and `--sysctl net.*`;
  - refused: any other network and options that belong to one (`--ip`, `--link`, `--mac-address`, `--network-alias`), `--privileged`, `--pid`, `--userns`, `--volumes-from`, shared IPC, `--attach`, `--sig-proxy`, `--detach-keys`, labels that start with `spt.`, and every option that Docker 26.1 does not know;
  - all else stays as typed. Without log options, SPT limits the target's log to 2 files of 16 MB.

  With Compose, SPT takes the one named service and runs it in a project of its own, so the containers of a running project are not touched. Its named volumes and bind mounts are the same ones, though, and the campaign writes to them. Give the target copies. Services that it depends on are not started, and the job names them (`services_not_started`). A target that needs another service does not work this way.
- **When the target is replaced.** After it ended or stopped answering, on the schedule, when a state check found damage, and when its memory jumped. A failed check of the script on a target that lives is no reason. SPT removes the container with its anonymous volumes, makes sure that they are gone, and creates a new one from the same image. Each start begins a segment of the traffic records. On the lab host a crash cost about 0.4 seconds with `docker run` and 0.5 seconds with Compose, from the last case before it to the first one after it, for a server that starts at once. Without a crash, the campaign ran about 8% slower than with `--target-script` (0.05 ms for each case, three runs of 6,000 cases each), and the job took about 1.5 seconds longer.
- **Clean or not.** A start is `clean` when SPT saw the old container gone and nothing outlives it. With a writable bind mount, a named volume, a device, `systempaths=unconfined`, or the capability `NET_ADMIN` or `SYS_ADMIN`, it is `unknown`, and `kept_data` lists why. **SPT never deletes or restores data in bind mounts and named volumes. It survives every reset**, so damage that one target leaves there can end the next one too. For clean starts, mount such data read-only, or put it in the image.
- **Findings.** The end of a target is a finding: `target-died-<signal>`, `target-died-exit-<code>`, `target-died-out-of-memory`, `target-exited` (exit code 0 in the middle of the campaign) or `target-not-answering`. Before SPT reports the last one, it asks the engine whether the target still runs, because a busy engine can tell of an end late. It counts as one failed check. Which case is named depends on the traffic, and `attribution.basis` says how:
  - `in_flight`: the end came while exactly one case had no answer. The finding names that case's message and field. The cause is that case or an earlier one (see **Late crashes**);
  - `silent`: several cases had no answer. The finding says where the silence began, and names no field;
  - `later`: the traffic does not show the cause. Every case had an answer, or the target gave none since it started. The finding names no field. Look at the cases since the target started (`cases_since_start`): `sequence: complete` in `evidence` means that the records have them all.

  The case in `failing_cases` is then the last one that sent data. A target that crashes while it is being stopped is `later` too. Severity is `high` for a crash and `medium` for an end that can have another reason. The job still exits 0.
- **Signals of a target that lives.** A server can be damaged and go on. SPT follows the target's output, reads the file of `--target-log-file` every 2 seconds or more (every half second or more in the first 20 seconds of a start), and counts the target's threads and processes twice a second. What it finds is a lead with the rule ID below. It fails no check, so it changes neither `failure_count` nor the exit code, and it does not replace the target.

  | Rule ID | A line of the log that holds | Severity |
  |---|---|---|
  | `target-log-assertion-failed` | ``Assertion ` `` or `Assertion failed` | `medium` |
  | `target-log-heap-corruption` | a message of glibc's `malloc` or `free`, such as `double free or corruption` | `medium` |
  | `target-log-stack-smashing`, `target-log-buffer-overflow` | `stack smashing detected`, `buffer overflow detected` | `medium` |
  | `target-log-terminate` | `terminate called` or `pure virtual method called` | `medium` |
  | `target-log-lock-error` | `Resource deadlock avoided` | `medium` |
  | `target-log-child-died` | `exited on signal`, `exit signal` or `was terminated by signal`, as servers write about a worker process | `medium` |
  | `target-log-word-assert`, `-word-abort`, `-word-corrupt`, `-word-deadlock`, `-word-fatal` | the whole word, in any case and in its common forms | `low` |
  | `target-log-NAME` | your own text | `medium` |

  - **Threads.** `target-threads-gone` (`medium`): the lowest count of each 10 seconds was the same for a minute, and later stayed lower for at least a minute, until the target ended. A thread or a worker process may have died. `target-threads-growing` (`low`): that count grew by 10 or more over the life of one target, and did so in each quarter of it. The target must live at least 2 minutes for both, so a short `--target-reset-seconds` hides them. A thread that is replaced at once is not seen.
  - **Words that healthy servers use.** A name that starts with `word-` is a finding only while the campaign has at most 2 such lines, over all its jobs. After that it is routine, and only counted. An ordinary `error` or `failed` is never a finding.
  - **Which case.** `attribution.basis` is `by_time`: the finding names the cases that ran around the time of the line, never a field. A program that buffers its output writes later than it happened, and then an earlier case can be the cause. Many programs buffer when they do not write to a terminal. `stdbuf -oL PROGRAM` turns that off for most C programs, `-u` for Python.
  - **Lines around an end.** What the log said in the last 10 seconds before the target ended, or since its last answer before it hung, belongs to that finding, in `target_log_at_end`. So an assertion that ends the target is one finding, not two. A finding stands for all ends of its kind and tells of the first one, so an exact text that only a later end had is a finding of its own. Lines from before the first case, and lines that the target writes while SPT stops it, are only counted. A line of a `--target-log-file` has no time that SPT knows, only the two reads around it. So SPT also reads the file when the target is ready, before its first case, and just before a stop. If such a read takes more than 5 seconds, a line around it is only counted too. A line that the target writes after the first of these reads and before the next one can count for the first cases, although no case ran yet.
  - **Where the lines are.** `raw/target/log-NNNNNN-marked.txt` has the marked lines with up to 1,000 bytes before each: the first 10 and the last 10 for each name and start, up to 4 MB for a job, 1 MB of it for the names with `word-`. The finding names the file and the line number. Findings, SARIF and the reports never quote the log. `signals.jsonl` has the times and counts for each start with something to tell, and `case-times.txt` says which case ran when. `target_container.signals` has the sums and says what could not be read: a log driver without reading, a file that is not there, a rotated file whose end was missed (`gaps`). That is no error.
  - **Resume.** These options belong to the campaign. A job that changes them gets `RESUME_MISMATCH`. Only `hang-skip` may change.
  - **Not seen.** A job that ends with an error, or whose fuzzer or host command was killed, reports no signals. The files in `raw/target/` can still have them. Output that a program never writes is lost when SPT replaces the target.
- **Late crashes.** A server can crash some time after the message that broke it. While the host writes a core dump, the dying server's port still takes connections, so the next case gets stuck there and looks like the cause. In a test with a C server that crashed 1 to 60 ms after the message, with 50 crashes in each run, `in_flight` named a wrong case in 44 and in 48 of them when core dumps went to a program of the host, and in 1 when they were off. If you do not need core dumps, `--ulimit core=1` in the target's line turns them off, also those that go to a program.

  A slow server does the same without a core dump: it dies while it works on the next message. With 60 ms for each answer and a crash 70 to 120 ms after the message, `in_flight` named an innocent case in 16 of 18 crashes, and in none the right one. The records do not tell the two apart: a last `recv` of 0 bytes only says that the target had read that message. So send the cases just before the named one again too.
- **A server that greets.** The greeting counts as the answer to the message that follows it, so the wrong case can be named: in 11 of 25 crashes in a test. Read the greeting first, and all 25 were right:

  ```python
  def _greeting(target, *args, **kwargs):
      target.recv(1000)

  session.connect(s_get("login"), callback=_greeting)
  ```
- **What is kept.** `raw/target/` has a line for every start and end (`starts.jsonl`) and the last 256 KiB of the output of each target, for the first 200. Only a target that was replaced on the schedule leaves no output. Its marked lines are kept. Treat it as secret, like the traffic. `target_container` in the campaign record and in `job-report.json` counts the starts, ends and resets. It also says where the host puts core dumps: with `goes_to: container_file`, a reset deletes them. SPT does not collect core dumps.
- **Stopping.** Send `SIGTERM` or press Ctrl-C. SPT ends the session, then stops the target, writes the reports and removes the three containers. Allow at least 50 seconds plus `--target-stop-seconds`, so 60 by default. Most jobs end much sooner.
- **When something else dies.** If the fuzzer dies, the host command writes the job's report, with `FUZZER_DIED`. A job with `--state-dir` can be resumed, and the next one then reports what this one found. If the host command dies, the session ends within about a second (`TARGET_RUNNER_GONE`) and reports its findings, but its containers are left. The next job on this host removes them, or `qa_protocol_target.py cleanup` does. A session that still runs then is stopped first, and gets 45 seconds for its report. The host command does the same when it fails itself (`TARGET_RUNNER_FAILED`, exit code 1). The report of a session that was stopped like this says `cancelled: true` and `stop: not_confirmed`, and has the findings. Both remove only containers that have SPT's own labels and SPT's own kind of name (`spt-qa-1a2b3c4d-target`), and whose host command is dead. A container whose private directory is gone is only named, and `cleanup --job JOB_ID` removes it. The private directory `ARTIFACTS_DIR.target` stays after a kill and has what was known of the target. With Compose that includes the service's environment (`compose.json`). Delete it when you have looked at it. If the engine does not answer, SPT waits for it for up to a minute. If it is away in the middle of a replacement, the session ends with `TARGET_RESET_FAILED` and reports its findings.
- **Other errors.** `TARGET_UNUSABLE`: with UDP or TLS, the first connection failed for a reason that stays, such as an unknown host name or a server without TLS. `TARGET_START_FAILED`: the target ended, or its port did not answer in time. The first start gets one try, a later one three. `TARGET_RESET_FAILED`: the engine did not remove or start a container. `TARGET_LINE_REFUSED`: the line has something that SPT cannot take over. `ENGINE_NOT_TESTED`: see below. Each error gives a `job-report.json` and a last heartbeat line, with these exceptions, which are only on stderr: a wrong command line, a job directory that is not empty, or a file or a symlink to nothing in its place (`ARTIFACTS_NOT_EMPTY`), a missing directory above it (`ARTIFACTS_PARENT_MISSING`), and a private directory that cannot be made, or that another command uses or left (`PRIVATE_DIR_EXISTS`). The host command writes no report through a symlink, and none while the engine does not say that the fuzzer is gone, because the fuzzer can still write its own. The report quotes Docker's own error messages. For a malformed `--env-file` such a message has the line.
- **Engines.** Tested with rootful Docker 26.1 and Compose 2.27, without SELinux. Podman, rootless mode and SELinux are refused, because nobody has tested them. `--allow-untested-engine` goes on anyway, and the job says so (`engine.untested`). An engine on another host is always refused.
- **A server that never answers wrong messages.** With UDP this is no hang. With TCP and TLS, it looks from outside like a server that hangs. In a test with 2-second receive timeouts and no answer to 48 wrong messages, SPT replaced such a server every 30 seconds, 3 times. All of this gave one finding, `target-not-answering`, with `confidence: low`. Turn the rule off for such a server with `--target-silence-seconds 0`.
- **Values that keep hanging the target.** Each hang costs the silence time, or up to 5 cases more when hangs follow each other closely, and a bad value comes back with each value of the other fields. So the campaign goes on without it:
  - *Which case is blamed.* The first one whose connection the campaign closed and the target did not. A server that only leaves wrong messages without an answer closes them, so nothing is blamed there. The same holds with fewer than 5 connections left open, and for a target that never closes one.
  - *What is given up.* A value that was in two blamed cases, with no pair of answered cases in between that says otherwise. A value that was only in the answered case just before the hang needs three. A value that did not hang the target before is blamed only when the case has no other suspect. A whole field is given up after six of its values, unless 10 of its cases were answered between one and the next, or at least as many of its other values are known to be good. After 20 such values it is given up in any case: this limits what two fields cost that hang the target only together.
  - *What happens then.* Cases with such a value do not run, over all jobs of the campaign. They keep their numbers, and count in the window of `--max-cases`. A job whose cases are all skipped is a success with 0 cases. `given_up` in the campaign record lists each value with its hangs, the cases skipped in the whole campaign and the first blamed case. `cases_skipped` is the number for the job, also in the heartbeat. The finding `target-not-answering` names the values.
  - *What can go wrong.* When a server answers a message and hangs then, the value after it can be given up too. The value just before a run of bad ones can go as well, because it looks the same. When many values of a field are bad, the field can be given up with its good values, also those that never ran. In simulations with 100 values this never happened with 10 random bad ones, and in 4 of 40 runs with 20. It is likely when every fifth value or more is bad, and with 256 values it also happened with every eleventh. `given_up` says so. A long run of bad values costs time instead, up to two hangs for each value: 60 in a row caused 45 hangs. `--target-signal-off hang-skip` runs all values, and a later job of the campaign may change this. It does not run cases that an earlier job skipped. A server whose reader still closes connections while its worker hangs gives no sign, so there each hang still costs the silence time.
- **Not covered.** A crash of a child process that the main process survives is seen only by a line of the log or by a lower thread count (see **Signals of a target that lives**). A child that is replaced at once and not logged leaves no trace. A target that hangs on its very first case has never answered, so SPT sees that hang only with a state check. Without state checks, a target that still answers but lost or changed its data looks healthy.

### State checks

A target can answer every case well and still be damaged: a session table is empty, a stored value is gone, a lock is held for ever. No answer to a case shows that. So a campaign script can name known-good requests in `STATE_CHECKS`, and SPT asks them between the cases, on connections of its own. They need a target in its own container. Without one the job says that they were not asked.

```python
STATE_CHECKS = [
    {
        "name": "session-table",
        "setup": [b"LOGIN probe secret\r\n"],          # sent once to each new target, on one connection
        "ask": [b"SESSIONS probe\r\n"],                # sent again and again, on a new connection each time
        "expect": b"probe active",                     # the first answer must have this, or the job stops
        "ignore": [rb"idle=\d+", rb"\d\d:\d\d:\d\d"],  # parts that may differ
        "every": 20,                                   # cases between two asks
    },
]
```

Only `name` and `ask` are needed. The right answer is the one that the same target gave before it got a case, without what `ignore` takes out. **SPT cannot invent these requests.** They see only what they ask for, so name one for each part of the state that matters.

- **Before the first case.** SPT asks each check twice, more than a second apart. Then it sends each message of the campaign once with nothing in it fuzzed, and asks after each. An answer that differs would give false findings, so the job stops with `STATE_CHECK_UNUSABLE` and says why: a clock or a counter in the answer, or a message of the campaign that changes what the check asks for. The messages get a fifth of `--timeout`, at most a minute, and at most 300 are tried. The job says how many were not (`messages_untried`, counted up to 100). A target that ends here stops the job with `TARGET_ENDED_EARLY`, which names how it ended and the message. A malformed check is `CAMPAIGN_OPTION_INVALID`, and so are state checks with `reuse_target_connection`.
- **When it asks.** Every `every` cases. Without `every`, as often as the checks need no more than a tenth of the session's time, and at least every 50 cases. Also after each case that failed a check, before a target is replaced on the schedule, and at the end. In a test with 6,000 cases of about 1.4 ms each, the campaign took 9% to 15% longer without `every` and about 30% longer with `every: 1`. A check that keeps finding damage is asked less and less often after the third time.
- **What counts.** A wrong answer, or none, three times in a row over at least 1.2 seconds. Then SPT starts a new target that gets no case, waits as long as the damaged one had lived, at most 60 seconds, and asks it too:
  - it gives the right answer: the finding counts;
  - it changes its answer as well: the target does this by itself. There is no finding, and the check is given up for the rest of the job;
  - it gives the wrong answer at once: with a clean start the cases cannot be the cause, and the check is given up. With data that a reset does not touch, the damage can be there, and the finding says so.

  A target that ended, or that takes no connection, is never such a finding. Neither is one that leaves the cases unanswered too: that is `target-not-answering`. When the cases used to be answered and then all stay silent, that rule holds as before, also when the state checks still have answers: a part of the target can hang. When no case ever had an answer, the target counts as alive as long as a state check has one. A check that a new target does not answer waits for the next one (`bad_starts`), and is given up after three in a row. When a job is stopped or its time is up, there is no time to tell a hang from a busy target. A hang in the last cases is then not reported, unless the silence rule had counted it already. If the job is being stopped there is no time for a new target, and the finding says that nothing was compared. It says the same when the new target gives a third answer, without what `expect` names.
- **Findings.** `target-state-changed-NAME` for another answer and `target-state-silent-NAME` for none, with severity `medium`. The confidence is `medium`, or `low` when no new target was compared or it was watched for less time than the damaged one lived. `attribution.basis` is `since_check`: the cause is likely one of the cases from `first_case`, the first one after the last right answer, to `last_case`. Damage with a late effect can come from an earlier one. A lower `every` gives fewer such cases, and with one case the finding names its message and field. A replay names the case.
- **What is kept.** `state_checks` in the campaign record has the counts. `raw/boofuzz-results/state-checks.json` has the requests and `state-answers.jsonl` the right and the wrong answers. Treat them as secret. The findings do not quote them. In the traffic records these requests are marked as `probe`.
- **UDP.** An answer that does not come can be a lost datagram, so here too only three in a row count. A UDP target that also stopped reading hangs, and is `target-not-answering`. One that reads on and answers nothing any more is `target-state-silent-NAME`.
- **Not covered.** A wrong answer that is right again within 1.2 seconds is only counted (`recovered`). Damage that a target does to itself later than the 60 seconds that SPT watches a new one can look like the work of a case.

### Messages that take a lot of memory

A message that makes the target ask for gigabytes is a serious finding, also when the target gives the memory back at once and answers well. So SPT watches the memory of a target in its own container, from outside. The target logs nothing and needs no change, and the campaign script needs no line for it.

- **What is read.** The host command reads `/proc/PID/status` of every process in the target's container, about every 2 milliseconds, with at most 5% of one processor. Two numbers count: memory that the target has *used*, and memory that it only *asked for*. Linux keeps the highest value of both for each process, so 3 GiB that were freed within a microsecond are seen too.
- **What counts.** Growth by `--target-memory-mb` asked for, or by a quarter of it used, within a quarter of a second or within one case. Slow growth over many messages does not count, such as a cache that fills or a leak.
- **What is no finding.** After a jump SPT starts a new target, which gets no case and is watched until it is a second older than the first one was, at most 30 seconds. If its memory jumps too, the target does this by itself (`by_itself`). Then the new target gets the message of the case with nothing in it fuzzed, and the first time also up to 50 others of the campaign, for at most 10 seconds. If one of them needs at least half as much, the jump is normal for this target (`like_normal`), and the job says to raise the limit. After three findings all this may take no more than a tenth of the session's time. A jump that was not compared is a finding with `confidence: low` and says so.
- **Findings.** `target-huge-allocation`, with severity `high`, CWE-789 and confidence `medium`. With state checks, SPT asks them before it replaces the target. It names the case, how much memory the target used and asked for, and in `attribution` the cases that ran while it grew (`basis: by_memory`, `first_case` to `last_case`). With cases of a millisecond these can be two or three. A replay says which one it was. The growth never counts as a hang: the target is replaced first, and the campaign goes on.
- **What is kept.** `target_memory` in the campaign record has the counts. `target_container.memory` has the highest values, and how many starts could not be read, with the reason.
- **Not covered.**
  - A request that the kernel refused, such as one for more than the host has, leaves no trace in these numbers. AddressSanitizer aborts then by default, which is a finding of its own.
  - Shared memory and mapped files do not count, and neither does address space without access rights. But a file of that size that is mapped and unmapped again within two milliseconds looks the same as memory, so it can give a wrong finding. A jump of 1 TiB or more counts as the shadow memory of a sanitizer.
  - With `reuse_target_connection` the unfuzzed messages are not tried. The finding says so and has `confidence: low`. The same holds when there was no time for them.
  - Processes that the container moves into control groups of their own are not read, for example by systemd in the container.
  - Within a case that takes longer than two minutes, memory that was given back at once can be missed.
  - A child process that starts, takes the memory and ends between two readings is not seen.
  - A target that keeps a large pool and serves requests from it asks the kernel for nothing. AddressSanitizer changes that: its allocator hands large requests on.
  - Linux keeps only the highest value. So on a target that was not replaced yet after a jump, an equal or smaller one is not seen, and `occurrences` can be too low. SPT replaces such a target as soon as that tenth of the time allows it.
  - After a jump, the next target gets some of the campaign's own messages before its first case. The replay of a state check's finding on that target leaves them out.
  - A growth just below the limit is only in the highest values.

### Replaying findings

`qa_protocol_target.py replay` takes the findings of a finished job and tries to bring each one back. Every attempt gets a new target. SPT sends the recorded bytes again and compares what the target does with what the finding says.

```bash
JOB_ID=app-0008 python3.12 commands/qa_protocol_target.py replay \
  --from-job /srv/jobs/app-0007 --from-state-dir /srv/campaigns/app \
  --fuzzer-image spt/qa-protocol:1.2 --artifacts-dir /srv/jobs/app-0008 \
  -- docker run -d --name app -p 9000:9000 -v /srv/app/conf:/etc/app:ro example/app:1.4 --listen 0.0.0.0:9000
```

- **What is sent.** First the failing case alone, once. If that brings the failure back, the other attempts use the case alone too, and `needs` is `case`. If not, each attempt sends all that the target had got since its start, and then the case (`needs: sequence`). The bytes come from the traffic records, not from the campaign script, so the script is not needed.
- **Verdicts.** `reproduced`: in each attempt. `flaky`: in some. `changed`: it did not come back, but something else happened, such as another signal (the `reason` says what), or the target had closed the connection before a message of the failing case was sent. `not_reproduced`: nothing of this. `not_replayable` and `not_run` give the `reason`. Fewer attempts than wanted, because the time was up or the job was stopped, never give `not_reproduced`. **`not_reproduced` is no proof that a bug is gone:** it can need another timing, or data that the records do not have.
- **Does the target do it by itself?** Something that a target also does without this traffic is no reproduction. So before SPT says that a crash or a line of the log came back, it starts one more target, sends it nothing and watches it a little longer than the longest attempt took. Before it says that a hang or a silence came back, it leaves a new target alone for as long, and then asks it for an answer that the campaign got. For a state check it asks a new target before and after that time. If that fails too, the finding is `not_replayable`, with the reason. For a `flaky` finding there are as many such targets as attempts. That is still no proof: a target that crashes by itself now and then can look `flaky`, and the `reason` says so. `control_count` counts these extra targets. A `--timeout` has to be long enough for them too.
- **What counts as the same failure.**

  | Finding | It came back when |
  |---|---|
  | `target-died-…`, `target-exited` | after it got the case, the target ended by itself in the same way, at the latest `--settle-seconds` after the last message or when SPT stopped it |
  | `target-not-answering` | the target no longer answers a message that a target of the campaign had answered. It is asked several times over a few seconds. A slow target that is still busy with the messages before can look the same. For a UDP target that had stopped reading: it no longer reads a message |
  | `target-unreachable` | the target ended, or takes no more connections |
  | `target-state-…` | the state check of the campaign had the right answer before the traffic, and three times in a row the same kind of wrong one after it: another answer, or none. The first try sends the cases since the last right answer |
  | `target-huge-allocation` | the target's memory grew again by more than the limit of the campaign, with one of the cases that ran then or a later one |
  | `target-log-…` | the target's log had a line of the same name after the first message. Give the same `--target-log-…` and `--target-signal-off` options as in the campaign |
  | a check of the script, or one of boofuzz's own | the case was sent to its end and had the same answers, byte for byte on each connection. How an answer is cut into pieces does not matter. The check itself does not run again. An answer with a time or a random value is `changed` even when the check would fail again. `raw/answers.jsonl` has both answers. `answers: not_compared` in an attempt means that the case did not get that far |

  When a finding of a state check or `target-huge-allocation` is `reproduced`, SPT sends the same traffic to one more target and looks after each case. `damaged_by` names the case after which the answer was wrong for the first time, or the memory grew. That is the cause, or damage of an earlier case that shows then.

  `target-threads-…` findings are `not_replayable`, because they need minutes of traffic. So is a finding from the log when the log of the new target could not be read in full, for example with `--log-driver none`.
- **Options.** `--finding ID` (an ID or a fingerprint, can be given more than once; default: all), `--attempts` (3), `--settle-seconds` (5), `--timeout` (0: no limit, so give a time in a script), and `--pace recorded` to keep the pauses of the campaign, for a failure that depends on time. `--from-state-dir` is for a campaign with `--state-dir`: its jobs copy only the records that led to failed checks, and the others are only there. The port and the transport come from the job. `--settings FILE` takes these from the part `[protocol-replay]` of an [`spt.toml`](settings.md). The options for the target and the line after `--` are those of `run`.
- **Did a fix work?** Give the line of the fixed target. `same_image` and `same_options` in the result say whether the target is the one of the campaign. They do not look into mounted files.
- **Results.** `normalized/protocol-replay.json` has the verdict on each finding and its attempts. `tool-result.json` and the SARIF file have only the findings that came back, with the same fingerprints. The job exits 0 whatever the verdicts are. If a target does not start, the job ends as an error, and `protocol-replay.json` still has the verdicts until then. `raw/target/` has the target's output for each attempt.
- **Limits.** Damaged, changed or deleted record files count as missing. When some of what led to the case is missing, `sequence` is `incomplete`. `messages_not_sent` counts messages that the target probably did not get, because it had closed their connection. There can be more of them. The records do not say whether it had done so in the campaign too, so with `changed` and `not_reproduced` the `reason` names them, and a check whose case lost a message is `changed`. To see a close, SPT waits up to 0.05 seconds after an answer or a silence, before the first and the last such message of the case on each connection. A finding can stand for many cases, such as one from a line of the log. Then it does so only for the last 20 of these messages. Some closes are not always seen: one that takes longer than that, one right after the connection was opened, one between messages that the script sent without reading in between, and one before those last 20. Then a check can be `reproduced`, and a crash can be `not_reproduced` without a reason, although a message was lost. These waits can also hide a failure that needs the next message sooner after an answer. A target that gives out session numbers, nonces or sequence numbers can refuse recorded bytes. SPT does not adapt them. The sequence is sent as a whole and is not made shorter. Only campaigns with a target in its own container can be replayed this way.

### Guardrails and capture

- **Loopback guardrail:** Non-loopback `--host` values are refused (`LOCAL_TARGET_ONLY`) unless `--allow-non-loopback` is explicitly supplied. The internal `session-child` command checks the host again, so starting it directly does not skip the guardrail. The guardrail is a safe default, not a security boundary.
- **Optional packet capture:** Passing `--pcap` attempts `tcpdump -i lo` and records `pcap_status: "unavailable_unprivileged"` cleanly when it may not capture. That includes the image's own user, also with `--cap-add NET_RAW`: add `--user 0:0` to `docker run`, and the job's files then belong to root. Pass `--require-pcap` to fail explicitly if capture is unavailable.
- **Limits:** `--max-cases` runs from 0 to 1,000,000,000, and 0, the default, means no case limit. `--timeout` takes `90m`, `12h`, `3d` or a number of seconds. 0, the default, means no end, and there is no largest value. So without either, a campaign runs until you stop it or no case is left. `qa-native fuzz` has the same `--timeout`. In a script, always give a time.
- **Size of a long campaign.** Of what the target prints, SPT keeps the last 16 MiB each time that log passes 512 MiB. A `--pcap` capture has no limit, so leave it off for a campaign of days.

### Look at traffic by hand

SPT [records the messages of a campaign](#traffic-records) without any extra rights, unless you turn that off. `records --hex` prints them, here those of the failing cases:

```bash
docker run --rm --network=none --user "$(id -u):$(id -g)" -v "$PWD/campaign-1:/job:ro" \
    spt-qa-protocol records --file /job/results/protocol-fuzzing/raw/segments/cases.spr --hex
```

Without a failing case there is no `cases.spr`. The messages of the other cases are in the `part-*.spr` files: below the same folder, or with `--state-dir` in `STATE_DIR/segments/`.

To watch any program that runs in a container, start `tcpdump` from this image in the program's network. For a program named `app` on port 9000:

```bash
mkdir "$PWD/traffic"
docker run --rm -it --user 0:0 --network container:app -v "$PWD/traffic:/traffic" --entrypoint tcpdump \
    spt-qa-protocol -i any -U -Z root -w /traffic/app.pcap port 9000
```

Stop it with Ctrl-C. Leave out `-w /traffic/app.pcap` and add `-nn -A` to see the messages as they pass. For a target that `qa_protocol_target.py` started, use the container whose name starts with `spt-qa-` and ends with `-holder` in `docker ps`. It owns the network and stays when SPT replaces the target.

Read the file with `tcpdump`, or take it apart with Scapy:

```bash
docker run --rm --network=none --user "$(id -u):$(id -g)" -v "$PWD/traffic:/traffic:ro" --entrypoint tcpdump \
    spt-qa-protocol -nn -A -r /traffic/app.pcap
docker run --rm --network=none --user "$(id -u):$(id -g)" -v "$PWD/traffic:/traffic:ro" --entrypoint /opt/spt/venv/bin/python \
    spt-qa-protocol -c 'from scapy.all import rdpcap; [packet.show() for packet in rdpcap("/traffic/app.pcap")]'
```

The image has no `tshark`. Open the file in Wireshark on another machine when you need its protocol decoders. A TLS connection stays encrypted in a capture, but SPT's records have its messages in plain text. Both hold everything that was exchanged, so treat them as secret.

## Campaign lifecycle (orchestrator / site supervision)

Both `qa-native doctor` and `qa-protocol doctor` advertise in `data` `"lifecycle": {"graceful_sigterm": true, "state_resume": true, "heartbeat_jsonl": true}`:

- **Graceful `SIGTERM` flush:** Sending `SIGTERM` (e.g., `podman kill --signal TERM`) during `qa-native fuzz` or `qa-protocol run` stops the engine and still writes valid campaign JSON, `job-report.json` (`error` null, `data.cancelled` true) and SHA-256 `manifest.json`. `stop_reason` is `"cancelled"`, unless a crash or hang was saved before the stop, in which case it stays `"crash_found"` or `"hang_found"` with `cancelled: true`. `qa-native` passes the stop on to the engine: `SIGTERM` to `afl-fuzz`, `SIGUSR1` to libFuzzer (see **Time budget**). A libFuzzer log that shows a crash report with no saved crash file is `crash_unsaved` even when the job was cancelled. For `qa-protocol`, SPT's session stops every campaign script the same way. It finishes the test case in flight and returns, so `campaign-summary.json` records `stopped_early: true`. If the target no longer accepts connections, the next failed connect ends the run instead of boofuzz retrying forever. A case still running 3 seconds after the stop (a long `sleep_time`, receive timeout or restart sleep) is interrupted, and the summary records `forced_stop: true`. A case that never reached the target, or that was interrupted before its checks ended, is not counted, and a resume repeats it. A child that is still running after 5 seconds is killed. Allow at least 15 seconds of stop grace (`podman stop -t 15`) so the manifest is written before the engine's own `SIGKILL`.
- **Time budget (`qa-protocol`):** reaching `--timeout` is the planned end of the campaign. SPT sends SIGTERM to its session, which finishes the case in flight, or interrupts it after 3 seconds, and must exit within 10 seconds. The job then reports `stop_reason: "completed"` with `budget_reached: true`, writes its state and exits 0. A session that has to be killed is an error (`BOOFUZZ_STOP_TIMEOUT`), and so is a budget that ends with no case run (`ZERO_TEST_CASES`), except on a resume that finds no case left, which ends as `completed` with `exhausted: true`. `exhausted: true` means boofuzz ran out of cases before the window or the budget ended.
- **Time budget:** `qa-native` ends a campaign at `--timeout` on the monotonic clock. AFL++ gets no `-V`, because AFL++ measures `-V` on the wall clock: when the host clock stepped (here, a WSL clock resync), campaigns ended after 3 to 5 seconds or ran 7 seconds over. The budget covers the whole engine run, including AFL++'s seed calibration. At the budget `qa-native` sends SIGTERM to `afl-fuzz` alone, which stops its target, writes its stats and `fastresume.bin` and exits; `afl-fuzz` gets 15 seconds before it is killed, and whatever is left of its process group is killed once it exits. A run stopped before calibration finished (its log never reached `Entering queue cycle` or `Fuzzing test case #`) never fuzzed, and one that had to be killed may leave stale stats: both are `stop_reason: "timeout"` with job status `error` (the killed one has `engine_signal: "SIGKILL"`), not `completed`. If the target [survives none of its first inputs](#inputs-that-the-target-does-not-survive), SPT ends AFL++ soon, with `nothing_to_fuzz` and status `error` if the job has no new finding. `fuzzed` says for every AFL++ job whether it got to fuzz. `exit_code` 124 means `qa-native` stopped the engine at its budget. A cancellation (`SIGTERM` to the job) still gives the engine 5 seconds. libFuzzer measures `-max_total_time` on the wall clock too (in the lab a 5-second campaign ended by itself after 2.6 seconds), so `qa-native` sets it to twice the budget plus a minute, as a backstop only (to no limit without a budget), and at the budget (or on cancellation) sends libFuzzer SIGUSR1, to the fuzzer process alone. libFuzzer then finishes the input in hand, prints its final stats and exits; it gets 5 seconds before it is killed. SIGTERM is not used because libFuzzer exits on it at once, even while it is still reporting a crash, before writing the `crash-*` file. A libFuzzer log that shows a crash report with no saved crash file is `stop_reason: "crash_unsaved"`, job status `error`.
- **Early ends:** `fuzz-campaign.json` records `planned_seconds`, `engine_seconds`, `exit_code`, `engine_signal` and `ended_early`. `ended_early` is true when the engine stopped by itself well before its budget, or at all without one, with no cancellation, no run limit (`--max-runs`) and no crash that was to end it (`--stop-at-crash`). Findings from such a run are kept, so `stop_reason` can still be `crash_found`: check `ended_early` to know whether the campaign covered its whole budget. The log and `fuzz-summary.md` say so too, and the final heartbeat carries `engine_seconds` and `ended_early`. An AFL++ run that exits by itself without a run limit and without saving a finding is `engine_error`.
- **Persistent `--state-dir` / `--resume`:** Mount a writable directory at `--state-dir` to persist `campaign-state.json` (`protocol-state.json` for `qa-protocol`), plus AFL++ `afl-state/` (resumed with `AFL_AUTORESUME=1` and `-i -`) or libFuzzer `libfuzzer-corpus/`. `qa-native` records the engine, the target's SHA-256, its shared libraries and its arguments before the engine starts; `qa-protocol` records what gives its case numbers their meaning: the protocol, mode, campaign script SHA-256, boofuzz and Python version (3.11 and 3.12 count as the same, because they give the same cases), transport, host and port, and with a target container its image and options. It saves `last_case_index` during the run, so a run that fails or is killed goes on after the last case that ended (see **After a kill or an error**). After a crash-threshold skip that index is approximate, so a resume may repeat a few cases (see **Counts, logs and database size**). `protocol-state.json` also records `exhausted`: a `--resume` of a campaign that ran out of cases starts no target and no session, and ends as `completed` with 0 cases and `exhausted: true` (exit 0), so a chain of jobs can tell the end of the campaign from a failure. Every later run verifies the recorded identity and refuses a mismatch (`RESUME_MISMATCH`). For `qa-protocol` the message names each value that differs. `--port 0` stays the same port for this check, although each job then picks another one. A directory that already holds a campaign needs `--resume` (`STATE_EXISTS`), and engine data without a state file is refused (`STATE_UNVERIFIED`). Use an empty directory for a new campaign. On resume, AFL++ moves earlier `crashes/` and `hangs/` aside to timestamped backups in the folder of each process, such as `afl-state/default/`. A job that ends sets the findings that it reported aside too, as `crashes.reported-TIME`. Each job reports only its own findings, even when it is stopped before AFL++ starts, with one exception: findings saved by a job that was killed before it could report them (its state still says `running`) are reported by the next job, with `,from-killed-job` added to their names. New `--corpus` seeds are added to a resumed libFuzzer corpus, compared by content: a seed edited under the same name is added, and one already in the corpus is not added again. In a resumed AFL++ job, `exec_count` goes on from the earlier runs of the processes that take part, because AFL++ restores its execution count (`total_exec_count` in `campaign-state.json` has the runs of all), while `crash_count` covers only that job. The summary gives the executions of this job, and on another line those of the earlier jobs with the crashes and hangs that they saved (`total_crash_count` and `total_hang_count` in `campaign-state.json`). `qa-protocol --resume` works for any campaign script, because SPT sets the session's first case. A changed script is refused (`RESUME_MISMATCH`), because its case numbers would name other messages. A `protocol-state.json` from before the traffic records is taken over if it has the protocol, mode and script SHA-256 (`state_upgraded: true`). The cases of its earlier jobs have no records. One without them is refused (`STATE_UNVERIFIED`), and so are records without the state file that lists them. A malformed state is refused (`STATE_CORRUPT`), and so is one from a newer SPT (`STATE_VERSION_UNSUPPORTED`).
- **Live JSONL heartbeat:** Pass `--heartbeat-file <path> --heartbeat-interval <seconds>` (minimum `0.5s`, default `5.0s`) to append compact JSON status lines without scraping stdout. They have the same [fields](#progress-for-a-program) as `heartbeat.json`, which needs no option and holds only the last one. A symlink is refused at start. The heartbeat is best effort: a write failure during the run is logged, further heartbeats stop, the campaign continues, and the error is recorded in `heartbeat_error`. `qa-protocol` writes `starting` once the arguments and the state are checked, before it starts the target, then `running`. Its lines have `last_case_index`, `segment`, `record_bytes` (what the campaign keeps) and `records_dropped` too, and with a target container `target_state`, `target_starts` and `target_deaths`. Every exit path ends with one final line: its `state` is the stop reason (`completed`, with `budget_reached`, `exhausted` and `target_unreachable`, or `cancelled`), or `error`, and then `error` has the `code` and a `message`. That includes errors in the arguments or the state, which write only that line, a used `ARTIFACTS_DIR` and unexpected errors, whose `code` is `JOB_FAILED`.

## Retired images

The Ubuntu images `fuzzing`, `crash-triage`, `replay-runner`, `corpus-tools` and `protocol-fuzzing` are retired. In `qa-native`, `fuzz`, `triage-log`, `replay` and `fixtures` replace the first four. `qa-protocol` replaces the last. Moving to 1.0 lists the commands and what differs, for [`qa-native`](../../MIGRATING-1.0.md#images-that-qa-native-replaces) and for [`qa-protocol`](../../MIGRATING-1.0.md#image-that-qa-protocol-replaces).
