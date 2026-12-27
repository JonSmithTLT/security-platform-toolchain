---
name: spt-triage-fuzz-crashes
description: Turn the crashes, hangs or findings of an SPT qa-native or qa-protocol job into a short list of different bugs with their cause, order and next step, and check a fix against them. Use when a fuzzing job has finished. Skip writing or starting a campaign.
---

# Sort out what a fuzzing job found

The result is a list of **bugs**, not of files. Ten crash files can be one bug, and one input can show two.

## 1. Find out what the job can tell you

Read `reports/` in the results folder first, then `limitations` in the JSON files.

| You have | What it knows | Do next |
|---|---|---|
| `qa-native fuzz` with AFL++ | Which inputs crash. Not where, and not how many bugs | Replay them, see below |
| `qa-native fuzz` with libFuzzer | One crash with its report, because it stops there. Errors of UBSan that it survived are in `runtime_errors` | Go to step 2 |
| `qa-native replay` | The place of each crash | Go to step 2 |
| `qa-protocol` | Leads, already grouped by check, message and field. Nothing was sent again | Replay them, see [below](#findings-of-qa-protocol) |

Replay with the same `--target-arg` and `--max-allocation-mb` as the campaign, and with a build that has AddressSanitizer. Without it the log has no report that starts with `ERROR: AddressSanitizer`. Change the names here. If Docker does not have the image, look under other names with `docker image ls | grep spt-` before you say that it is missing:

```bash
mkdir -p fuzz/replay-1
docker run --rm --network none --user "$(id -u):$(id -g)" -e JOB_ID=replay-1 \
    -v "$PWD:/workspace:ro" -v "$PWD/fuzz/replay-1:/artifacts" \
    registry.internal/security-platform/spt-qa-native:latest \
    replay --package fuzz-package --cases fuzz/job-1/results/fuzzing/evidence/crashes
```

Look at `error` in `job-report.json`, because exit code 1 has two meanings. If it is null, an input still crashes, or did not run to its end: `data.replay` has the counts, and `gaps` what did not run. Otherwise the job itself failed, and `error.message` says why. Exit code 2 means that no input ran to its end, or a wrong option. If you cannot start containers, give the person the whole command and ask for the `fuzz/replay-1` folder.

## 2. Group the crashes of `qa-native`

`tool-result.json` already has one finding for each crash key. The key is made of the kind of failure and the first three functions.

```bash
jq -r '.findings[] | [.severity, .rule_id, ((.raw_sources // [.raw_source]) | length, .[0]), ([.logical_locations[]?.name] | join(" < ")),
    (.partial_fingerprints["sptCrashKey/v1"] // "no key")[:12]] | @tsv' tool-result.json
```

The number is how many inputs show it, and after it comes one of them. `replay-result.json` has the entry of each input, and `raw/case-NNNN.stderr.log` its log.

The key is a hint in both directions. **Read one log of each group**, and then check:

- Two groups in one function, or with one missing length check behind both, can be one bug.
- One group can hold two bugs: in one function at different lines, or with callers that differ only above the third function. Compare the lines and callers in the logs of a second and third input.
- "No key" groups are not grouped at all. Compare them by hand.

## 3. Find the cause

The top line of the stack is where the program noticed. The mistake is often earlier. Read the code from there back to where the bad value came in.

- **Use after free, double free:** the report has three stacks: the use, the free and the allocation. The bug is mostly who still kept the pointer after the free.
- **Out of bounds:** the report names the variable or the size of the block. Find where the length came from and which check it passed.
- **Huge allocation:** find the field of the input that became the size.
- **Null pointer, abort, failed assert:** ask whether the input may do this at all. An assert on input data is a bug. An abort in the harness is not one of the program.

For C code, `trace_source` of the SPT servers with `at` gives the conditions around the crash and where their values come from. Give the path from the root of the repository, not the build path in the log. It reads the checked-out commit, so check that the build is of the same one.

If a newer version of the program exists, `spt find-fix` replays the crash on each one and names the commit that fixed it. `docs/tasks/find-fix.md` in the SPT repository is its guide. Say "fixed" only if it does.

## 4. Put them in order

`severity` does not do this: every crash is `high`. Go by what the input can do:

1. A write outside memory, a use after free, a double or bad free. The log says `WRITE of size` for such a write. For a `SEGV` it says `caused by a WRITE memory access`, and that belongs here only if the address is not near 0.
2. A huge allocation that the input chooses. It can take down the machine and is a finding of its own, never a hang.
3. A read outside memory, also a `SEGV` on a read far from address 0. It can leak data.
4. A read or write at an address near 0, a division by zero, an abort or an endless loop. They end or stop the service. For a server that anybody can reach, this moves up.
5. Errors of UBSan that the program survived. One in a size or an index moves up, because it often leads to 1.

Say whether an outside person can send the input. Say "could" for everything that you did not see happen.

## 5. What is not a bug yet

- **A hang**, in `evidence/hangs`. A busy machine can cause it. Replay it alone in a folder, with a `--timeout` far above a normal run. If it still does not end, it is probably an endless loop: look with a debugger where it runs. First check that it is not a huge allocation.
- **One `replay-timeout` among many inputs, `replay-not-run`.** They say nothing yet. Run that input alone.
- **`not_reproduced`.** It did not crash this time. That is no proof of a fix, and no proof that there was nothing.
- **A bug that you see in the source, but no input reached.** List it apart from the others.

## Findings of `qa-protocol`

Steps 2 and 5 are different here. Replay the job with a new target, from the SPT repository:

```bash
JOB_ID=replay-1 python3.12 commands/qa_protocol_target.py replay --from-job OLD_JOB --from-state-dir STATE \
    --fuzzer-image registry.internal/security-platform/spt-qa-protocol:latest --artifacts-dir NEW_FOLDER -- docker run -d ...
```

The line after `--` is the one that started the target in the campaign. Leave out `--from-state-dir` if the campaign had none. Only a campaign with its target in its own container can be replayed.

Read `normalized/protocol-replay.json`. It has the verdict on every finding, and `tool-result.json` has only those that came back:

- `reproduced`: a bug. For damaged state or memory, `damaged_by` names the case after which it first showed. That can be long before the one that failed.
- `flaky`: it came back in some attempts. Probably a bug that depends on timing. Give the numbers.
- `changed`: something else happened. Read `attempts`, and `reason` if there is one.
- `not_reproduced`: not this time, which is no proof.
- `not_replayable`, `not_run`: no answer. `reason` says why.

## 6. Hand over

For each bug: a name in plain words, the place of the cause and of the crash, the number of inputs, one input file, the replay command, the order from step 4 with one sentence why, and what you did not check. Then propose the fix at the cause. Do not only silence the line that crashed.

**After a fix**, pack the new build and replay **all** crashes with it, not only those of this bug. Add `--baseline` with the `replay-result.json` from before, which names an input that now shows another bug. Keep one input for each bug as a regression test. Then fuzz the new build again, because a fixed bug often hid the next one: `--from-campaign` with the **state folder** of the old campaign, and a new empty `--state-dir`. For `qa-protocol`, replay the old job with the line of the fixed target after `--`. `same_image` in the result must then be `false`, unless the fixed program is mounted into the same image.

More: `docs/tasks/crash-key.md` and `docs/tasks/qa-rocky8.md` in the SPT repository.
