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
| `qa-protocol` | Leads: a check failed. Nothing was sent again | `qa_protocol_target.py replay` with the job's folder. It needs a target in its own container |

Replay with the same `--target-arg` and `--max-allocation-mb` as the campaign, and with a build that has AddressSanitizer. Without it the log has no report. Change the names here:

```bash
mkdir -p fuzz/replay-1
docker run --rm --network none --user "$(id -u):$(id -g)" -e JOB_ID=replay-1 \
    -v "$PWD:/workspace:ro" -v "$PWD/fuzz/replay-1:/artifacts" \
    registry.internal/security-platform/spt-qa-native:latest \
    replay --package fuzz-package --cases fuzz/job-1/results/fuzzing/evidence/crashes
```

Exit code 1 means here that an input still crashes, or did not run to its end. It is not a broken job. If you cannot start containers, give the person the whole command and ask for the `fuzz/replay-1` folder.

## 2. Group them

`tool-result.json` already has one finding for each crash key. The key is made of the kind of failure and the first three functions.

```bash
jq -r '.findings[] | [.severity, .rule_id, .occurrences, ([.logical_locations[]?.name] | join(" < ")),
    (.partial_fingerprints["sptCrashKey/v1"] // "no key")[:12]] | @tsv' tool-result.json
```

The key is a hint in both directions. **Read one log of each group**, and then check:

- Two groups in one function, or with one missing length check behind both, can be one bug.
- One group can hold two bugs if a common helper such as a copy function is on top. Compare the callers in a second log.
- "No key" groups are not grouped at all. Compare them by hand.

## 3. Find the cause

The top line of the stack is where the program noticed. The mistake is often earlier. Read the code from there back to where the bad value came in.

- **Use after free, double free:** the report has three stacks: the use, the free and the allocation. The bug is mostly who still kept the pointer after the free.
- **Out of bounds:** the report names the variable or the size of the block. Find where the length came from and which check it passed.
- **Huge allocation:** find the field of the input that became the size.
- **Null pointer, abort, failed assert:** ask whether the input may do this at all. An assert on input data is a bug. An abort in the harness is not one of the program.

With the SPT servers, `trace_source` with `at` and the file and line of the crash gives the conditions and where their values come from. It reads the checked-out commit, so check that the build is of the same one.

## 4. Put them in order

`severity` does not do this: every crash is `high`. Go by what the input can do:

1. A write outside memory, a use after free, a double or bad free. `WRITE of size` in the log tells a write from a read.
2. A huge allocation that the input chooses. It can take down the machine and is a finding of its own, never a hang.
3. A read outside memory. It can leak data.
4. A null pointer, a division by zero, an abort or an endless loop. They end or stop the service. For a server that anybody can reach, this moves up.
5. Errors of UBSan that the program survived. One in a size or an index moves up, because it often leads to 1.

Say whether an outside person can send the input. Say "could" for everything that you did not see happen.

## 5. What is not a bug yet

- **A hang.** A busy machine can cause it. Replay it alone with a longer `--timeout`. First check that it is not a huge allocation.
- **`replay-timeout`, `replay-not-run`, `environment_error`.** They say nothing about the bug.
- **`not_reproduced`.** It did not crash this time. That is no proof of a fix, and no proof that there was nothing.
- **`flaky` or `changed`** in a protocol replay. Report it with that word. `damaged_by` names the case that did the damage, which can be long before the one that failed.

## 6. Hand over

For each bug: a name in plain words, the place of the cause and of the crash, the number of inputs, one input file, the command that shows it, the order from step 4 with one sentence why, and what you did not check. Then propose the fix at the cause. Do not only silence the line that crashed.

**After a fix**, pack the new build and replay **all** crashes with it, not only those of this bug. Add `--baseline` with the `replay-result.json` from before, which names an input that now shows another bug. Keep one input for each bug as a regression test. Then fuzz the new build again with `--from-campaign`, because a fixed bug often hid the next one.

More: `docs/tasks/crash-key.md` and `docs/tasks/qa-rocky8.md` in the SPT repository.
