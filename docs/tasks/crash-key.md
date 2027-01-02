# Compare two crashes

`triage-log` of the [`qa-native` image](qa-rocky8.md) reads a crash log and writes `crash-triage.json`. This page
describes four things in it: the reports of the log, the crash key, the origin of the crash and the old hashes. The
`fuzz` and `replay` jobs and the [conversion of saved reports](file-conversion.md) read logs in the same way. This page
also describes the findings of these jobs, the errors that did not stop a campaign, and how a replay is compared with
an earlier job. All of them use the same code, `commands/crash_report.py`. It also runs alone:

```bash
python3 commands/crash_report.py crash.log --binary ./app
```

To find which version fixed a crash, use [`spt find-fix`](find-fix.md).

## The reports of a log

One log can hold several reports. `events` lists them in the order of the log. Each has its line, tool, crash type,
kind, top frame, source line and crash key.

- A log can report one error many times, for example if the program forks. `events` then has it once, with the line of
  the first report, and `occurrences` counts the reports. Two reports are about one error if they have the same tool and
  kind, and the same place (UBSan) or the same stack (all others). Addresses and other numbers do not count.

- `main_event` is the number of the report that stopped the program, or of the first report if none did. `sanitizer`,
  `crash_type`, `top_frame` and `source_location` describe it.
- UBSan prints an error and lets the program go on. If the program then crashes without a report, the log shows only
  the harmless error. `triage-log` finds this out if you give it `--binary` and `--input`: `crash_key` then has no
  value, `confidence` is `low`, and `debugger` shows where the program crashed. If gdb cannot run, or with `--no-gdb`,
  this also happens when UBSan itself stopped the program, because the log alone does not say so.
- A sanitizer such as UBSan or MemorySanitizer can stop the program at its own report. GCC's ASan or libFuzzer then
  prints a second report about the abort. It is not a second bug and is not listed. Nor are ThreadSanitizer's reports
  about what libFuzzer itself does after a crash.
- `same_place_as` marks a UBSan report that names the same line as the main report. A division by zero in a GCC build
  with both sanitizers gives such a pair.
- `events_total` counts all reports, and `events_distinct` the different errors. At most 200 errors are listed, always
  with the main one. `events_omitted` counts the reports that belong to none of them.
- A log over 17 MiB is read at both ends: the first 16 MiB and the last 1 MiB. Between them only the first report of
  each error that UBSan or ThreadSanitizer let pass is read, for at most 500 errors and 30 seconds. `limitations` says
  so, and also if the search stopped early. `occurrences` then counts only what was read.
- `line` is the line of `raw/crash.log`, which holds what was read of the log.
- The text of the log is trusted. If your program prints a whole sanitizer report, for example from a file it reads,
  that report is listed too and can become the main one.
- A line such as `script.lua:3: runtime error: ...`, which some interpreters print, is not a report. UBSan's line counts
  if it has words that UBSan uses, or a stack or UBSan's `SUMMARY` line after it. `limitations` gives the number of
  lines that were not counted. AddressSanitizer's note that it `failed to allocate` memory is not a report either.
- **Huge memory requests.** `kind` is `huge-allocation` when the program asks for more memory at once than it may have,
  for example because an input holds a huge length. `requested_bytes` is the size, or `null` if the log does not have it.
  `qa-native` sets a [limit](qa-rocky8.md#huge-memory-requests), and ASan and libFuzzer have limits too. All of them give
  the same key. Without ASan, `malloc()` mostly returns `NULL` there, and the program may handle that. To fuzz past it,
  use `--max-allocation-mb 0` and set `allocator_may_return_null=1` in the program with `__asan_default_options()`.

### Logs of a build that keeps going, or of several tests

A test run is often built with `-fsanitize-recover=address` and run with `ASAN_OPTIONS=halt_on_error=0`, to get as many
errors as possible at once. Some of them are then only consequences of an earlier one. Give the whole log to
`triage-log`:

```bash
qa-native triage-log --log test-run.log
```

Its summary lists the errors in order, with the test that ran and what each one probably follows from. Every error stays
in the list and is a finding of its own. In `events`:

- `seen` has the line, the test, the process and the access (`read` or `write`) of each report of the error, at most the
  first 20. Google Test, CTest and pytest name their tests in the log. Without such a line `test` is empty.
- `after_another_error` is true if another error of the same process came first, each time.
- `probably_follows` names the error that this one probably follows from, by the `line` where that
  one starts, and why:

  | `why` | Meaning |
  | --- | --- |
  | `same_block` | Both are in or next to the same block of memory, or the same global variable |
  | `same_line` | Both are in the same line of the program |
  | `after_bad_write` | The earlier one wrote outside its memory or to freed memory, and this one is a crash on a bad address, a bad `free()` or damage that the C library found in its heap |

- It is `null` if the error also came without the other one, in another process or test. Then it has a cause of its own.
- `also_writes` is true if the error itself was not reported as a write, but a later report of it, or of an error that
  probably follows from it, is one. [How bad](finding-report.md) a wild read is then counts as a write, as a guess.

"Probably" is all that a log can say. Two bugs can use the same block, so look at an error again when the one before it
is fixed. A later write is never less bad because it came later.

What the log cannot show:

- **One test that breaks another through a file, a server or a database.** Only errors of one process are connected.
- **Which process a line is from, if several wrote at once.** `ctest -V`, `docker compose`, `docker build` and
  `gh run view --log` put a number or a name in front of each line, and SPT uses it to put the reports together again. It
  also takes off a date and time. With something else in front, each error stays apart and has no stack, and
  `limitations` says so. Only UBSan's errors stay as they are, with what stands in front as a part of their place.
  Without anything in front, reports that are mixed get cut stacks, and `limitations` says so. Then run the tests one at
  a time, or give each process a file of its own with `log_path=` in the options of the sanitizer.
- **An error at the same place again.** AddressSanitizer reports each place only once in a process, so a later test
  that fails there too shows nothing. `ASAN_OPTIONS=suppress_equal_pcs=0` reports it each time.
- **UBSan's process.** It does not print a number, so with several processes in one log its errors can be connected with
  those of another.

### See past the first error

A crash is known by its first error, and what follows can be worse: a read past a buffer, and then a write. Build the
program with `-fsanitize-recover=address` too, and replay the saved crashes on that build:

```bash
qa-native replay --target ./app-goes-on --cases results/fuzzing/evidence/crashes --keep-going
```

`reports` in `replay-result.json` has the errors of each input in order, with the three fields above. `past_first_error`
says how many inputs showed another error after the first one, and whether the build could go on at all. The crash key
stays that of the first error.

- A signal such as a segmentation fault still ends the program.
- What comes after the first error can differ in a build without a sanitizer, where other things lie next to the
  buffer. Take it as a hint, and use the ordinary build for everything else.

## The crash key

`crash_key` names the kind of failure and the first three functions of your program on the crash stack. It holds no
address, path, file name, line number or parameter. So it stays the same when the program is loaded at another address,
is built in another folder, or is edited above the bug, and between a fuzzing campaign and its replay.

```json
{
  "version": "sptCrashKey/v1",
  "value": "45667b1ece9f2d9f51138686e4141b3f1f943477a136e4045fc9eeb45991839d",
  "basis": "functions",
  "kind": "out-of-bounds",
  "stacks": [["deep::Msg::operator bool", "read_msg"]],
  "build": "", "suggestion": "", "reason": ""
}
```

| `basis` | When | `value` |
| --- | --- | --- |
| `functions` | The log names the function of your program that failed | set |
| `offsets` | It gives only a file and an offset | set if the build is known. The key then holds only for that build |
| `partial` | A race report lost one of its two stacks | `null` |
| `location` | A UBSan report without a stack | `null` |
| `none` | Nothing usable, or a place that says nothing about the bug, as for a libFuzzer timeout. `reason` says why | `null` |

A key without a value can have a `suggestion` for a person to look at.

### Compare two keys

Two keys can be compared only if both have a `value`, and `version`, `basis` and `build` are the same in both.
Everything else is "not comparable", which is not the same as different.

- **Equal** is a hint that the two crashes may be the same bug. It is never proof.
- **Different** is not proof of two bugs either.

Before you close a crash as a duplicate, replay its input against the fix.

### Memory that the program guards

`use-after-poison` means that something in the program had told AddressSanitizer that this memory is not to be used. AFL++'s
driver for harnesses does so right behind each input. The error is then an access past the end of the input: by the
harness, by the code that it calls, or because the harness gave that code a wrong size. Look at the first functions of
the stack, then at the size that the harness passes on. A memory pool can mark its freed memory in the same way. The
message of the finding says so if the log shows that the memory was the input of AFL++'s driver.

SPT 1.0 called these crashes `use-after-free`, so they have another key and another finding `id` now. A `replay` with a
baseline from 1.0 still knows them. For one input that fails in the same functions, it counts the two names as one crash.

### Known misses

One bug can get two keys when:

- the program is built with another set of sanitizers, or one log is from Valgrind. A read through a null pointer is
  `bad-access` with ASan, `null-pointer` with UBSan alone and `invalid-access` with Valgrind;
- one index is just past the end of an array in one run and far past it in another: `out-of-bounds` and `bad-access`;
- the stack overflows and one log is from gdb. ASan says `stack-exhaustion`, gdb only `bad-access`. In a cycle of more
  than three functions the key from gdb also depends on the function that ran last;
- the program asked for too much memory, and one log is from GCC 8 and one from clang or a newer GCC;
- one log is from GCC 8 and one from clang, and the stack has a lambda, a nested template, or an exception that left a
  `noexcept` function;
- GCC 8 builds the program once with `-g` and once without, and the stack has a lambda or a class in an anonymous
  namespace;
- a function was renamed, a new function was put between the bug and its callers, or a higher optimisation level removed
  a call;
- a signal handler of the program calls `abort()`.

Two bugs can get one key when:

- they are of one kind and in one function;
- they are of one kind and in two functions with the same name, called by one function: `static` functions in two files,
  functions in two plugins, overloads, specializations of one template or two `operator<<`;
- they are in two lambdas that one function calls, such as the loop of a job queue, and GCC 8 built the program with
  `-g`: it calls each lambda `operator()`. The same goes for `run()` of two classes in an anonymous namespace. Such a
  lambda alone on the stack gives no key;
- they are leaks through one function such as `xmalloc()` in a program built with `-O2`. LeakSanitizer's fast stack ends
  there. Run the program with `ASAN_OPTIONS=fast_unwind_on_malloc=0` to get the callers;
- your program printed a harmless UBSan error before each crash, and the log has no report of the crash itself. Give
  `triage-log` the binary and the input, see above;
- they differ only above the third function;
- both call `abort()` straight in `main`;
- both are in one `qsort()` callback with two callers;
- both are an endless recursion through the same functions.

Functions in an anonymous namespace are named without it, because GCC 8 does not print it.

## Findings

`fuzz`, `triage-log` and `replay` list what they found in `tool-result.json`, and in SARIF 2.1.0 in
`normalized/fuzzing.sarif`, `normalized/crash-triage.sarif` or `normalized/replay-runner.sarif`.

- Each error of a log is a finding. Errors with the same crash key are one finding, and `occurrences` counts their
  reports. `raw_sources` names their logs or inputs, if there are several.
- `summary` counts findings, not crashes. Ten inputs that show one bug are one finding, and a crash can come with
  findings for harmless errors. `crash_count` in `fuzz-campaign.json` and `data.replay.reproduced_count` in `job-report.json` count
  crashes.
- An error without a key is its own finding in each log. A suggestion is only in the message. Its `id` is made from the
  name of the log or input, the number of the report, the kind, the place and the tool's words. It is no fingerprint.
- `rule_id` is `crash-` and the kind, such as `crash-out-of-bounds`. `logical_locations` has the functions.
  `partial_fingerprints` has the key as `sptCrashKey/v1`. The findings of `qa-protocol` have another fingerprint,
  `sptProtocolFailure/v1`. Never compare the two.
- `severity` is `high` if the report stopped the program and `medium` if not.
- An input that AFL++ saved, or a crash that printed no report, is a finding too. It has a
  fingerprint if the target crashed with a report when SPT [ran it again](qa-rocky8.md#why-each-crash-happens). A hang
  that AFL++ saved is `medium`, because a busy machine can be the reason.
- A replayed input that did not finish in time is a `medium` finding, `replay-timeout`. If a sanitizer had reported a
  crash before, that crash is the finding, and it says that the program did not end. Errors that
  did not end the program, such as those of UBSan, are findings of their own beside either one. With `--valgrind`, only the
  `replay-timeout` is listed. An input that could not be run is `replay-not-run`. Neither says anything about the bug. If the program has AddressSanitizer and debug information, the
  first one has the functions and the line where it was at the time limit, and the summary counts them. That is one
  moment of the run, so an endless loop can show several lines, and it is one thread, mostly the main one. The program
  gets `SIGABRT` for this. One that does not answer is ended without a place.
- `input_time` of a finding says how long an input took that was too slow. `allowed_seconds` is the limit. If SPT ran the
  input again, it ended after `took_seconds`, or it had not ended after `waited_seconds`.
- If the log of a libFuzzer campaign cannot be read, the finding `engine-log-not-read` says so. All other results of the
  job stay.
- One job lists at most 200 findings, the crashes first. One more finding then counts the rest.
- A job that ended with an `error` writes no SARIF file. Nor does `triage-log` for a log without a report. An empty
  SARIF file would say that nothing is wrong.

## Errors that did not stop a campaign

UBSan prints an error and lets the program go on, unless it is built with `-fno-sanitize-recover`. A libFuzzer campaign
can then end without a crash while its log is full of errors. `fuzz-campaign.json` says so:

- `runtime_error_count` is how many different errors the logs of the campaign have. For UBSan that is the number of places in the
  program with an error of one kind, not how often they were reached.
- `runtime_errors` lists the first 50 with their line, kind, source line, `occurrences` and crash key. Each error is also
  a `medium` finding.
- Of a log over 17 MiB only parts are read: see [the reports of a log](#the-reports-of-a-log). They are in
  `raw/libfuzzer-read.log`, and `line` is the line there. `limitations` says so. If the search for errors stopped early,
  `runtime_error_count_is_minimum` is true and there can be more. If you stop a campaign, the search has 2 seconds, so
  that the job can write its report before the container is killed. The job then still reads the whole log once for the
  SHA-256 in `manifest.json`. If a log can have many GB, allow more time, such as `podman stop -t 60`.
- `crash_count`, `stop_reason` and the exit code do not change: a campaign that ran its time is `completed` and exits 0.
  `data.job.message` in `job-report.json` gives the number of errors.
- With AFL++ the count is `null`, which means "not known": AFL++ does not keep what the program prints. Replay its
  corpus against a build with UBSan, or fuzz the same code with libFuzzer. The count is also `null` if the log could not
  be read. `limitations` then says why.

To stop at the first such error, build the target with `-fno-sanitize-recover=undefined`.

## Compare a replay with an earlier job

`replay --baseline FILE` compares each crash with the earlier one of the same input. `FILE` is the `crashes.json` of a
fuzzing job, the `crash-triage.json` of a `triage-log --input` job, or an older `replay-result.json`. Inputs are matched
by their SHA-256.

```bash
qa-native replay --target ./app --cases results/fuzzing/evidence/crashes \
  --baseline results/fuzzing/normalized/crashes.json
```

Each entry of `replay-result.json` has the `crash_key` of this run, a `comparison` and a `comparison_reason`:

| `comparison` | Meaning |
| --- | --- |
| `same` | It crashed, and the crash keys are equal |
| `changed` | It crashed, and the keys differ: the input now shows another bug, or it is a [known miss](#known-misses) |
| `not_comparable` | It crashed, but one of the two has no key, or the keys do not say enough. Or the run did not finish |
| `not_reproduced` | It did not crash this time |
| `no_baseline` | No baseline was given, or it has no crash of this input. A hang is not a crash |

If a report ended the program in both runs, the keys of these two reports are compared. UBSan and Valgrind can also
report errors and let the program go on to its end. Then no report says which error matters, and the first one can be a
harmless error that every run prints. So all errors of both runs are compared, which `reports` lists:

- `same` means that both runs reported the same errors.
- `changed` means that an error is gone or new. `comparison_reason` names it. One error can be fixed while others are
  still there.
- If one run ended at a report that the other also has, nobody knows what would have followed. That is `not_comparable`.
  So is a run with an error that has no key, or with more than 200 errors.

- `status` still says only whether the input crashed. A sanitizer's report counts as a crash, also if the program went
  on. `not_reproduced` means that it **did not crash this time**. This is no proof that the bug is fixed: another build, other
  memory contents or another thread order can hide it.
- `matched_prior_crash` is true only for `same`, and `signature_changed` only for `changed`. Without a baseline both are
  false.
- The exit code does not depend on the comparison. It is 1 if an input crashed, as before.
- AFL++ keeps no log, so a crash of it has a key only if SPT [found its cause](qa-rocky8.md#why-each-crash-happens). If
  some keys are `null`, replay the crashes once against a build with sanitizers and use that `replay-result.json` as the
  baseline.
- A crash is looked at in the log of its run. If the log has only a harmless error and the program ended with `SIGABRT`,
  `replay` runs the input once more under gdb to see whether UBSan stopped it. If not, the finding names the function in
  which gdb stopped the program. gdb's output is in `raw/case-NNNN.stderr.gdb.log`.

### Try a fix

Build your program with the change, and replay the saved crashes of the job that found them on the new build:

```bash
qa-native replay --target ./app-new --cases results/fuzzing/evidence/crashes \
  --baseline results/fuzzing/normalized/crashes.json --control good-file
```

The summary has a table with each bug of the baseline, and says in a sentence what the change did, for example "Bugs 3
to 10 no longer crash with these inputs. Bugs 1 and 2 still crash." A bug here is what one crash key names.
`fix_check` in `replay-result.json` has the same for a program:

| `verdict` | Meaning |
| --- | --- |
| `stopped` | None of its replayed inputs crashes any more. `not_run` counts those that were not replayed |
| `partly` | Some inputs still crash this way |
| `elsewhere` | None crashes this way any more, but at least one crashes in another way. `elsewhere` names the new ones |
| `still` | Every input that says something still crashes this way |
| `unclear` | A run did not finish or can't be compared, and none crashes this way for sure |
| `not_run` | None of its inputs is in `--cases` |

- **`stopped` is not "fixed".** Other inputs can still reach the same bug. Read the change, and fuzz the new build.
- **`--control FILE`** is a good file, which the program must accept with exit code 0. It runs first, and the job ends
  with `CONTROL_FAILED` if it does not work. Without it, a build that refuses every file looks like a fix, and the
  summary says so.
- An input that does not crash runs three times. `unsteady_inputs` lists those that crashed only in a later run.
- `new_crashes` lists inputs that crash now and have no crash in the baseline.
- **Bugs that stop together are probably one cause**, if you changed one thing. `probably_one_cause` has their numbers.
  After several changes in one build it says nothing: try them one at a time.
- Take the baseline from a build with the same compiler and sanitizers as the new one. For an AFL++ job, replay the
  crashes on the old program first and use that `replay-result.json`. Inputs that did not crash there are not counted.

### Did the changed lines run?

A crash can stop for another reason than your change, such as another compiler option. Add the change as a diff:

```bash
git diff OLD NEW -- src > fix.diff
qa-native replay --target ./app-new --cases results/fuzzing/evidence/crashes \
  --baseline results/fuzzing/normalized/crashes.json --control good-file --change fix.diff
```

Give only the files of your program, as with `-- src` above. A changed `Makefile`, for example, can change what the
program does without a line that runs, so SPT can't say "did not run" then.

SPT runs up to three inputs of each bug once more under gdb, on the same new build, and the table says for each bug:

| `changed_lines.answer` | Meaning |
| --- | --- |
| `ran` | At least one changed line ran with each of these inputs. `ran` lists the first ones, with their path in the build |
| `ran_with_some` | A changed line ran with some of these inputs. With the others none ran, or it is not known |
| `did_not_run` | Every changed line is in the program and was watched, and none of them ran |
| `not_known` | SPT can't tell. `why` has the reason |

- **`did_not_run` with a bug that stopped** means that something else stopped it. With a bug that still crashes, the
  change is in another place than the crash. The summary says so for both.
- **`ran` is not "fixed" either.** It only says that the change took part.
- **`not_known` is common.** SPT says `did_not_run` only if nothing speaks against it. A changed file that is not in this
  build is enough for `not_known`. So is a program that starts another process, or one that ends in another way under gdb.
- **Some changes act without a line that runs**, and are always `not_known` unless another changed line ran: a
  declaration, a `#define`, a constant or `constexpr`, a `case`, a label, an `else`, a `catch`, a macro that can stand for
  one of them, a brace that moved, code that was put into a comment, or a line that begins a function.
- **An optimized build hides lines.** If the function around a changed line ran, but the line was not seen, the answer is
  `not_known`. Build with GCC, `-g` and `-O0` for the most answers. Clang does not record how it optimized, so with Clang
  `did_not_run` needs a function that never ran.
- Where lines were taken away, SPT watches the line that took their place or one beside them, if that line runs exactly
  when they would have. If the diff does not show that, the answer is `not_known`. Leave the usual three lines around each
  change in the diff, because SPT needs them for this.
- If the program has several files that fit a name in the diff, and a line ran in one of them, the answer is `not_known`.
- **What SPT does not notice:** that a macro without brackets stands for a `case`, that a `constexpr` function is long
  and the word is outside the diff, that a changed header is also used by a file that was built without `-g`, and that
  new variables moved others to another place in memory.
- `files_not_in_build` names changed files that this program does not contain, or that were built without `-g`.
- Only C and C++ files are watched, and the first 1,000 changed lines.
- Give the diff between the two versions that you built. SPT does not see the source, so it can't notice a wrong diff.

## Where the crash came from

`identity` lets you go back from a triage record to the job, the input and the binary:

- `binary_sha256` and `build_id` of the file given with `--binary`. `build_id_source` is `binary`, `log` or `none`: GCC
  8.5's sanitizers do not print a build ID, so give the binary. If the log names another build than the binary,
  `limitations` says so;
- `triage_job_id` and `triaged_at`;
- `campaign`, if you name the fuzzing job's output with `triage-log --campaign DIR`: its job, start time and target, and
  the entry of `crashes.json` with the same input. `target_match` says whether it fuzzed the same binary.

```bash
qa-native triage-log --log results/fuzzing/raw/libfuzzer.log --campaign . \
  --binary results/fuzzing/evidence/target/libfuzzer_target \
  --input results/fuzzing/evidence/crashes/crash-...
```

`crashes.json` has a `file_time` for each crash: when the file was written, not when the bug was found. `crash_key` is
the key of each crash that libFuzzer or AFL++ saved. It is `null` if the cause of the crash is not known.

## The old hashes

`stack_hash`, `dedup_hash` and `similarity_key` keep their names and rules. They hold addresses and paths, so they
differ between two runs of one bug. Never compare them with a crash key. `python3 commands/crash_report.py --hash JSON`
prints the hashes that a record of `triage-log` already has. It computes them only for JSON without hashes.

Their values change in these cases only:

- **Logs with libFuzzer's status lines** (`#2	INITED cov: 5`). These lines counted as frames.
- **Logs with colour codes** (`color=always`). The codes hid frames and are now left out.
- **Results of the retired `crash-triage` image.** It kept no frames for UBSan, ThreadSanitizer, MemorySanitizer and
  Valgrind, and called a double free `attempting`.

These fields can name something else than before:

- `sanitizer` and `crash_type` of a log with several reports describe the report that stopped the program. If UBSan
  stopped a GCC program, they name UBSan's report, not ASan's `ABRT`.
- A LeakSanitizer report is `lsan`, not `asan` / `asan-error`.
- `crash_type` of a ThreadSanitizer, MemorySanitizer or LeakSanitizer report is the name of the failure alone, such as
  `data race` or `SEGV`. It has no process number and no address.
- `similarity_key` keeps the old choice, so in these logs it can name another tool than `sanitizer`.
