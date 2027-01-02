# Judge whether a found bug matters

A fuzzer or a sanitizer tells you that a program broke. It does not tell you
whether to hurry. This command joins what SPT already knows about one bug into a
record, scores it on two scales, ends in a plain haste verdict, and renders a
report whose short sections each make sense pasted on their own.

It joins; it does not find. The crash comes from
[crash reporting](crash-key.md), the call paths from
[`source_trace`](source-trace.md), the fix and the versions from
the `find-fix` command. Those blocks arrive already filled; this command adds
the two scales and the verdict, and marks every value as computed, a guess, or
something a person set.

## The two scales and the verdict

Two 0–3 scales, kept apart:

- **How bad** — severity. One rule keeps the page honest: **no low rating is
  certain from a crash log alone.** A low score may still be the right one, but it
  is always marked a **guess**, because a crash that looks harmless can be the tail
  end of memory damage inside an object that no log can show. A divide-by-zero and
  the program's own assertion (proven by the libc `__assert_fail` frame, never by a
  printed "Assertion … failed" line the input can forge) score **1 — but as a
  guess**, since an overrun that zeroed a divisor or tripped a guard would look the
  same. Every other harmless-looking crash is likewise a **low guess that names
  what a person must check**: a small address off zero is 1 (read) or 2 (write) — a
  field of a null struct, or a null pointer plus an input-chosen index small this
  time; execution reaching address zero is 1 — a null call, or a code pointer
  overwritten with zeros; a deep repeating stack is 1 — likely recursion, but
  confirm the frames do not grow; a buffer overflow flagged as a **read** is 2 —
  only the first error, a replay must rule out a later write; a read of memory
  that the program itself had [marked as not to be used](crash-key.md#memory-that-the-program-guards) is 2, and a write 3.

  What stays **certain (computed)** rests on a measurement, not on reading a crash.
  The level that SPT gives to what was measured is still a fixed rule:
  a buffer overflow the sanitizer names as a **write** is 3, and a huge allocation
  whose memory was really committed is 2 (over 512 MB measured) or 1 (below). The
  high **guesses** are a use-after-free or bad free (3), a wild write (3), an
  exactly-zero / no-address / shadow-region fault, a jump where the program counter
  equals a non-zero address (3), a read with a write seen after it (3, see
  [past the first error](crash-key.md#see-past-the-first-error)), and an abort stopped by **FORTIFY_SOURCE, the
  stack protector, or the allocator's heap-corruption check** — a *stopped
  overflow* (3). A bare abort is 2, and an unmeasured allocation is 1, both
  guesses.
- **How easy** — how easy to abuse, read from reachability. Not in the build is
  0; no path found from untrusted input is 0 (but **not** a proof of safety);
  reached is 2 for "opens a stranger's file" — and in a `spt.reachability/2`
  answer *reached* is given only when the product's crash matched the original
  report. When the product crashed but it was **not** confirmed to be this bug (a
  different crash, or one that could not be compared), how easy it is is **not
  known**, never reassuring, and the different crash is worth its own finding. When
  reachability has not been checked, how easy it is is **unknown**, not low.

Severity counts slightly more. The verdict is one word:

| Verdict | When | Means |
|---|---|---|
| `emergency` | how bad 3 and how easy ≥ 2 | Report and patch now. |
| `soon` | how bad 2 and how easy ≥ 2 | Fix this cycle. |
| `normal` | anything else still live | Backlog it. |
| `none` | not in the build, no path found, or fixed in the newest version | Note it and move on. |

A verdict never reassures on missing information. When reachability has not been
checked, the report does not show a low "how easy" and call a serious bug
`normal`: a bug that can corrupt memory or crash badly (how bad ≥ 2) is `soon`,
and the line says how easy it is is not known yet. Feed a reachability answer
(below) to replace the guess with a real "how easy".

Every value carries its basis. `[guess]` in the report marks an estimate;
`[you set this]` marks a value a person supplied. The report also carries a plain
**How sure** line. It says what was measured, such as a write past a buffer, and
that what can come of it is a rule of SPT. If nothing was measured, it says that the
severity is a cautious estimate that assumes the worse case. Guesses and missing
pieces also travel as the answer's `gaps`, so no reader mistakes a gap for safety.

## Build a record

For a campaign of `spt run fuzz`, [`spt run ticket`](runs.md#hand-a-bug-to-somebody-else) does all of this by itself: it writes the page and packs the files for it.
For any other job, or to add what you know about versions and reachability, go on here.

Give it **one** finding from a crash report. `FINDING.json` is a single entry of
the `findings` array in a crash job's `tool-result.json` (each entry is one
finding, with its own `id`), not the whole `tool-result.json` and not a
`crash_report` report. Given one of those by mistake, `build` stops with an
error (`NOT_A_FINDING`) that says what to pass instead, rather than scoring a
made-up record.

```
python3 commands/finding_report.py build FINDING.json \
    --where library --found-by fuzzing \
    --committed-bytes 629145600 --measured-on "a test build" \
    [--log CRASH.log] [--source-root DIR] \
    [--program NAME --program-version TEXT --repository ADDRESS] \
    [--reachability REACH.json] [--find-fix FINDFIX.json] \
    [--input CRASH.bin --replay-command COMMAND --replay-program TEXT] \
    [--fix-check replay-result.json]
```

`--where` is `product`, `library`, `harness`, `environment` or `unknown`.
`--found-by` is `fuzzing`, `sanitizer-test`, `valgrind`, `protocol-fuzzing` or
`scan`. `--committed-bytes` is the memory a replay really committed (peak RSS),
and without it an allocation bug stays low with a gap saying the memory was never
measured. `--log` is the log of the crash. From it come the place of the crash and all its callers
with file and line, and how many bytes were read or written at once. If you have no log but
the crash stack, give that as `--frames`, with one frame per line, as `crash_report` writes them.

`--reachability` takes a `spt.reachability` answer (schema `/1` or `/2`, from
`spt reachability`) and `--find-fix` a `spt.find-fix/1` answer (from
`spt find-fix`). The command picks this bug's entry out of the run — by the
original crash key for reachability (so a `no_path_found` result, which carries no
observed key, still attaches), and by [the same crash](#which-fix-is-it) for the
fix — and fills the matching block. With a reachability answer, "how
easy" and the verdict are worked out from it instead of left unknown; a confirmed
*reached* raises it, while a *different crash* or an unconfirmed crash leaves how
easy it is not known and never reassures. A `/1` answer's *reached* was never
compared with the original crash, so it is read as *crash unconfirmed*. With a
fix answer, a bug fixed in the newest version drops to `none`, if `find-fix` [tried an input of this crash](#which-fix-is-it). Without them the
blocks stay `unknown` and the verdict errs toward `soon` for a serious bug, as
above. The command prints the record (`spt.finding/1`), already scored.

### Which fix is it?

Two bugs can crash in one function, each with a fix of its own. So the crash key
decides, or, if one side has none, the kind and the functions that a key has. If
several bugs still fit, the one with the input of this crash is taken.

If that does not decide it, the report names no fix. It lists the bugs that it can
be, each with its versions and commit, and `versions.candidates` has them for a
program. If you know which one it is, build the record again with
`--find-fix-bug bug-2`.

A crash key is a hint, not a proof: it has the innermost functions, not the place
that freed the memory, for example. So the fix counts as sure only if SPT sees, by its
name, that `find-fix` tried an input of this crash. If not, the report says that it may
be another bug, and the verdict stays as if nothing was fixed. A finding of a replay
names its inputs. One of a fuzzing job has the input only in its message ("The input is
evidence/crashes/..."), so give that file with `--input`. If `find-fix` did not try it, run
`find-fix` again with it.

When `find-fix` names a commit but can't confirm it (`stopped`), the report has the
commit and what was not confirmed, and doesn't call it fixed.

### Let someone else replay it

| Option | What the report gets |
|---|---|
| `--input FILE` | The name, size and SHA-256 of an input that crashes. Give it again for more inputs. The file itself has to go with the report |
| `--replay-command TEXT` | The whole command, as your colleague runs it. The summary of a fuzzing job has one to start from |
| `--plain-command TEXT` | The command that shows the crash without SPT, such as the program with the input behind it |
| `--log FILE` | The log of the crash. It has to go with the report too |
| `--program NAME`, `--program-version TEXT`, `--repository ADDRESS` | Which program it is. The address comes from the `--find-fix` answer if you leave it out and the checkout has one |
| `--replay-program TEXT` | Where to get the program, for example "the folder `package` beside this report", or a version and how to build it |

With the command, the report also says which crash is the right one. SPT keeps what
you give and does not run it, so try the command in an empty folder first. If the
input, the replay command or the place of the program is missing, the report says so, and the record has the gap `REPLAY_INCOMPLETE`.

### Say whether your own fix helped

Replay the crashes on the changed program with [`--baseline`, `--control` and
`--change`](crash-key.md#did-the-changed-lines-run), and give its `replay-result.json`
with `--fix-check`. The section "A fix that was tried" then names the diff and says whether this
bug stopped, still crashes or crashes in another place, and whether the changed lines
ran. The bug is found by its crash key. What makes the answer unsure, such as a replay
without a good file, stands there too, with the gap `OWN_FIX_NOT_SURE`. Your own fix
does not change the verdict, because it is in no release yet.

## Render the report

```
python3 commands/finding_report.py render RECORD.json
```

```
# Huge memory request in sample_reader.c

## So what
A crafted input makes the program really take 600 MiB of memory, so it can be killed or starve others where memory is limited. How bad 2/3, how easy not yet known (nobody checked whether input from outside gets there) — Soon. Fix this cycle.

## Triage
- What it is: a huge-allocation bug in library code
- How it was found: fuzzing

## How bad and how easy
- How bad: 2/3 — 600 MiB really committed per file, a real memory bite
- How easy: not yet known — nobody checked whether input from outside gets there [guess]
- How sure: The memory that the program really took was measured. What can come of it, and so how bad it is, comes from a fixed rule of SPT and was not measured. How easy it is to abuse has not been checked yet.
```

(Feed `--reachability` to replace "not yet known" with a computed "how easy" and
a firmer verdict.)

So what leads with the plain consequence, then the two scores and the verdict. If `find-fix` named a version
in which the crash stops, the advice is to update to it. The
title names the place so two reports can be told apart. Where names the function in
which the program crashes, or in which it asked for a huge allocation. That is not
always the place to fix: the mistake can be in a caller. So the callers follow, up to
`main` and with file and line if the log is given as `--log`. Without it the report has only
the first names, and says so. With a source tree
as `--source-root`, a few lines around the crash and around the call of it are shown too (and it says plainly when
none is attached). Only source files in that tree are read, because the program itself writes the log that names them. Memory is shown in one unit (MiB).

So what comes first, then the triage of what it is and how it was found, then the
two scales, what, where, versions, your own fix, known-as (CVE), not-known, and proof. Each
section stands alone so you can paste one into a ticket without hand-crafting wiki
markup.

## On the wire

```
python3 commands/finding_report.py answer RECORD.json
```

Wraps the record as [`spt.answer/1`](answers.md) with `data_schema`
`spt.finding/1`. The record's `not_known` items become the answer's `gaps`, and a
record with any gap answers `partial`, not `ok`.

```json
{
  "schema": "spt.answer/1",
  "data_schema": "spt.finding/1",
  "status": "partial"
}
```

| Exit code | Meaning |
|---|---|
| 0 | It printed what you asked for |
| 2 | The command is wrong, or a file cannot be read |

## What SPT cannot do here

- The library half of a call path (the crash stack) and the consumer half
  (`source_trace`) are joined at the API boundary by hand; a function-pointer hop
  (for example a reader chosen from a table of function pointers) is flagged, not
  followed.
- "No path found" means no path was found, not that the bug is unreachable.
- "Not in the build" covers only what the program links at load time. When the
  reachability check flags run-time loading (a plugin, `dlopen`), the report shows
  that as a caveat and treats the verdict as a judgement, not a proof; a replay is
  the real proof.
- SPT does not look for a CVE, and the report says so. First-party code has no public CVE,
  so for it the finding store (a later command) is the registry.
- "How bad" for a non-memory bug, and "how easy" across the library boundary, are
  guesses, marked as such. The environment (memory limit, restart, whether the
  program opens strangers' files) and the final verdict when the scales disagree
  are for a person to set.
