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

- **How bad** — severity. The rule is turned around so a new kind of crash is
  never quietly called harmless: a **low rating stated as certain** (1, computed)
  is given only when SPT can point to positive proof of it, from a short list —

  - a buffer overflow the sanitizer named with a direction (a write past a buffer
    is 3, a read 2);
  - a call through a null function pointer — the faulting address **and** the
    program counter are both exactly zero, so control went to address 0, which
    traps reliably;
  - the program's own assertion firing, or a divide-by-zero;
  - a stack exhausted by runaway recursion — proven by a deep, saturated crash
    stack (a repeating cycle filling the sanitizer's whole stack, never unwinding
    back to `main`), so the guard page stopped it and memory is not corrupted;
  - a huge allocation whose memory is only reserved (a clean error returned), or
    committed but measured (2 over 512 MB, 1 below).

  Everything SPT does **not** recognise from that list is rated **high or as a
  guess with a gap**, never low-and-certain. The rule is that where an entry that
  looks like proof turns out not to be — the crash itself does not show the
  evidence — it becomes a guess rather than a new exception. So a small faulting
  address off zero is only a *guess* (a field of a null struct and a reliable
  crash, or a null pointer plus an input-chosen index that is small on this input
  — the log cannot tell them apart): 1 for a read, 2 for a write, each with a gap.
  Likewise a fault SPT cannot pin down — a faulting address of exactly zero (a
  true null and a crafted non-canonical address look the same without the signal
  code, which SPT does not record), a fault with no recorded address, a fault
  inside the sanitizer's shadow region, a jump where the program counter equals a
  non-zero faulting address (a control transfer the input may steer), or a stack
  overflow that is not a proven deep recursion (a single frame may have cleared
  the guard page) — is a **guess** with the worst plausible value taken, and the
  gap says why. So is a read with a write seen after it (3), see
  [past the first error](crash-key.md#see-past-the-first-error). An abort stopped by **FORTIFY_SOURCE, the stack protector, or the
  allocator's own heap-corruption check** is a *stopped overflow*, not a clean
  abort: it counts as a memory-corruption bug (3, guess). A bare abort with no
  known cause is not assumed harmless either (2, guess).
- **How easy** — how easy to abuse, read from reachability. Not in the build is
  0; no path found from untrusted input is 0 (but **not** a proof of safety);
  reached is 2 for "opens a stranger's file". When reachability has not been
  checked, how easy it is is **unknown**, not low.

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
**How sure** line that says, in words, whether the severity was measured from the
sanitizer's report or is a cautious estimate that assumes the worse case where
SPT could not be sure. Guesses and missing pieces also travel as the answer's
`gaps`, so no reader mistakes a gap for safety.

## Build a record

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
    [--frames FRAMES.txt] [--source-root DIR] \
    [--reachability REACH.json] [--find-fix FINDFIX.json]
```

`--where` is `product`, `library`, `harness`, `environment` or `unknown`.
`--found-by` is `fuzzing`, `sanitizer-test`, `valgrind`, `protocol-fuzzing` or
`scan`. `--committed-bytes` is the memory a replay really committed (peak RSS),
and without it an allocation bug stays low with a gap saying the memory was never
measured. `--frames` is a file of the crash stack (one frame per line, as
`crash_report` writes them); with it the fix site is named with its own file and
line.

`--reachability` takes a `spt.reachability/1` answer (from `spt reachability`)
and `--find-fix` a `spt.find-fix/1` answer (from `spt find-fix`). The command
picks this bug's entry out of the run — by crash key for reachability, and by
the crashing function for the fix, since the ids rarely match — and fills the
matching block. With a reachability answer, "how
easy" and the verdict are computed from it instead of left unknown; with a
fix answer, a bug fixed in the newest version drops to `none`. Without them the
blocks stay `unknown` and the verdict errs toward `soon` for a serious bug, as
above. The command prints the record (`spt.finding/1`), already scored.

## Render the report

```
python3 commands/finding_report.py render RECORD.json
```

```
# Huge memory request in sample_reader.c

## So what
A crafted input makes the program really take 600 MiB of memory, so it can be killed or starve others where memory is limited. How bad 2/3, how easy not yet known (reachability unchecked) — Soon. Fix this cycle.

## Triage
- What it is: a huge-allocation bug in library code
- How it was found: fuzzing

## How bad and how easy
- How bad: 2/3 — 600 MiB really committed per file, a real memory bite
- How easy: not yet known — reachability not yet checked [guess]
- How sure: The severity is measured from the sanitizer's report, not guessed. How easy it is to abuse has not been checked yet.
```

(Feed `--reachability` to replace "not yet known" with a computed "how easy" and
a firmer verdict.)

So what leads with the plain consequence, then the two scores and the verdict. The
title names the place so two reports can be told apart. Where names the caller to
fix (with the allocator noted one level in) when the crash stack is given as
`--frames`, and shows a few source lines around that place when a source tree is
given as `--source-root` (and says plainly when none is attached). Memory is shown
in one unit (MiB).

So what comes first, then the triage of what it is and how it was found, then the
two scales, what, where, versions, known-as (CVE), not-known, and proof. Each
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
- There is no automatic crash-to-CVE match. First-party code has no public CVE,
  so for it the finding store (a later command) is the registry.
- "How bad" for a non-memory bug, and "how easy" across the library boundary, are
  guesses, marked as such. The environment (memory limit, restart, whether the
  program opens strangers' files) and the final verdict when the scales disagree
  are for a person to set.
