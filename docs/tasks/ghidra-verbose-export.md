# Export everything about a program

`export-verbose` writes one JSON Lines record per function, data type,
string and global of a program. It also lists which functions read and
write [each field of a global struct](#fields-of-global-structs). The program is a local binary, or one
that is saved in a Ghidra project on your disk or on a Ghidra Server. Each function record holds what
Ghidra knows about it: decompiled C, disassembly, callers, callees,
strings, constants, types and comments. Use it to keep a full copy of
a program's analysis that other tools can read later without Ghidra.
[Program search](program-search.md) makes such exports searchable for agents
and dashboards.

The files of the export are **experimental**: their format is
`spt.ghidra-verbose/1-draft`. The command itself, its answer and its heartbeat
[stay the same](answers.md#what-stays-the-same). The format is separate from the
saved-program listing export, which keeps `spt.export/1-draft`, its
limits and its verifier unchanged. It connects to a server only when you
name a repository, and then only reads. Like `analyze`, it refuses to
start when a Ghidra Server variable is set in its environment.

## Export a local binary

**The short way:** [`spt run export PROGRAM`](runs.md) in the project's folder does this section for you. The commands here
are for an export with choices of your own.

Use the image and launch flags from the [reader guide](ghidra-reader.md).
Mount the binary read-only and give the export a writable directory. Take the one that the
[search server](program-search.md#add-a-program) reads: `exports` in [SPT's folder](../images/README.md#where-your-files-go). Then agents can search the program as soon as the export is complete, and you copy nothing. An export can
grow to many times the size of the program, so don't put it in `/tmp`. The small `z` lets other containers read the folder
on a machine with SELinux.

```bash
set -euo pipefail
exports=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/exports
mkdir -p "$exports" sample
cp temperature sample/temperature
"${local_run[@]}" -t -v "$PWD/sample:/sample:ro,Z" -v "$exports:/artifacts:rw,z" \
  "$image" export-verbose /sample/temperature --output /artifacts/temperature
```

With `-t` you see each step while it works, the steps to come, and what Ctrl+C
would do now. During the analysis:

```text
── GHIDRA EXPORT  /home/me/sample/temperature ──────────────────────────────────
  temperature
  Program      x86-64 program  16.7 KiB
  Language     C  1 C source file with debug info
  Debug info   DWARF 5  in the file
  Names        not stripped  11 functions have one
  Compiler     GCC 13.3.0
  Build ID     4a30df80435d2670b0616b2c3c2795f74487baca
  Exported by  SPT 2.1.2 with Ghidra 12.2  up to 8,043 MiB of memory

  ✓ Load the program into Ghidra                                           12 s
  ⠹ Analyze the program      12,345 functions                              1:06
    ├─ Decompiler Switch Analysis, 62 % of this part
    ├─ 10 steps done, 20 to go. Ghidra can still add some
    ├─ Slowest so far: Non-Returning Functions - Discovered 9 s, Disassemble 7 s
    ├─ An earlier export of this name took 2:31 for this step. By that, about 1 minute left
    ├─ No time limit
    └─ Ctrl+C saves what is done, and --resume goes on with it
  · Save Ghidra's analysis
  · Add what the analysis missed
  · Open the saved analysis
  · Count what to export
  · Save memory, types, strings, globals
  · Decompile the functions
```

[What the lines at the top mean](#what-the-program-file-says) has a section of its own. Each step is named after the work that takes its time, and "save" or "write" means only that. All
names are in [the table of steps](#heartbeat).

A function that takes over 5 seconds gets a line of its own: how long it has taken, whether
Ghidra decompiles it or SPT works on the result, why there is another try, and when SPT gives up:

```text
  ⠹ Decompile the functions               99 %  424 of 425                 4:41
    ├─ parse_all (99.5 KiB) for 1:32: Ghidra decompiles it
    ├─ Try 2, without types, because there was no C
    ├─ SPT gives up on a function at 2:00 (--function-timeout), and goes on
    ├─ 159 are saved. The rest is saved right after the slow one, to keep the order
    └─ Ctrl+C is safe now: the same command with --resume goes on from here
```

The count is of the functions that are done. They are saved in a fixed order, so
those behind a slow one wait for it.

At the end you see how many records of each kind the export has, and what is
missing. A terminal without control codes (`TERM=dumb`) gets plain lines and a table.

The percentage of an analysis step is Ghidra's own. Ghidra decides on the
way which steps follow, so there is no percentage of the whole analysis. A
step can also run more than once, and not every step has a percentage. Some of
these steps use the decompiler too, and SPT says so where Ghidra's name does not:
`Call Convention ID, which decompiles functions`.

**The time left** comes from an earlier export in the same folder as this one:
of a program with the same name, or else of about the same size. It compares step
by step, so a slower machine counts too. Without such an export there is no estimate, because it
would be a guess. An export made before 2.0 only has the time of the whole analysis.

**Ctrl+C is safe in every part.** During the analysis Ghidra saves what it has, which takes from a
second to minutes, and then the run ends. On a full disk it waits until you make room. A second
Ctrl+C ends it at once and loses what is not saved. [What a resume does then](#stop-an-analysis-and-go-on).

**A program, such as a dashboard, starts it without `-t`.** Then stdout has
one line of JSON in [the form of all answers](answers.md) and nothing else, and stderr has the
[heartbeat](#heartbeat) as JSON lines. After the answer, stderr also gets the
table, or why the export failed, as text. The exit code is 0 only for a
complete export, with or without `-t`.

| `status` | Meaning |
|---|---|
| `ok` | The export is complete, and [its check](#the-check-at-the-end-of-an-export) found nothing that is missing |
| `partial` | The export is complete, but the program is not all in it. `gaps` says what is missing or can't be trusted, the worst first. Or only [the SQLite file](#the-sqlite-file) is missing |
| `error` | The command did not do what it was asked. `error.code` has one of the [codes](#errors) below. A complete export has a `manifest.json`, also if a later try to fill its gaps was stopped |

`data.state` is `complete` for the first two, with the manifest SHA-256 and the counts.

Analysis and decompilation of a
large program need memory and disk space. The analyzed program is kept in
the export directory until the export is complete, so give `--output`
room for it. When the disk is too full to save the finished analysis, the
export says how much room it needs and waits. Make room, and it goes on by
itself. When the disk becomes full later, the export stops and says so. Make
room, then rerun with `--resume`. The analysis is kept.

Ghidra also writes temporary files, which can take gigabytes for a large
program. If you gave the container a `/tmp`, with `--tmpfs` or `-v`, they go there. Without one, `/tmp` is in
Docker's own storage, so they go beside `--output`, unless that is on a network drive or has too little room and less than Docker. If less than 32 times the size of the program is
free in `/tmp`, and the disk of `--output` has more room, they go beside `--output` too. The folder there
is `spt-scratch-…`. It is deleted at the end, or after a kill by the next
export to the same place. On a network drive only the next run of the same export deletes it. `--scratch-dir` names another folder.
Several exports can share that one, so after a kill, delete the `spt-verbose-…` folder in it yourself.

| Option | Default | Meaning |
|---|---|---|
| `--local-project` | none | Instead of a file, export a program of [the Ghidra project in this folder](#export-a-program-that-you-or-an-agent-marked-up). |
| `--repository`, `--revision` | none | Instead of a file, export this program of [a Ghidra Server](#export-a-saved-program-from-a-ghidra-server). |
| `--path` | none | The path of the program on the server or in the project. A project with one program needs none. |
| `--kinds` | `all` | Comma list of `functions`, `data-types`, `strings`, `globals`, `memory`, or `all`. |
| `--function-timeout` | 2m | Time limit for one item, 1s to 1d. |
| `--timeout` | 0 | [Time limit](#time-limits) for the export step of one run, 1m to 365d, or 0 for no limit. Import and analysis are not counted. |
| `--checkpoint-every` | 100 | Items between checkpoints. |
| `--heartbeat-interval` | 30s | Interval of `heartbeat.json` and the JSON progress lines. On a terminal it is 1 second, or at most 5 with `TERM=dumb`. |
| `--part-mib` | 64 | Start a new part file after this size. |
| `--analysis-timeout` | 0 | [Time limit](#time-limits) for Ghidra's analysis, 10s to 365d, or 0 for no limit. |
| `--no-analysis` | off | Export without auto-analysis. |
| `--heap-mb` | half of the memory that the container can use, 2048 to 31744 | [Java memory](#memory) in MiB, 512 to 131072. |
| `--cores` | `half` | [CPU cores](#cpu-cores) to use: a number, `half` or `all`. |
| `--max-file-mib` | 0 | Refuse a larger program. 0 means no limit. |
| `--backend-log` | none | With `--repository`: a new private file for Ghidra's raw output during the copy. It can name the server and the account. A resume that needs no copy makes no file. |
| `--output` | `/artifacts/PROGRAM` | The folder of the export. |
| `--resume` | off | Continue the export in `--output`. |
| `--export-now` | off | With `--resume`: [export a stopped analysis as it is](#stop-an-analysis-and-go-on). |
| `--fill-gaps` | off | [Export only the missing items](#fill-the-gaps-of-an-export) of a finished export again. |
| `--retry-slow` | off | At the end, [try the items that ran out of time once more](#try-slow-functions-again-by-itself), with five times the limit. |
| `--no-sqlite` | off | Leave out [the SQLite file](#the-sqlite-file) at the end. |
| `--stall-function NAME` | none | For tests only. Hold this function until its time limit. |

There is no limit on the number of functions or records. Records go to
part files of about `--part-mib` each, so no single file holds the export.

## Export a program that you or an agent marked up

Names, types and comments that were set in Ghidra are in the project, not in
the binary. Save the program, close the project, and name its folder in place of the file:

```bash
exports=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/exports
mkdir -p "$exports"
"${local_run[@]}" -t -v "$PWD/project:/project:ro,Z" -v "$exports:/artifacts:rw,z" \
  "$image" export-verbose --local-project /project --path /temperature --output /artifacts/temperature-marked
```

The folder must hold one project: the file `NAME.gpr` and the folder `NAME.rep`.
[Another guide](ghidra-local.md#make-the-project) says how to make one. Without
`--path`, the export takes the only program, or stops and lists what the project has.

- **Your project is only read.** Ghidra opens a copy, which is deleted once the
  program is out of it. The scratch folder needs room for twice the project.
- The export has what was saved last, also in a program that is checked out.
  Changes that nobody saved are not in it. Nothing is analyzed again.
- `name_source` of a function says who set its name, by Ghidra's own mark:
  `USER_DEFINED`, `AI`, `ANALYSIS`, `IMPORTED` or `DEFAULT`. `signature_source` says the same
  of its signature. A script or an agent chooses the mark by itself, so
  `USER_DEFINED` does not prove that it was a person. Ghidra has no mark for a comment.
- Go on with your work in Ghidra while the export runs. `--resume` uses the copy
  of the program from the start of the export, not what you saved since.
- `project` in the manifest has the `name`, the `program_path` and the `sha256` of
  the project, [the same hash](ghidra-local.md#open-a-program) as in a session with an agent.
- [Program search](program-search.md) keeps one export for each binary, the newest. So the export of a
  marked-up program replaces the one of the plain file, and two copies in one project replace each other.
- A project that is connected to a Ghidra Server is refused, also with changes
  that are not checked in yet. Check them in, and export that revision.

**A `.gzf` file** is one saved program that Ghidra packed, for example with
*File > Export Program > Ghidra Zip File*. Name it like a binary, and the export takes the program as it was
saved, without a new analysis:

```bash
"${local_run[@]}" -t -v "$PWD/sample:/sample:ro,Z" -v "$exports:/artifacts:rw,z" \
  "$image" export-verbose /sample/temperature.gzf --output /artifacts/temperature-packed
```

`project` in the manifest then has the name of the file and its `sha256`, and
`program.sha256` is the digest of the binary that Ghidra noted at its import, or null.

To see what a later export changes, and who had set the old values, keep the exports in
[one SQLite file](ghidra-sqlite.md#see-what-changed).

## Export a saved program from a Ghidra Server

[Configure a source](ghidra-server.md#configure-a-source) and set the
`reader` array of that guide. Use `browse` to find the exact path and
revision. Then name them in place of the file:

```bash
exports=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/spt-data)/exports
mkdir -p "$exports"
"${reader[@]}" -t -v "$exports:/artifacts:rw,z" "$image" export-verbose \
  --repository Weather --path /products/v1/temperature --revision 4 \
  --output /artifacts/temperature-r4
```

The reader copies that one saved revision into `project/` in the export
directory, then exports the copy. So:

- The records hold what people saved on the server: names, comments,
  types and the analysis. The reader analyzes nothing again.
  `program.analyzed` in the manifest says whether Ghidra marked the
  program as analyzed. Without analysis there is little to export.
- Any revision that the server still keeps can be exported, not only the
  current one.
- Nothing is checked out, changed or locked on the server. An account
  with read-only access is enough.
- The server is used only during the copy. A resume after that needs no
  connection, but it still needs the same login mounted.

The records have the same format as those of a local binary. The manifest
has `source` with `server` (the `id` in your settings), `repository`,
`program_path` and `revision`. It has no `size`, because the server does not hold the binary.
`sha256` is the digest that Ghidra noted when the program was imported,
or null. The host name and the account are not written to the export. If
the copy is killed, for example with `docker kill`, the account's name can
stay in `project/` until you resume or delete that directory.

The copy needs about the size of the program in the repository, and it
is removed when the export is complete and [has no gaps](#fill-the-gaps-of-an-export). It can take as long as it needs,
and the progress counts the blocks that have arrived. A server that no
longer answers gives no error. If nothing arrives for an hour, the reader
stops with `TIME_LIMIT`, and a resume copies again from the start.

## What the export contains

```text
temperature/
  manifest.json         only when the export is complete
  checkpoint.json       position and part digests, rewritten at each checkpoint
  heartbeat.json        last heartbeat
  check.json            what the check at the end found
  export.sqlite         all of the export in one file, experimental
  export.sqlite.sha256  its checksum, for sha256sum -c
  records/memory-00001.jsonl           the bytes of the program
  records/data_type-00001.jsonl
  records/string-00001.jsonl
  records/global-00001.jsonl
  records/global_fields-00001.jsonl
  records/function-00001.jsonl
  derived/global_access-00001.jsonl    which functions use which fields of the globals
  derived/pointer_access-00001.jsonl   the same for the memory that a global points to
  logs/analyzeHeadless.log
  project/              the program with its analysis, removed at the end if no command or person needs it
```

Kinds are written in that order, each sorted: memory, strings and
globals by address, data types by path, functions by entry address with
external functions last. Every record has `format`, `kind`, `id`,
`name` and `status`. The [record schema](../../schemas/ghidra-verbose-record.schema.json)
lists every field. A complete function record has:

- name, who set it, qualified name, namespace, entry address and body ranges
- signature, signature source, calling convention, return type,
  parameters and locals with types and storage, stack frame sizes
- thunk, external, inline, no-return and varargs flags, thunk target,
  external library and tags
- the function comment, repeatable comment and every listing comment
  in its body
- decompiled C and the decompiler's signature, or the decompiler error
- disassembly with address, bytes and text for each instruction
- callers and callees with call sites, imported calls, referenced
  strings, other data references and scalar constants with counts
- `cyclomatic_complexity`: edges - basic blocks + exits + 1, over the
  jumps inside the function. A call that does not return is an exit too
- `stack_frame`: Ghidra's record of the variables in the frame. It is not
  the stack that the function uses, and can be far too small: a function
  with `SUB RSP,0x2b8` can have a `frame_size` of 8. For the real use, look
  at the `PUSH` and `SUB RSP` instructions in `disassembly`.
- `memory`: each read and write through a global or a pointer, and each
  address that the function passes, stores or returns

A data type record has its path, class, size, alignment and members,
enum values, base type or prototype. A string or global record has its
address, label, type, length, value, comments and references.

A memory record has up to 4096 bytes in `bytes_hex`, with the address and
the block. Use it for a table that Ghidra did not recognize, which has no
records or only a few. The bytes of the code are there too, but not the few
between two sections. Where Ghidra fills in an address, as in `.got`, they
are the bytes that it filled in. `--kinds memory` writes only these.

## Functions that Ghidra leaves out

In a program without symbols, Ghidra often finds the code of `main` and of
functions that are only reached through a pointer, but makes no functions of
it. The export adds these, with the tag `found-by-reader` in `tags`.

It takes each address in the program's own list of functions
(`.eh_frame_hdr`), if no instruction just before it runs into it. It leaves
out one that is only reached by a direct jump: GCC lists the parts of a
function that it moved away in the same way. In a program without that list,
or with one that leaves most functions out, it also takes code whose address
is in an instruction or in writable data. A function that only a read-only
table has is then still missing.

Code that Ghidra took for a part of another function stays there. That can
happen after a call that does not return, and it can be `main`.

If the search fails, `derived_errors` in the manifest has `found_by_reader`.
With `--no-analysis` nothing is added. A saved program of a Ghidra Server
gets them too, but only in the export: the server is only read.

## Functions that end at a switch

A `switch` often becomes a jump through a table. When Ghidra's analysis does not
follow that jump, the function ends there, and its record lacks the instructions,
calls and strings of all cases. The export finds the cases and adds them
to the function, which gets the tag `switch-repaired`.

**How it finds them:** in programs for x86-64 it first works out from the
instructions which values the number of the switch can have, and reads the place of
each case from the table. It takes the result only if every way to the jump proves it.
The proofs of one function can take half as long as one look of Ghidra at it (see below).
Without an answer by then, only the decompiler is asked.
That also corrects a switch of which Ghidra has only some cases. For what is still
open, and for other processors, it asks Ghidra's decompiler.

GCC often reads the number of a switch from memory twice, once to check it and once
for the jump. The decompiler does not see that both are the same, so it can't tell how
long the table is. In expat 2.5.0, built with GCC 8.5 like a package of Rocky Linux 8, Ghidra 12.2
finds 11 of 470 switches by itself, and the export finds all 470. In ten other C programs it finds 429 of 430,
and none of the cases was wrong.

If every way to a jump leads to the same case, the function gets only that one. The
rest of the table is never used there, and Ghidra can give it no numbers. It gets the whole table if the
proof takes too long or if another jump of the function is still open.

**The cases in the C:** the export compares the C with the proved cases. If one is missing or
has another number, it gives the tables to the decompiler and takes that C if it is better. It is
not if Ghidra writes `Bad switch case` in it, where it knows no number. Ghidra
then writes `Could not find normalized switch variable to match jumptable` above such a switch.
The code of the cases is there then, but their numbers can be positions in the table. So the
export compares the numbers with the instructions. It lists the switch as wrong if they
differ, or if nothing tells and the C only counts from 0. In the record of the
function, `decompiled` says what is still open:

| In `decompiled` | It has the address of each switch | Reason for the C |
|---|---|---|
| `wrong_switches` | that the C does not have right as far as the export can tell: a proved case is missing, has another number or one that can't be compared, or Ghidra shows only one case of a table and nothing proves that the others are never used. It can still be right, for example if Ghidra writes the last case as `default` | `wrong_switch`, and the C counts as `partial` |
| `unproved_switches` | that Ghidra has, but whose cases nothing proves for sure, for example because another jump of the function is still open. They can be right | `unproved_switch`, a note that changes no grade |

The case numbers can all differ by the same number from those in the source, if the C has
the difference in the `switch`, as in `switch (x + -5)`. A later question to Ghidra
itself, for example through its MCP server or in its window, does not know the proved
tables. It can still show such a switch without its cases.

It adds the cases only if all of them are code in the same section that no other
function has. A call at the end of a function through a table of functions looks
like a switch. Where nothing rules that out, the function stays as it is, and
[`check-export`](#see-what-an-export-really-contains) names it if it can tell that
code is missing. The log in `logs/` has one line for each jump that was left alone
for this reason, and for each function that was repaired.

The export does this once, after the analysis and before the first record. Ghidra
also analyzes what was added. All of it happens in a copy of `project/`, which takes
its place when it is saved, so it needs that much room for a while. If it fails or
takes too long, the export goes on with the program as the analysis left it. As long
as no record is written, `--resume` tries again after a failure, once, and always after a stop.
`analysis.repair` in the manifest, the summary and `check-export` say so. With a
limit in `--analysis-timeout` or `--timeout`, the repair and the analysis of what was
added get half of the lower one each. Ghidra gets as long for one look at a function
as `--function-timeout` says, at least 2 minutes, and less only when that half ends.
The summary and `check-export` say how many functions got no answer. `--fill-gaps`
does not look at them again, only a new export does. A saved program of a Ghidra
Server is not repaired. Neither is one with `--no-analysis`, or an export that an
older reader began and that has records already.

## Functions without usable C

Ghidra can report success and still give C that is blank, or that leaves out
most of the function. The export checks the C of every function against its
instructions. It never counts such a function as done without saying so:

- `untrusted_c` in the manifest lists them. `grade` is `unusable` if the C
  says little or nothing, and `partial` if something is missing or can be wrong. `reasons`
  says why, and `lost` is the share of instructions that the C leaves out,
  where that is known.
- The progress line counts the functions without usable C while the export
  runs, and the summary names five that lost the most code.
- `project/` stays if one is `unusable` or a [gap](#fill-the-gaps-of-an-export),
  so that you can open the program in Ghidra and look for yourself. The
  instructions are in the record anyway.

The reason `unreached_code` has no warning of Ghidra: the instructions of the function
have a part that nothing in it leads to, because only other functions jump there. The C
begins at the start of the function, so it has none of that part. Where that part can be
reached through other code, only missing calls tell, and `lost` does not count it. Only programs for x86 are checked for this.

A function whose C is there, but not its reads and writes of memory, is
`partial` with the reason `no_memory_uses`. So is a function of an older export
that says it has none, although its C goes through a pointer to a struct. SPT
before 2.0 [lost them](#functions-without-usable-c) without saying so.
`check-export`, search and the agent tools see this in an old export too. Export
the program again. A function whose C has no `->` can be missed, and one that only
compares the address of a field is named although it has none. The `export.sqlite`
of an older export stays as it was made, so it does not say this.

The check finds what Ghidra's own warnings, missing calls and an empty body
give away. It can't prove that the rest of the C is right. In doubt it lists
a function whose C is fine.

Before that, the export tries to get C by itself:

- It raises Ghidra's limit for unreadable bytes, which otherwise costs the
  C of a big function because of one wrong turn. Ghidra 12.0 has
  no setting for it.
- A function with 64 KB of code or more starts with higher limits, because
  Ghidra notices only at the end that its C is too large. If that happens to
  a smaller one, the export asks once more with them (`larger_limits`), and
  that try gets nearly all of the time that is left.
- If the C leaves out most of the function as code that never runs, it asks
  once more for all of the code (`keep_unreachable`). The C then has
  conditions such as `if (true)` where Ghidra is wrong about a value, so
  the function stays listed as `partial`, with the reason `kept_code`.
- If the function uses a pointer to a bit field of a union, Ghidra gives no
  result, with the message `Pointer reference data-type may not be a bitfield`.
  The export asks once more with whole numbers in place of these bit fields
  (`whole_union_fields`). The C has the same masks, but it can name another
  field of the union that has the same place.
- If there is no C at all, it asks once more without the types of the
  function and of those it calls (`no_types`). It changes them only in a copy
  that is not saved. This C has no names of fields and types. The function's
  reads and writes of memory don't say which struct they belong to, and some can
  be missing. So the function is `partial` with the reason `no_types`, also when
  `check-export` or search reads an older export. The parameters and variables in
  the record keep their types, so [the names can be found](#names-for-c-without-types).

`decompiled.tried` in the record lists what was tried, and `decompiled.way`
says which one gave this C. Both are absent in all other functions. Such a
try never costs what is already there. If the time ran out for it,
`decompiled.limit_seconds` says so, and a function without usable C counts as
a [gap](#fill-the-gaps-of-an-export): more time can help.

### Parameters that are shifted by one

In a program with debug data, Ghidra 12.2 can give the parameters of a function the
names and types of their neighbours. The C looks whole, and **no grade or warning
says so**. It is mostly C++:

- **A function returns a small object** of up to 16 bytes that has its own copy, move or
  destructor, such as a status or a smart pointer. The caller passes the place for the
  result as a hidden first parameter, and Ghidra leaves it out. So `this` is
  really the result, and the real `this` has the name and type of the first parameter.
  A plain struct without these has no such hidden parameter if it has up to 16 bytes.
- **A function in a namespace, or a static one of a class.** Ghidra can add a `this` that the function does not
  have. It is really the first parameter or the place for the result. The names after it can be right or shifted.
- A function takes such an object by value, or is a constructor or destructor of a class with virtual bases. Here the names can be off by more than one.
- Less often, in C too: the compiler removed a parameter that nobody uses.

This is `Own K::nameOf(int i, const char *z)`. It adds `i` to a counter of its object and returns an `Own`
that holds a copy of `z`:

```c
Own __thiscall K::nameOf(K *this,int i,char *z)

{
  char *pcVar1;
  char *in_RCX;
  undefined4 in_register_00000034;
  
  *(int *)CONCAT44(in_register_00000034,i) = *(int *)CONCAT44(in_register_00000034,i) + (int)z;
  pcVar1 = strdup(in_RCX);
  *(char **)this = pcVar1;
  return (Own)(char *)this;
}
```

**Signs:** the C reads a register that is no parameter, such as `in_RCX`. It returns `this`
as an object of another class. Or a member makes no sense for what the code does with it.
None of them is proof: a function that returns a plain struct can also return its first parameter this way, and be right.

**The registers decide.** In a program built with optimization, the record often has both: `comment` of a parameter is where
the debug data has it, and `storage` is where Ghidra looks. In `export.sqlite`:

```sql
SELECT v.name, v.storage, v.comment FROM variable v JOIN function f ON f.id = v.function
WHERE f.name = 'nameOf' AND v.role = 'parameter' ORDER BY v.n;
```

```text
this|RDI:8 (auto)|
i|ESI:4|DW_OP_reg1(RDX)
z|RDX:8|DW_OP_reg2(RCX)
```

`ESI` against `RDX` means shifted. `ESI` against `RSI` is the same register with another width, and a
value in two registers can list them in the other order. Without a `comment`, compare with how the instructions use the registers.

**What to do until it is repaired:** go by the registers. Here `RDI` is the result, `RSI` is
`this`, `RDX` is `i` and `RCX` is `z`. The instructions, calls and strings are right. The
names of members behind such a parameter are wrong, also in the lists of who uses a field.
A repair is planned for the [release that improves the Ghidra answers](../../FUTURE_WORK.md).

### Calls through a table of functions

A C++ call of a virtual function, and a C call through a pointer in a struct, have
no target in the export: `calls` in `export.sqlite` says `unknown`. So a list of
callers can lack them, and a function without callers can still be called. `held_functions` shows
[which tables hold a function](ghidra-sqlite.md#ask-in-sql). Following these calls is planned too.

### Names for C without types

You don't need Ghidra for this. If you have the source, read the function there.
If not, the export has both halves of each name:

1. See which type a parameter or a variable has.
2. Take the offset from the C, such as 4 in `*(short *)(param_1 + 4)`, or the
   `offset` in `memory.accesses` of the record, which is always in bytes. In
   `param_1[3]` it is 3 times the size of an element.
3. Look for the member at that offset.

```bash
# The types of the parameters of by_parameter
jq -c 'select(.name == "by_parameter") | .parameters[] | [.name, .type.name]' \
  "$exports/temperature/records/"function-*.jsonl

# The member of struct station at offset 4
jq -r 'select(.name == "station" and .members) | .members[] | select(.offset <= 4 and .offset + .size > 4) | .name' \
  "$exports/temperature/records/"data_type-*.jsonl
```

If the member is a struct, take its offset off and look in that one. A `typedef`
has the struct in `base_type`. An offset outside of the struct belongs to a
larger struct around it. A pointer that comes from another member has the type
of that member. The callers show which struct a parameter without a type is.

## Fields of global structs

A large configuration struct is one `global` record, one or more
`global_fields` records, and rows in `derived/global_access-00001.jsonl`.
`--kinds globals` writes the first two. The rows also need `functions`.

`global_fields` has a row for each field, with its full path, type and
initial value:

```json
{"key": "00407040+0x68/2", "offset": 104, "length": 2, "bit_offset": null, "bit_size": null,
 "views": [{"path": "net.backup.port", "type": "/uint16_t", "type_class": "u16", "value": 8080}]}
```

- Members of a union at the same place are `views` of one row.
- An array of numbers or characters is one row. A bit field has
  `bit_offset` and `bit_size`, and the key ends with them. A global that
  is one number, string or array has one row too.
- A pointer value names the function, string or global that it points to.
- Without initial values (`.bss`) there is no `value`. `long_arrays` in
  the `global` record names each array of more than 64 structs. `listed`
  is `first` if only the first element has rows, because no element has a
  value, and `all` if every element has them.
- A global without a type has `typed` set to false. Then the record has
  the bytes and the pointers in them. Its length comes from the symbol
  table of an ELF program, if it still has one. Data that Ghidra made
  inside of it has `inside` with the id of the longer global.
- `references` has everything that Ghidra knows to point into the range.

A `global_access` row says that a function reads (`read`), writes
(`write`) or does both (`rmw`) with a field, or uses its address
(`addr`). The [row schema](../../schemas/ghidra-global-access.schema.json)
lists every field.

```bash
jq -c 'select(.path == "net.backup.port") | [.function_name, .access_kind, .method, .possible]' \
  "$exports/temperature/derived/global_access-00001.jsonl"
```

| `method` | How the function reaches the field |
|---|---|
| `direct` | It names the global. |
| `alias` | Through a parameter or the result of a call. The rows follow the pointer from function to function. |
| `global-alias` | Through a pointer that is stored in a global. |
| `join` | Through one of several globals, chosen while it runs. |
| `type` | Through a pointer whose source is not known. The type of the pointer fits this global. `could_be` lists the others with that type. |
| `reference` | Ghidra has a reference, but the decompiled code does not show the use. |
| `data` | No function: another global has the address as its initial value. |

`possible` is true when this is one of several places that the pointer
can have, or when the code does not show which field it is. It is also
true for a write that seems to put back the value that was there, when no
instruction stores there but the function has an address in that global, and
for a read whose value only goes back there, when no instruction loads it.
`others` is true when the pointer can also have a place that is not known or not in a
global, such as a local variable or new memory. In a path, `[*]` is an
element that the code chooses. `offset` and `width` are the bytes of the
field that the function uses. For a chosen element they are the bytes of
the first one that the code can mean.

Some rows have no `path`. To find every use of a field, take these too:

- Without a type, `offset`, `width` and `steps` (the distance between
  elements) say what the function uses.
- For more than 64 fields, or if only the global is known, one row stands
  for all fields in its bytes. `note` says which of the two it is.
- `global` is null if Ghidra has no data there. This is common in a
  program without symbols. `address` says where it is.

```bash
# Every use of the bytes at offset 104, with or without a name
jq -c 'select(.global_name == "config" and .offset <= 104 and .offset + .width > 104)' \
  "$exports/temperature/derived/global_access-00001.jsonl"
```

A loop that copies or clears a struct in steps of one word has a row for
each field from its start to the end of the global. `note` says that, and
`possible` is true, because the length is not known. A loop over one
element of an array goes only to the end of that element.

A `reference` row for an address (`addr`) with a `note` can be only a
step on the way to another field that the function uses.

For the method `type`, up to 8 globals get a row, and `could_be_count`
says how many more fit. `struct` and `struct_offset` say what the code
uses, so you can find the rest: every global that has this type in
`structs`.

**No row does not prove that nobody uses a field.** These uses are missing
or listed only as `reference`, here and in the rows of the next section:

- a call through a function pointer does not pass on what it is given
- a use through a pointer to a global that was saved in allocated memory,
  in a local struct or in a local array. The function that saves it has an
  `addr` row
- a function that timed out, or whose `memory.status` is not `complete`
- code that Ghidra did not find
- variables that each thread has its own copy of
- an index with a constant that the compiler took from the address, as in
  `list[c - 'a']`, when nothing else in the function names the list. The
  row then has no `global`, and `note` says why

One use can have two rows. In `list[i - 3]` the compiler can take the
constant from the address, which is then in the array before `list`. If
that array has elements of the same size, the code can mean both. So both
get a row with `possible`, and the `note` of the second one says why.

A `read` or `write` with the method `reference` can also be one that the
decompiled code leaves out, for example a value that is saved over a
call.

A pointer with more than 64 known places keeps the 64 with the lowest addresses
and has `others` set, because the list is not complete. Constant texts often lie
before the variables, so a variable can be missing in such a list. If a pointer
can have several places, or others that are not known, it has no row for a write
into memory that the program cannot write, such as a constant text. If all the
places that it keeps are such memory, the write has no row at all, also if the
pointer can have a variable too.

## Fields behind a global pointer

Many programs keep their state in allocated memory, and only a pointer to
it in a global, as in `daemon->port`. That memory has no address in the
export. `derived/pointer_access-00001.jsonl` names it by the pointer:

```json
{"function_name": "set_name", "access_kind": "write", "name": "station->port", "offset": 4, "width": 2,
 "pointer": {"global_name": "station", "address": "00104128", "offset": 0, "path": null, "steps": []},
 "way": [], "struct": "/station", "path": "port", "possible": false, "others": false}
```

```bash
# Who writes station->port, with types
jq -c 'select(.name == "station->port" and (.access_kind == "write" or .access_kind == "rmw")) | .function_name' \
  "$exports/temperature/derived/pointer_access-00001.jsonl"

# The same without types: the bytes at offset 4 behind the pointer at 00104128
jq -c 'select(.pointer.address == "00104128" and .way == [] and .offset <= 4 and .offset + .width > 4)' \
  "$exports/temperature/derived/pointer_access-00001.jsonl"
```

- `pointer` is the global that holds the pointer, or the field in it.
- `way` has the pointers to follow from there. For
  `station->backup->port` it has one, with the offset of `backup`. At most
  three are followed.
- `offset` counts bytes from the start of the struct. Decompiled C counts
  in the size of what it takes the pointer for: `station[1]` can be offset
  4 or 8. Go by `offset`.
- `possible` and `others` mean the same as for a global. The [row
  schema](../../schemas/ghidra-pointer-access.schema.json) lists every
  field.
- For a list, `station->history->next` is a use of the link. A loop over
  the list has rows for its first element only, and they stand for all.
- An instruction or a copy that covers several fields has a row for each.
  Bit fields in the same bytes all get a row with `possible`.
  So do the members of a union.
- Code that takes the struct for an array, as in `((int *)device)[i]`, or
  that clears it in a loop, has a `possible` row for each field that it can
  reach. `note` says so.
- For `list[i - 1]`, up to `list[i - 8]`, the compiler counts from the member before the list.
  Then that member and the list both have a `possible` row.
- An offset after the end of a struct is named as a later element, such as
  `items[2].count`, and is `possible`.
- A function can fill new memory, an argument or a struct in its own frame
  and save the address in a global, before or after that. Those uses count
  too, and so do those of a helper that gets the address. They are
  `possible`, because the function does not always save it. New memory that
  goes into a list or a hash table is named by the nearest pointer.
- After 64 fields, one row without a name stands for the rest.
- A pointer whose target is a global has its rows in `global_access`.

A row says which pointer the code used, not which block of memory it was
in. If a program changes the pointer, the rows of the old and the new
memory are the same. These uses have no row, or one without a name:

- a local struct that is used by its variables in a program without types,
  where nothing says how far it goes. Uses through its address have a row
- a local struct in a program for 32-bit PowerPC with 64-bit registers
- through a pointer that the code rounds down to more than 16 bytes
- more than three pointers away from the first one

In a shared library, `others` does not count the callers outside of it for
a function that is also called inside.

## Time limits

An export can run for days, and by default no time limit ends it. You can
set the first three of these:

| Limit | Default | What is kept |
|---|---|---|
| Analysis, `--analysis-timeout` | none | What Ghidra has found by then. The export goes on with it. |
| Export step, `--timeout` | none | Every record. `--resume` goes on from there. |
| One item, `--function-timeout` | 2 minutes | A record that says `timed_out`. The export goes on, and you can [fill the gap](#fill-the-gaps-of-an-export) later, or with `--retry-slow` [at the end of the same run](#try-slow-functions-again-by-itself). |
| Copy from a server that sends nothing | 1 hour, fixed | Nothing. `--resume` copies again. |

Write a time as `90m`, `12h`, `3d` or `1d12h`, or as a number of seconds.
`0` means no limit.

Each item has its own time limit. When it passes, the reader stops that
item, writes a record with `status` set to `timed_out`, the `stage` it
reached and `limit_seconds`, and moves on. An item that fails gets
`status` set to `error` with the stage and error type. One slow or
broken function never stops the export. The manifest lists every
timed-out and failed item, and [one command](#fill-the-gaps-of-an-export)
exports only those again.

When only the decompiler fails, the record stays `complete` with
`decompiled.c` set to null and the decompiler's message in
`decompiled.error`. The manifest lists these in `decompile_errors`.

Import and analysis run once per export, in the first run. If the
analysis reaches `--analysis-timeout`, Ghidra stops analyzing and
the export goes on with what it found. The manifest then has
`analysis.timed_out` and `program.analysis_timed_out` set to true, and
`analysis.cut_by` is `time`. Raise
the limit and start a new export if you need the full analysis. If
import and analysis together run an hour past `--analysis-timeout`, the
reader stops them with `TIME_LIMIT`, and nothing of the analysis is kept.
A wait for room on a full disk does not count.

`--timeout` covers the export step of one run. It starts when the
export step starts, so a long analysis does not use it up. At the limit
the reader finishes the current item, writes a checkpoint and exits
with `TIME_LIMIT`. Run the same command with `--resume` to continue.

## CPU cores

`--cores` says how many cores Ghidra uses: a number, `half` or `all`. The
default `half` is half of the machine's cores, or all that the container may
use if you gave it a limit with `docker run --cpus`. A number above what is
there, or above what fits in memory, is lowered. The first line on a terminal
and `options.cores` in the manifest say the number in use.

```text
It uses 4 of 8 CPU cores (--cores).
```

- **Import and analysis:** some of Ghidra's analysis steps use all of them.
  Others use one core whatever you give.
- **Export:** each core has its own decompiler and works on another function.
- **Checking:** the records are checked on all of them. The two files about
  the uses of globals are then made on one core.

The records are the same for any number, and in the same order. Only a
function that needs about as long as `--function-timeout` can end in time with
one number and not with another. You can resume with another number. An export of Bash (3,015 functions), without the
analysis, took 191 seconds on one core, 115 on two and 85 on four.

Each decompiler is a process beside Java, and most take less than 100 MiB.
A very large function can take gigabytes: the interpreter loop of Python takes
2.1 GiB. So in the export, large functions wait until there is memory for
them. Small ones go on meanwhile, as long as there is another core. Ghidra's own analysis does not do that. With `half` or `all` it
therefore gets fewer cores where memory is short: 2200 MiB for each and once
more for a spare one. The first line says how many. A number that you give holds for the analysis too.

## Memory

Ghidra needs more memory for a larger program. Without `--heap-mb` it
gets half of the memory that the container can use, at least 2048 MiB and
at most 31744 MiB. The start of the screen in a terminal says how much. Java takes
only what it needs. The decompiler runs outside Java, so leave it some of
the machine's memory when you set `--heap-mb` yourself.

When about 90% of that memory is really in use, Ghidra ends its
analysis and the export goes on with what it found, as at a time limit. The summary says so, and in
the manifest `analysis.cut_by` is `memory`. One step can fill gigabytes within
minutes: a 30 MB compiler with 47,000 functions needs more than 13 GB in the
step "Create Address Tables".

If Ghidra still runs out of memory, the error says so. If the container's own
limit (`docker run --memory`) is too low, the system kills Ghidra, and the
error says that. Allow about twice as much as `--heap-mb`. What is kept
depends on the part:

- **During the analysis:** nothing. `--resume` analyzes again, so give it a
  higher `--heap-mb`, or start a new export with an `--analysis-timeout` that
  ends before.
- **During the export:** the analysis, and the records up to the last
  checkpoint. `--resume` goes on from there.

If several exports run at once, each takes up to half of the memory. Then
set `--heap-mb` for each.

## Stop an analysis and go on

Press Ctrl+C once, or use `docker stop -t 600`, since saving a large program can take longer than Docker's
10 seconds. Then run the same command again with one of these:

- **`--resume`** goes on with the analysis. Ghidra looks at the whole program once more, but
  what it has found stays, so only the step that you stopped loses time. It works in a copy, so the stopped
  analysis is still there if this run fails.
- **`--resume --export-now`** exports what there is. Many functions, types and strings can be missing, and
  the summary and `analysis.cut_by` with the value `stop` say so. After that, this export can't go on with its analysis.

An analysis that was stopped and went on is almost the same as one without a stop, but not to the last
function: in a test with `bash`, 6 to 8 of 3,018 functions differed. Two runs without a stop had no difference. For
two exports that you want to compare, let the analysis run through.

## What the program file says

Before Ghidra starts, SPT reads the headers of an ELF file, which takes less than a second. For a program from a
Ghidra Server, a local project or a `.gzf` file it does so once Ghidra has opened it. What the file doesn't say is
`not known`, and a guess says `probably`.

- **Language** comes from the debug info, so it covers only the source files that have some. Without debug info, only marks of C++, Rust
  or Go lead to a guess.
- **Debug info** says what is in the file. Whether Ghidra took anything from it stands at the end of the export. With split DWARF
  (`-gsplit-dwarf`) most of it is in other files, and Ghidra 12.2 takes nothing from it.
- **Names** says whether the table of names was removed (stripped). Then most functions get a made-up name, such as `FUN_00102c46`.
- **Compiler** can name several, because the parts of a program can come from different ones.
- **Build ID** is a number that the linker makes from the content. It tells two builds with one file name apart.
- **Damaged** is there only if something is wrong, such as a missing end. The export goes on.

`manifest.json` keeps all of it in `program.facts`, and the version of SPT in `tools.spt`. `heartbeat.json` has the same in
`data.facts`, and the [list of collections](answers.md) of the search server has the main points. `program.compiler` is something else: Ghidra's
setting for how functions are called.

## Heartbeat

Every `--heartbeat-interval` the reader rewrites `heartbeat.json` and
prints the same JSON line to stderr, in [the form of all answers](answers.md). On a terminal it rewrites the file every
second and shows the steps instead of JSON. With `TERM=dumb` it is at least every 5 seconds,
with a readable line now and then. `status` is `running` until the end. The last
one has the `status`, `gaps` and `error` of the whole export.

`data.phase` is `analysis` during import
and analysis, or `copy` during the copy from a server, then `export`, then `checking` while the reader checks
every record, and finally `finished`, `stopped` or `failed`. During
`export`, `data.records` gives for each kind the items that are saved (`done`), those that are `finished`, and the totals, and
the current item with `elapsed_ms`. During `checking`,
`records.checked` counts the records checked so far. If
`records.updated` stops changing while `data.updated` moves on, Ghidra is
stuck. If `data.updated` stops too, the reader itself has stopped.

`data.progress` says the same for every phase, so a dashboard needs only this field
to show what happens. This is `data`:

```json
{"phase": "analysis", "elapsed_seconds": 66, "records": null,
 "progress": {"part": 1, "parts": 3, "name": "analyze", "detail": "Decompiler Switch Analysis",
              "done": 620, "total": 1000, "percent": 62, "functions_found": 12345,
              "step_seconds": 14, "part_seconds": 66, "part_limit_seconds": null,
              "text": "analysis step Decompiler Switch Analysis (62%), 12,345 functions found so far"}}
```

- `text` says it in a line for a person. It can hold names
  from the program, with control characters escaped. A web page must still
  escape it.
- `name` is one of the table below. A name keeps its meaning in later versions. New ones can come.
- `room` means that the disk is too full to save the analysis. The run waits
  until there is room, so a site should show `text` to someone.
- `detail` is Ghidra's name of the analysis step, the kind of record, or the
  room that is needed and free.
- `done`, `total` and `percent` are of this step and not of the export. They
  are null where nobody knows them, and can begin again. For `analyze`,
  Ghidra counts something else in each step, such as functions or bytes, so
  show only `percent`. It is null too when the count has not moved for 30
  seconds, because some steps go on after their count has ended.
- `saved` and `slow` are there during `records`. `done` counts what is done, and `saved` what is in the files
  already: records are saved in a fixed order, so those behind a slow function wait for it.
- `slow` lists the items that take over 5 seconds, the longest first, each with its `id`, `name`, `bytes` and `elapsed_ms`,
  and `limit_ms`, when SPT gives up. `doing` is `decompile` while Ghidra works on it, and `read`, `copy`, `result` or `memory`
  while SPT does. `tries` counts the calls of the decompiler, and `try` is the kind of the last one. `text` says all that in words. The file
  has it within 2 seconds, also with a longer `--heartbeat-interval`.
- `analysis` is there during `analyze`. `steps_ran` and `steps_waiting` count Ghidra's steps by name, and Ghidra
  can add more, so don't make a percentage of them. `slowest` names up to three with their `seconds`. `estimate` is
  null without an earlier export to compare with. Otherwise it names that `export` and its `program`, whether that has
  the `same_name`, the `seconds` that its analysis took, and `seconds_left`, which is null when this one takes longer.
- `stopping` is true after a first Ctrl+C in the analysis, while Ghidra saves what it has. With the `name` `room`
  too, the disk is full, and it waits until you make room.
- `part_seconds` and `part_limit_seconds` say about how much is left
  before a time limit. The limit is null where there is none.
- `part` and `parts` count the parts of the run. With `--retry-slow`, `parts` grows by two when the other
  try begins, and `phase` is `export` and `checking` once more. `finished` comes only
  after that.
- `data.progress` is null in `finished`, `stopped` and `failed`.

These are the steps. `records` is two kinds of work, and `detail` says which:

| `name` | On the screen | `text` begins with |
|---|---|---|
| `connect` | Connect to the server | Ghidra starts and connects to the server |
| `take` | Read the project | reading the project |
| `unpack` | Unpack the program | Ghidra starts and unpacks the program |
| `copy` | Copy the program | copying the program |
| `import` | Load the program into Ghidra | Ghidra starts and loads the program |
| `again` | Take up the stopped analysis | copying the stopped analysis, so that nothing can damage it |
| `analyze` | Analyze the program | Ghidra analyzes the program |
| `save` | Save Ghidra's analysis | Ghidra saves what it has |
| `room` | the step before it | waiting for room on the disk |
| `script` | Add missed functions | Ghidra runs the scripts after its analysis |
| `duplicate` | Add what the analysis missed | copying the saved analysis, so that nothing that is added can damage it |
| `added` | Add what the analysis missed | Ghidra opens the copy and adds functions that its analysis missed |
| `switches` | Add what the analysis missed | asking Ghidra's decompiler about switches that the analysis did not follow |
| `open` | Open the saved analysis | Ghidra opens the saved program and looks for functions that its analysis missed |
| `list` | Count what to export | counting what to export |
| `records`, other kinds | Save memory, types, strings, globals | saving memory, types, strings and globals |
| `records`, functions | Decompile the functions | decompiling the functions |
| `close` | the step before it | closing the program |
| `check` | Check the saved files for damage | checking the saved files for damage |
| `global_access` | Work out who uses each global | working out who uses each global |
| `pointer_access` | Work out who uses what they point to | working out who uses the memory that globals point to |
| `verdict` | Look for missing or bad code | looking for code that no function has, and for C that can't be trusted |
| `sqlite` | Write the SQLite file | writing export.sqlite |

With a saved program, `open` is called "Open it and add missed functions" on the screen.

## Stop and resume

The reader writes a first checkpoint as soon as it creates the export
directory, another when analysis is saved and before the first item,
then one after every `--checkpoint-every` items and at the end of each
kind. It flushes the part files first, so the checkpoint's sizes and
digests always describe whole records. After a kill, a crash,
`docker stop` or `TIME_LIMIT`, at any point, run the same command again
with `--resume`. If the directory is still empty, `--resume` starts the
export from the beginning.

```bash
"${local_run[@]}" -t -v "$PWD/sample:/sample:ro,Z" -v "$exports:/artifacts:rw,z" \
  "$image" export-verbose /sample/temperature --output /artifacts/temperature --resume
```

A resume can have another `--function-timeout`. The new limit holds for what is
still to come. A function that ran out of time before stays listed, and you
[fill that gap](#fill-the-gaps-of-an-export) at the end. The image can be a newer
one, as long as it has the same Ghidra. The manifest's `runs` then name the `reader` of
the later run.

Before it changes anything, the reader checks that the checkpoint has
the same format version, program SHA-256 and size, kinds, analysis mode and
Ghidra version. For a server program it checks the source instead of the
SHA-256 and size. If the analysis was cut at a limit, its time limit must be the same too.
Any difference gives `CHECKPOINT_MISMATCH`, so a resume
never mixes two programs or two format versions. Only a run that ended before the
analysis was saved is less strict: the program must be the same, and nothing else is kept.
The reader then checks the
digest of every part up to its checkpointed size. A changed part gives
`INVALID_CHECKPOINT`.

The reader then cuts each part back to its checkpointed size and
continues from the first item after the checkpoint. Records written
after the last checkpoint are written again, so the result has the same
records as an uninterrupted run.

The first run imports and analyzes the binary and saves the result in
`project/`. Every later run opens that saved program read-only and does
not analyze again, so all records of one export come from one analysis,
even a cut one. After a kill, a crash or a second Ctrl+C during import and analysis, nothing is saved:
the resume deletes the partial project and analyzes again. Once the analysis has ended and is
saved, no resume repeats it. [One that you stopped goes on](#stop-an-analysis-and-go-on). If Ghidra can never open it, start a new export.
Once records exist, a resume without the saved project gives
`INVALID_CHECKPOINT`.
As a further check, the script compares the list of items, with each
function's signature and body ranges, against the checkpoint. A
difference stops the resume with `CHECKPOINT_MISMATCH` before any record
is written. The time budget starts again with each run.

## Fill the gaps of an export

A few huge functions can run out of time while all others are done. Such an
export is complete, with gaps, and keeps the analysis in `project/`. Its last
lines have the command that exports only the missing items again and puts them
into the export. It needs neither the program nor the server:

```bash
"${local_run[@]}" -t -v "$exports:/artifacts:rw,z" \
  "$image" export-verbose --output /artifacts/temperature --fill-gaps --function-timeout 10m
```

- It takes what the manifest lists: `timeouts`, `errors`, and the functions
  without C in `decompile_errors`. It also takes functions of `untrusted_c` that ran out
  of time or memory for another try (`limit_seconds`, `out_of_memory`), if they are
  `unusable` or have the reason `no_memory_uses`. Nothing is analyzed again.
- `--function-timeout` is the new limit for each of them. If an item ran out of time, the
  printed command has five times the longest limit that a listed item had, up to a day. If one ran out of
  memory, it also has twice the `--heap-mb`. `--cores` works as in any export.
- Ghidra gives up on a function with more than 100,000 instructions. When a function
  meets that limit, the export raises it to 10,000,000, and the one on the
  size of the result from 50 MiB to 1 GiB. For the functions in `decompile_errors`,
  `--fill-gaps` does this from the start. Such a function can take very long.
- All other records stay as they are, byte for byte. The files in `derived/`
  and the manifest are made again. The manifest's last entry in `runs` has
  `gaps`: how many `items` it tried, how many it `filled`, how many
  `timed_out` or were `out_of_memory` again, and their longest `limit_seconds`.
- What fails again stays listed, and the end has the next command. A
  function that had everything but its C keeps that record, and so does one that
  ran out of time under a longer limit. There is no next command if it could not help:
  all of them failed again although time and memory were enough, or had the most there is.
- **A stop is safe at any time.** The old export stays whole until the new records are
  on the disk. The same command goes on: it keeps the items that were done, up
  to the first one that was not. If the stop came while the records were put in place,
  the manifest can be missing until you run the command again. That run only finishes the
  change and exports nothing, so its `--function-timeout` has no effect.
- `--timeout` limits the export step, as in any export. What is done by then, up to the
  first item that is not, goes into the export. The rest stays listed.
- On the disk it needs room for a second copy of each part that has a missing
  item.
- Run it as often as you like. Without gaps it says `ALREADY_COMPLETE` and
  changes nothing.

`project/` goes away when nothing is left to fill, the
[check](#the-check-at-the-end-of-an-export) ran and no function is `unusable`. Otherwise
delete it yourself when you don't need it. A program finds the arguments of the command in
`data.fill_gaps`, which is null if there is nothing to fill or another try is of no use.
The image can be a newer one with the same Ghidra. After it, [index the export](program-search.md) again if you search it.

### Try slow functions again by itself

With `--retry-slow` an export does this for its slow items in the same run,
so that nobody has to come back for them:

```bash
"${local_run[@]}" -t -v "$PWD/sample:/sample:ro,Z" -v "$exports:/artifacts:rw,z" \
  "$image" export-verbose /sample/temperature --output /artifacts/slow --retry-slow
```

- When all else is done, the items that ran out of time get one more try, with five
  times the longest limit that one of them had, up to a day. With the default of 2 minutes that is
  10 minutes. If nothing ran out of time, the option does nothing.
- **It can take long.** 100 functions that run out of time again need up to 1,000
  minutes, divided by the [cores](#cpu-cores) that write the export. `--timeout` holds for both tries together. When it is
  over, what is done goes into the export and the rest stays listed.
  `data.retry_error` then has the code `TIME_LIMIT`.
- The export is complete before the other try begins, with its manifest and its
  [check](#the-check-at-the-end-of-an-export). The check comes again after the other try, and
  `data.check` and `check.json` are from the last one. A stop
  or a failure from there on loses no record. A stop during the first check or the first SQLite file also skips the other try. After a stop the message has the
  `--fill-gaps` command that goes on, without the `docker run` part. If the other try fails, the run still succeeds, and
  `data.retry_error` has a `code` and a `message`. Otherwise that is null.
- The manifest's `runs` has an entry of its own for the other try. Its `gaps` has `retry` set to true.
- Items that failed for another reason, or ran out of memory, are not tried. The command at the
  end is for them, and for what ran out of time twice.
- It works with `--resume` and `--fill-gaps` too, and as `retry-slow = true` in
  [`spt.toml`](settings.md).

## See what an export really contains

An export without an error can still lack what matters most: Ghidra can give C
that is blank, or that ends in the middle of a function, and call it a success.
`check-export` reads the records again and says what is missing, how much of the
code that is, and which C can't be trusted. It takes a few seconds, changes
nothing, and works on old and unfinished exports too:

```bash
"${local_run[@]}" -t -v "$exports:/artifacts:ro,z" \
  "$image" check-export /artifacts/temperature
```

### The check at the end of an export

Every export runs this check when its files are complete, also after `--fill-gaps`. It
took 2 seconds for an export of 84 MB and 8 for one of 265 MB. `data.check` has:

| Field | Meaning |
|---|---|
| `state` | `done`, `failed` or `stopped`. Ctrl+C or SIGTERM skips the check and the SQLite file, and keeps the export. |
| `verdict` | One of the table below. Null if the check is not `done`. |
| `headline` | The answer in a few short sentences. If there was no check, it says so. |
| `percent_of_code` | The share of the code whose C seems whole. Null if it is not known. |
| `functions` | How many functions have each grade. |
| `worst` | Up to 5 functions whose C has problems, the largest loss first, with the reasons. The ones that ran out of time or failed are in `manifest.json`. |
| `report` | `check.json`, the file in the export with the whole report, or null. |

What the check found is in the `gaps` of the answer, each with a `code`, a `message`, a `count` and
a `level`, which is one of the verdicts below. If the check was stopped or failed, the first gap is
`EXPORT_NOT_CHECKED`, and the others are only what the records show by themselves.

If a run is killed during its check, the export is complete but has no `check.json`. The
next `--resume` says so in its `ALREADY_COMPLETE` message, and `check-export` gives the
answer. After a run with `--fill-gaps`, the same command again ends that run, with its check.

A site or an agent should show `headline` and not only `status`. `unusable_c` and
`partial_c` in `data` count what a record shows by itself. The check also compares
the functions with the program's own table, so it can find more.

### The SQLite file

After the check, every export writes `export.sqlite`: all of its records in
[one file that you can search and ask in SQL](ghidra-sqlite.md). It is experimental, and its tables can still change.
`check-export`, `--fill-gaps` and program search read the JSON files or this file, and
[say which export they are about](ghidra-sqlite.md#which-export-an-answer-is-about) if the two differ.

- The file takes about half as much room as the JSON, and for libcrypto, with 11,256 functions, 38 seconds. `--no-sqlite`
  leaves it out, also as `no-sqlite = true` in [`spt.toml`](settings.md).
- An export never fails because of it. `data.sqlite` has a `state`: `done`, `failed`,
  `stopped` or `off`. `file` is its name, or null if this run did not write it, and `message` says what went wrong.
  After `failed` or `stopped`, or if `old_file` is true, the answer has the gap `SQLITE_NOT_WRITTEN`. It has no `level`, because
  the export itself lacks nothing.
- `--fill-gaps` and `--retry-slow` bring the file up to date. If that fails, `old_file` is true, because the file that is there
  lacks what was filled.
- A file that can't be brought up to date, such as a damaged one or one with older tables, becomes `export-old-1.sqlite`, and a new one is made. `moved` has its new name.
- Close the file in other programs before `--fill-gaps`. Where the export can see that one has it open, the file stays as it is, and `message` says so.
- If it is missing, such as after a kill during this step, [make it by hand](ghidra-sqlite.md#make-the-file) from the finished export.

### The report

The same check runs without the image, from a checkout, with Python 3.11 or later:
`python3 -m commands.ghidra_reader.check_page FOLDER`. Without a terminal, stdout has
[an answer](answers.md) as one line of JSON, and stderr has the page as plain text. `data` is the
report, and `gaps` is what the check found. The command ends with 0
whenever it could make a report, also about a damaged export, so a script must read `data.verdict`.

| `verdict` | Meaning |
|---|---|
| `damaged` | Files or counts differ from what the export wrote. Don't use it. |
| `unfinished` | The export can go on with `--resume`. |
| `gaps` | Something is missing: functions without usable C, functions that Ghidra did not find or made a part of another one, failed items, or kinds that were not exported. |
| `doubts` | Nothing is plainly missing, but some of it can't be trusted in full. |
| `nothing_found` | The check found no gap. It does not say that there is none: `cannot_know` lists what it can't see. |

Each function gets a grade. The shares count bytes of code, so one huge function
without C shows. Bytes of the code sections that are in no function count too, so
the grades can add up to less than all of it. Code that seems never to run doesn't
count, and `cannot_know` says how much that is. Nor does a section for constants, such as
`.rodata`, that the linker put among the code of an x86 ELF file, unless a function, a
direct call or jump, or the program's own table of functions leads into it. Code there that is
reached only through a pointer is therefore not counted as missing: the headline
and `cannot_know` say how many bytes that can be, and `cannot_know` names the longest piece.
Look at it in a packed or hand-made program. The grades:

| Grade | Meaning |
|---|---|
| `good` | The C seems whole. It can still be wrong, and `reasons` has what Ghidra had a doubt about. |
| `partial` | The C leaves something out, or can be wrong in a place. `reasons` says what. |
| `unusable` | The C is blank, or lacks half of the function or more. |
| `none` | There is no C. |
| `timed_out`, `error` | There is no record of its content. |

- **What Ghidra did not find** comes from two sources that are not Ghidra: the table of
  functions that compilers put into a program (`.eh_frame`), and with `--program FILE`
  the symbol table of the program. A copy of the program with symbols is another file
  with another SHA-256, so it is refused. A `.o` or `.ko` file has no addresses of its own,
  so its symbols are not compared.
- `missing_from` is the address where Ghidra stopped too early. `cut_after_call` means
  that Ghidra takes the call before it for one that never returns.
- `listing_cut` means that the C seems to have the whole function, but the instructions, calls and
  strings of its record stop earlier. `holds_another` means that the function also contains
  the ones named in `holds`, which have no record.
- Some code follows a call that never returns, and Ghidra did not read it. If it is short and
  nothing is known to lead there, it counts as code that never runs, and `cannot_know` says
  how much of it there is.
- In C++ and Rust, Ghidra's C mostly leaves out what runs after an exception, such as a
  `catch`. The program's own table (`.gcc_except_table`) says where that code begins. If
  all that Ghidra did not read of a function is such code, the function is not `partial`.
  `after_exceptions` names it with the number of bytes, and whoever asks about it is told.
  If anything else can lead to the unread code, the function counts as cut.
- There is no share of the code in the answer if the size of a failed function is
  unknown, or if the export has no memory records, as with `--kinds functions`.
- `fields` counts for every field how many records have it `filled`, `empty`,
  `does_not_apply`, `failed`, `not_exported`, or `null_without_reason`.
- `next` has what to do, with the arguments of the command to
  [fill the gaps](#fill-the-gaps-of-an-export) where that is possible.

Tried on exports of SQLite, Bash, libc and libcrypto, and with 18 kinds of damage made on
purpose in two exports. That shows what the check can find, not that it finds everything:
a function that Ghidra misreads without a trace, for example, looks good here. Against SQLite's own symbols, the check named all 16 functions that Ghidra
had made a part of another one, and named none wrongly.

## Check the files of a finished export

`manifest.json` follows the [manifest schema](../../schemas/ghidra-verbose-manifest.schema.json).
It records the program identity, tool versions with the reader
candidate, the options of the last run, the analysis, counts per kind
and status, timed-out and failed items, decompiler failures, every part
and every `derived` file with its size, record count and SHA-256, and each run with its own
options. Before writing it, the reader checks every record against the
record schema and the counts against the checkpoint. A record that does not match the
schema is replaced by an error with the stage `check` and the type `InvalidRecord`, and
`logs/invalid-records.jsonl` keeps the original. Then it deletes
`project/`, unless it is [still of use](#fill-the-gaps-of-an-export). If the rows on the uses of globals cannot be made, the export
is still complete, and `derived_errors` says so. The following checks the parts again offline.

```bash
python3.12 - "$exports/temperature" <<'PY'
import hashlib, json, sys
from pathlib import Path

root = Path(sys.argv[1])
manifest = json.loads((root / "manifest.json").read_bytes())
for part in manifest["parts"] + manifest["derived"]:
    data = (root / part["path"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != part["sha256"] or data.count(b"\n") != part["records"]:
        raise SystemExit("Part differs from the manifest: " + part["path"])
print(manifest["format"], manifest["counts"], len(manifest["timeouts"]), "timed out")
PY
```

## Format changes

Within `spt.ghidra-verbose/1-draft`, records and the manifest may gain
new fields. A reader of the format should skip fields it does not know.
A renamed or removed field comes with a new format version, and resume
refuses a checkpoint from another version.

## Errors

| Code | Meaning |
|---|---|
| `CONFIG_INVALID`, `PASSWORD_EXPOSED`, `LOGIN_REFUSED`, `CERTIFICATE_NOT_TRUSTED`, `SERVER_NOT_FOUND`, `SERVER_VERSION_UNSUPPORTED`, `CONNECTION_FAILED` | The server cannot be reached with these settings. See the [server guide](ghidra-server.md#interpret-failures-and-coverage), then resume. |
| `REPOSITORY_NOT_FOUND`, `PATH_NOT_FOUND`, `NOT_A_PROGRAM`, `REVISION_NOT_FOUND` | The server has no such program for this account. `browse` shows the exact names. For a local project, the message lists its programs. |
| `PROJECT_OPEN`, `PROJECT_CHANGED` | The project is open in Ghidra. Save the program and close the project. |
| `PROJECT_NOT_FOUND`, `PROJECT_UNREADABLE`, `PROJECT_INVALID`, `PROJECT_HAS_LINKS` | The folder of `--local-project` can't be used as it is. The message says why. |
| `PROJECT_ON_SERVER` | The project is connected to a Ghidra Server. Export a saved revision from there. |
| `NO_ROOM_FOR_COPY`, `COPY_FAILED` | The scratch folder has no room for the copy of the project. Name another one with `--scratch-dir`. |
| `TARGET_EXISTS` | `--output` exists: use `--resume` or a new name. Or `--backend-log` exists: use a new name. |
| `ALREADY_COMPLETE` | The export has a manifest, so there is nothing to resume. Or it has no gaps to fill. |
| `CHECKPOINT_MISMATCH` | Another program, Ghidra, format version or option. The message names it. Resume with the same one, or start a new export. |
| `INVALID_CHECKPOINT` | Missing or changed checkpoint, part or saved analysis. Start a new export. |
| `TIME_LIMIT` | The message says which [limit](#time-limits) it was, and whether to resume or to start again. |
| `STOPPED` | The run got a stop signal. Resume, or run the command that the message names: an export that is complete goes on with `--fill-gaps`. |
| `EXPORT_FAILED` | Ghidra ended without finishing. If it ran out of memory, the message says so. Otherwise check `logs/analyzeHeadless.log`. Then resume. |
| `INVALID_EXPORT` | A part failed the final check, or a line that is no record of any item. This is a reader fault: a resume repeats the same check. Keep the directory and report it. |
| `EXPORT_BUSY` | Another run is using the directory, or `export.sqlite` could not be read, for example because another program locks it. Its `retry` is `same`. |
| `EXPORT_UNREADABLE` | `export.sqlite` may not be read, or a program was ended while it wrote to it. The message says what to do. |

## Limits

- A program is copied whole, also when `--kinds` selects little of it.
- The saved analysis needs disk space in the export directory until the
  export is complete.
- A record has no size cap. One very large function makes one large line.
- `--stall-function` exists only to check the timeout path. Each run
  entry in the manifest shows whether it was used.
