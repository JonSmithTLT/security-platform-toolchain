# Ask whether a crash is reachable in your program

**Bottom line:** give `spt reachability` a saved crash input, the report of the
original crash and a one-line recipe that feeds the input to your real program.
It runs your program under a sanitizer, compares its crash with the original one
and says whether it is the same, another one or nobody can tell. With your Git
repository it also lists the static paths from `main` to the crashing function.

A fuzzer finds a crash in a library through a harness. What is left is whether a
stranger's input can reach that code through a program that really uses the
library. This answers that, for the inputs you give it.

A crash of your program alone does not answer it: the input can hit another bug
on its way. So only a crash that matches the original one is `reached`.

`no_path_found` is never "safe". It means this program, built and configured
this way, did not reach it. Another program, build or configuration still might,
so it is an open question to review, not a closed one.

## Try it

This builds a small library, a harness and programs that use the library, and
checks every verdict against a known answer, in about ten seconds. It needs Python 3.12 and a Clang with
AddressSanitizer. It needs no Docker and no image, because the check runs your
program directly.

```bash
python3.12 tests/containers/qualify_reachability.py --work-dir /tmp/spt-reach
```

The answer:

```text
-- spt reachability: known answers ----------------------------------------
  OK   reach.bin, full build, no original: crash_unconfirmed
  OK   reach.bin, full build: reached
  OK   clean.bin, full build: no_path_found
  OK   reach.bin, trimmed build: not_in_build
-- the original crash and the program's -----------------------------------
  OK   deep in the library: reached
  OK   called by the program itself: reached
  OK   another bug comes first: different_crash
  OK   the original is about another bug: different_crash
  OK   another line of the function: crash_unconfirmed
  OK   a program without symbols: crash_unconfirmed
  OK   no original report: crash_unconfirmed
  OK   the program refuses it: no_path_found
-- false-negative guards --------------------------------------------------
  OK   crash without a sanitizer report: no_path_found, gaps=['CRASH_NO_REPORT']
  OK   marker in a linked .so, clean input: no_path_found
  OK   unresolved (ldd 'not found') dependency: no_path_found
  OK   marker in a stripped, versioned .so: no_path_found
All reachability verdicts matched the known answers.
```

## Use it on your project

### 1. Write the run recipe

The one thing you must provide is a shell command that feeds **one** input file
to your real program, the way your program takes input. Use `{input}` for the
file and `{dir}` for a scratch folder that is fresh for each input; both are
substituted as absolute paths. The command runs in the directory you launch
`spt` from, so a relative program such as `./myplayer` resolves just as it
would in your own shell.

For a program that takes a file on the command line:

```bash
--run './myplayer --probe {input}'
```

For a media server that scans a folder (the input needs a name it will open):

```bash
--run 'cp {input} {dir}/clip.mov && ./mediascan --root {dir}'
```

For a program that reads its input over the network, write a small driver that
reads `{input}` and sends it, and start the program first:

```bash
--run './start-server {dir} & sleep 1; ./send-one {input} 127.0.0.1 1883'
```

The recipe decides what "reachable" means for you: it is reachable only if your
program opens inputs of this kind **and** the input drives it to the crashing
code. An extension or a content check inside your program can turn a crash away
that the harness reached by force.

### 2. Find the original report

`--original` is what your program's crash is compared with. It can be:

| File | For |
|---|---|
| The log of the harness, such as `./harness crash.bin 2> crash.log` | One input. Give the log of that very input |
| `replay-result.json` of a [replay](crash-key.md#compare-a-replay-with-an-earlier-job) of the crashes | All inputs of a folder. It has the log of each, by the input's SHA-256 |

The `crashes.json` of a fuzzing job is too little, because it has no whole
stacks. Replay the crashes first.

Build the harness and your program from the same version of the library, with the
same compiler, with the same options, and with `-g`: without it there are no lines
to compare. If the options must differ, such as `-O1` for the harness and `-O2` for
the program, add these to both, or many answers stay `crash_unconfirmed`:

| Option | Without it |
|---|---|
| `-fno-optimize-sibling-calls` | The compiler can leave functions out of the stack |
| `-fno-partial-inlining`, for GCC only | GCC can show one function twice |

### 3. Run the check

```bash
python3.12 scripts/spt reachability \
    --cases results/replay-runner/evidence \
    --original results/replay-runner/normalized/replay-result.json \
    --run './myplayer --probe {input}' \
    --program ./myplayer
```

`--cases` is one crash input or a folder of them. `--program` is the binary, for
its identity and for the build check below. Build your program with a sanitizer
(AddressSanitizer is enough) and the options above, so a crash prints a whole
stack with lines.
A person sees a summary; add `--json` for the full answer to pass to another
program.

```text
-- Reachability ---------------------------------------------------------------
  +---------------------------------------------------------------------------+
  | The same crash (report it)                 1                              |
  |                                                                           |
  | Another crash (look at it by itself)       0                              |
  |                                                                           |
  | A crash, not known whether it is the same  0                              |
  |                                                                           |
  | No path found (open question, not safe)    0                              |
  |                                                                           |
  | Not in the build                           0                              |
  +---------------------------------------------------------------------------+
  x The same crash means the same kind of failure at the same line, reached
    through the same calls of the library. That is a strong sign of one bug,
    not proof of one cause.
```

### 4. Read the verdict

Each input gets one `reachability` block in the answer:

| Verdict | Meaning |
|---|---|
| `reached` | Your program had the same crash as the original report. `consumer_stack` is its own call stack at the crash, and `library_function` is where it failed. Report it. |
| `different_crash` | Your program crashed in another function. This is a finding of its own. It says nothing about the original bug, which may come later in the same run. |
| `crash_unconfirmed` | Your program crashed, and it is not known whether it is the original crash. `comparison.reason` says why. Compare the two stacks. |
| `no_path_found` | No crash was seen. `tried` says what was attempted. **Not proof it is safe** — review it. |
| `not_in_build` | The crashing code is not linked into this program (see below). |

`library_function` is only ever a function that the stack showed. The name you
give with `--symbol` is in `stated_function`.

### When two crashes are the same

**The same crash** needs all of this. If one point fails or is not in the
reports, the answer stays open:

- The same kind of failure, in the words of the sanitizer. A read is not a write,
  a byte before the memory is not one after it, and an address near 0 is not any
  other.
- The same way through the library: each function from the harness's call down to
  the failure is on your program's stack, at the same line. What your program does
  above that is its own affair. What is in the file of the fuzzing function, or
  of the harness's `main`, belongs to the harness.
- For memory used after it was freed: the same way to the call that freed it.
- For a huge memory request: the same size.
- For an endless recursion: the same functions, calling from the same lines.

It is a strong sign of one bug, not proof of one cause. If the harness uses the
library in a way that it doesn't allow, the mistake can be the harness's own, and
your program's crash on the same way another one.

**A different crash** needs two whole stacks with lines, and the failing function
of each is not on the other one, neither by its name nor by its line. Everything
else is `crash_unconfirmed`, such as:

| What you see | Why nobody can tell |
|---|---|
| The same function, another line | Another mistake there, or another version of the source |
| The same line, but one stack has a function that the other has not | The mistake can be in that function, or a compiler left it out |
| The harness calls the failing function itself, and your program calls it through another function | It can be a helper that fails for two reasons. If that other function is your program's own, the crash is most likely the same |
| A failed `assert()` or a huge request, and both the harness and your program call the function directly | The function can be a helper that ends the program or asks for memory for many others |
| The same function, another kind of failure | Sanitizers can name one failure in different ways |
| A stack without lines | Functions that the compiler put into others are not shown |
| The same line of C++ with two names, such as `operator()` | GCC and Clang name lambdas and some members in other ways |
| A crash in a function that `qsort()` or another function of the C library called | The stack is followed only up to there |
| The original log has only an error of UBSan or a report of Valgrind | It doesn't say whether that ended the program or something after it did |
| A data race | It has two places, and the check compares one |

If the stack of a memory request or of a free is cut short, the check runs your
program once more, with AddressSanitizer's slower and complete way to read stacks.
For the harness, do that with `ASAN_OPTIONS=fast_unwind_on_malloc=0`.

If your program reports several errors, each is compared. One match is enough.

### Huge memory requests with an older GCC

The AddressSanitizer of GCC 8 has no limit for one memory request, so a program can
get gigabytes and go on as if nothing had happened. If `--program` is such a
program, the check builds a small library with your C compiler and loads it into the
program, which then stops at the limit. `--program` must be the file that the recipe
runs.

If the original crash is a huge request and there was no limit, the answer has the
gap `ALLOCATION_NOT_LIMITED` with the reason. If your recipe sets `ASAN_OPTIONS`
itself, add `verify_asan_link_order=0` to them, or the library can't be loaded.

The check can't see it if a start script or `env -i` takes the limit away from a
program with a newer AddressSanitizer, or if a recipe runs several programs with
AddressSanitizer and only one of them has the limit.

### Tell `not_in_build` from `no_path_found`

A function's own name is not a reliable build marker: a `static` or inlined
function has no symbol even when it is compiled in. So give `--built-symbol` a
**global** symbol that is present only when the code in question is linked, such
as the entry that registers a feature. When it is absent, the verdict is
`not_in_build`; when the symbol table cannot be read, the check stays at
`no_path_found` and says so, rather than guess.

```bash
--built-symbol mediascan_register_rare_format
```

The check reads the symbols of the `--program` file **and** the shared libraries
it links, so a marker that lives in a `.so` is still found. When the program is
dynamically linked and a library's symbols cannot be read, the check stays at
`no_path_found` rather than claim `not_in_build` — it never calls code "not
built" unless it could rule it out everywhere it might be.

### The static shortlist, from the source

Give your repository to list the paths from `main` to the crashing function,
without a build:

```bash
--repo . --function parse_media_header
```

These paths are marked `proven: false`: they are **possible**, not proof. The
tracer reads the text of the code and cannot see through the function pointers
that pick, for example, a file reader at run time, so that hop is reported as a
gap on the answer. The replay above is what proves a path, and its result is the
one path marked `proven: true`.

## Options

| Option | What it does |
|---|---|
| `--cases PATH` | A crash input, or a folder of them. |
| `--run RECIPE` | The command that feeds one input to your program. `{input}`, `{dir}`. |
| `--original FILE` | The report of the original crash. Without it, no crash is `reached`. |
| `--program FILE` | Your program's binary, for its identity, the build check and the limit for one memory request. |
| `--built-symbol NAME` | A global symbol present only when the vulnerable code is built in. |
| `--symbol NAME` | The crashing function as you know it, noted as `stated_function`. |
| `--repo DIR` `--function NAME` | List the static paths from `main` (no build needed). |
| `--repository NAME` | The name to record for the repository (default: the `--repo` folder name). |
| `--commit VERSION` | The commit to trace (default: what is checked out). |
| `--timeout TIME` | Time for one input, such as `30` or `2m` (default: 30 seconds). |
| `--max-allocation-mb MB` | The limit for one memory request (default: 1024). A program that asks for more has crashed. |
| `--output FOLDER` | Where the logs and the full answer go (default: `./reachability-out`). |
| `--json` | Print the answer as JSON only, with no progress lines. |

| Exit code | Meaning |
|---|---|
| 0 | An answer, also when that is `no_path_found` |
| 1 | No answer. `error` says why |
| 2 | The command is wrong |
| 130 | You stopped it |

## What it cannot tell you

- The same crash is not proof of the same cause, and a different one is not proof
  that the original bug is absent.
- It trusts the text of both logs. A report that another program of your recipe
  prints counts as your program's. So don't run the harness in the recipe.
- It compares names of files without their folders. Two mistakes in one line look
  the same if the reports have no columns, as those of GCC. So do two versions of
  one C++ template, such as `read<int>` and `read<long>`.
- A sanitizer build is not the build you ship. `reached` shows that the code can
  fail this way through your program, not what the shipped one does then.
- Nor does it say who can send such an input, or how bad the result is.
- It answers for the inputs, the program, the build and the configuration you
  give it. `no_path_found` is not proof of safety: say "no path found so far",
  not "safe".
- The hop into the crashing function through a function pointer is not proven by
  the static trace; only the replay proves a path.
- It needs a real program or a faithful driver that reads the input the way your
  program does. With only the library and no program that drives it, the replay
  cannot run, and the static shortlist and `no_path_found` are all you get.
- The build check needs a symbol table and a global marker symbol. A fully
  stripped program stays at `no_path_found`.
- `not_in_build` covers the program and the libraries it links at load time. A
  program that loads code at run time (a plugin, via `dlopen`) could still bring
  the reader in, and a sanitizer build hides that from a static check, so
  `not_in_build` is not a guarantee for such programs — the replay is the proof.
  When a linked library cannot be read or resolved, the check stays at
  `no_path_found` rather than claim `not_in_build`.
- It reads the crash from a sanitizer report, so build the program with a
  sanitizer. If the program crashes or aborts but prints no report it can read,
  the check says so (a `CRASH_NO_REPORT` gap) instead of calling it a clean
  miss — a crash with no report is not `no_path_found`.
- A crash that depends on memory nobody set can appear or vanish by luck. Build
  with `-ftrivial-auto-var-init=pattern` to make it steady.
