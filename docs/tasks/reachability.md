# Ask whether a crash is reachable in your program

**Bottom line:** give `spt reachability` a saved crash input and a one-line recipe
that feeds it to your real program. It runs it under a sanitizer and says
`reached` (your program's own stack is the proof), `no_path_found`, or
`not_in_build`. With your Git repository it also lists the static paths from
`main` to the crashing function.

A fuzzer finds a crash in a library through a harness. What is left is whether a
stranger's input can reach that code through a program that really uses the
library. This answers that, for the inputs you give it.

`no_path_found` is never "safe". It means this program, built and configured
this way, did not reach it. Another program, build or configuration still might,
so it is an open question to review, not a closed one.

## Try it

This builds a tiny program two ways and checks all three verdicts against a
known answer, in a few seconds. It needs Python 3.12 and a Clang with
AddressSanitizer. It needs no Docker and no image, because the check runs your
program directly.

```bash
python3.12 tests/containers/qualify_reachability.py --work-dir /tmp/spt-reach
```

The answer:

```text
-- spt reachability: known answers ----------------------------------------
  OK   reach.bin, full build: reached
  OK   clean.bin, full build: no_path_found
  OK   reach.bin, trimmed build: not_in_build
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

### 2. Run the check

```bash
python3.12 scripts/spt reachability \
    --cases results/fuzzing/evidence/crashes \
    --run './myplayer --probe {input}' \
    --program ./myplayer
```

`--cases` is one crash input or a folder of them. `--program` is the binary, for
its identity and for the build check below. Build your program with a sanitizer
(AddressSanitizer is enough) and `-g`, so a crash prints a stack with lines.
A person sees a summary; add `--json` for the full answer to pass to another
program.

```text
-- Reachability ---------------------------------------------------------------
  +---------------------------------------------------------------------------+
  | Reached (report it)                      1                                |
  | No path found (open question, not safe)  1                                |
  | Not in the build                         0                                |
  +---------------------------------------------------------------------------+
```

### 3. Read the verdict

Each input gets one `reachability` block in the answer:

| Verdict | Meaning |
|---|---|
| `reached` | The input reached the crash through your program. `consumer_stack` is your program's own call stack at the crash, and `library_function` is where it landed. Report it. |
| `no_path_found` | This program did not reach it. `tried` says what was attempted. **Not proof it is safe** — review it. |
| `not_in_build` | The crashing code is not linked into this program (see below). |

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
| `--program FILE` | Your program's binary, for its identity and the build check. |
| `--built-symbol NAME` | A global symbol present only when the vulnerable code is built in. |
| `--symbol NAME` | The crashing function, used as `library_function` if the stack has no name. |
| `--repo DIR` `--function NAME` | List the static paths from `main` (no build needed). |
| `--repository NAME` | The name to record for the repository (default: the `--repo` folder name). |
| `--commit VERSION` | The commit to trace (default: what is checked out). |
| `--timeout TIME` | Time for one input, such as `30` or `2m` (default: 30 seconds). |
| `--max-allocation-mb MB` | The sanitizer's limit for one memory request (default: 1024). |
| `--output FOLDER` | Where the logs and the full answer go (default: `./reachability-out`). |
| `--json` | Print the answer as JSON only, with no progress lines. |

## What it cannot tell you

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
