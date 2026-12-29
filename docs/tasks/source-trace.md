# Trace a C field without a build

Use this to answer “What changes this counter, under which conditions, and
how did the program get there?” It reads the C code of one Git commit,
submodules included. It needs no build, no compiler and no network. You need
Linux, Git, CPython 3.11 or later and a trusted local checkout.

An agent uses the `trace_source` tool of the [always-running server](mcp-servers.md) or of a [pinned session](source-agent.md),
next to `search_source`. On a command line, run it from the SPT checkout:

```bash
repo=/path/to/project
commit=$(git -C "$repo" rev-parse HEAD)
trace() {
    python3 -B -E -s -m commands.source_trace --repo "$repo" --repository project --commit "$commit" "$@"
}
trace --name g_stats.tcp.drop
```

The always-running server also reads [uncommitted edits](mcp-servers.md#search-a-branch-or-your-edits). The command line reads one commit. For a submodule, first run
`git submodule update --init --recursive`. It is read at the commit that the
project pins.

## Ask one of three questions

**`name`: every place that changes a field.** Give a full path such as
`g_stats.tcp.drop`, only its end (`tcp.drop`, `drop`), a whole global, or
`struct tcp_pcb.state` for a field of every object of a type. A key from a
counter dump works too, such as `RX.drops`, even if the field has another name.
If the code only has the key as a text, and it is
not clear which value goes with it, `note` says where the text is and `similar`
begins with what is read just before it. Capitals do not matter. A name of a whole structure or array covers everything
in it, and a field also gets the lines that change all of its structure at
once. If several fields fit, the answer is the error `NAME_AMBIGUOUS`, and
each of the `candidates` in `data` works as the next `name`. A candidate such as
`struct conn.state` stands for objects with no name of their own: on the heap,
on the stack or behind a pointer. A question about one global also lists these
uses, with `sure: false`, if the pointer can be that global. If two programs
in one repository use the same name for different things, `@` and a file tell
them apart. With `--kinds reads` or
`--kinds all` the answer lists the reads as well.

Each site has the line, the function and what happens (`rmw` with `op` and
`step`, `write` with `value`, `clear` for a `memset`, `escape` if a call can
change it through its address, `other` if the line was not understood). It
also has:

| Key | Meaning |
|---|---|
| `when` | The nearest conditions around the line. `early-exit` is an earlier `if` that would have left. A condition with `if` is only in some builds. One with `bypassed: true` does not have to hold, because a `goto` or `case` can enter behind it. |
| `may_exit` | An earlier `if`, loop or `switch` that can leave from inside, so that this line is not always reached. `exits` has the line of each `return`, `goto`, `break`, endless loop or call such as `exit()`, with the conditions inside that lead to it. A `goto` back to an earlier line counts too. A function of the project that never returns is not known as one, so look at calls such as `panic()` yourself. |
| `from_goto` | For code under a label, each `goto` that leads there, with its own condition. |
| `also_changes` | Fields that the same straight run of code changes. They tell two sites of one counter apart. |
| `if` | The `#if` lines around it. Both sides of an `#if` are read. |
| `through` | How the code reaches the field, if not by its name: a pointer or a macro. |
| `sure`, `why` | `sure: false` is a possible use. A pointer could be this object or another one, the line was not understood, or it uses some bytes of the object and which ones is not known. |

`initializers` lists where the object itself gets its first value, and lines
such as `.drops = 5` that give one to a field of this name. The last kind can
belong to another type with the same field name.
`paths` shows how calls lead to each function, product code before tests. If not all
fit, `complete` is `false`, and those from `main` come first, by different callers. A call with
`if` is only in builds with that `#if` line, such as one from an optional web interface. If the repository
has several programs, a path starts in one that the function is linked into. There is no build to ask, so this
comes from which file defines what the others use, and it can be wrong. A call to a function that is only in assembly
ends there, also if another file has a `static` C function of that name. A call to a function of the C library does not go to
the one that a test defines. A path that would need a file of
another program is left out, and then `complete` is `false`. One through files that no program is known to have,
such as a plugin, comes last.

`programs` in each entry of `paths` lists the programs that have the function, each by the file with its `main()`. The largest one
comes first there, because small ones beside it are often clients and tools. If it has a path to the function, that is the first path. **If you ask about one program, name it:**
`trace --function send_packet --program src/server.c` shows only paths in that one. If `chains` is then empty, no path was found
in it, although the function can be linked into it. With another file, the answer is the error `PROGRAM_NOT_FOUND`.

**What was not counted.** The answer lists code that changes a counter. A case
that should count but leaves earlier changes nothing, so no list shows it. Read
`may_exit` at each site. Then ask with `function` for the functions in `paths` and for what
calls them or is called by them, and look at each return before the count.

**`at`: one line in full.** `trace --at src/tcp_in.c:432` lists every
condition around the line. For each value in a condition it shows where the
value comes from: the fields it reads, the assignments to a local variable,
the arguments that callers pass, or what a called function returns. Repeat
with one of those lines to go another step back.

**`function`: one function.** Its callers with their arguments, its calls,
what it returns, and the fields it uses. For a function from outside the
project, such as `SSL_read`, the answer has only its callers. If several files have a function of
that name, use `name@path` from the `candidates`. Function pointers are
followed through tables, structures, parameters and return values. A path has
`complete: false`, and `gaps` names the lines, if something else could call the
function: a library that got its address, assembler, C++, or a lookup by name.

## Read the status and the gaps

The answer has [the form of all answers](answers.md), with what was found in `data`.

| `status` | Meaning |
|---|---|
| `ok` | At least one use, or the function or line that you asked for, and nothing that could hide another. |
| `partial` | The same, but `gaps` says what could hide another use. |
| `empty` | The field is there, everything was read, and no use of this kind was found. First values are only under `initializers`. |
| `unknown` | Nothing was found, but `gaps` says what could hide a use, or that no such name was read. |
| `error` | No answer. `error.message` says what to do. For `NAME_AMBIGUOUS`, pick one of the `candidates` in `data` and ask again. |

A gap with the code `LISTS_CUT` names lists that end early, and `PATHS_NOT_COMPLETE` functions that more calls lead to.
After `LISTS_CUT`, ask with `at` for one line to see
its lists in full. If `callers` is cut, `search_source` finds the other callers. `BUILD_NOT_USED` means that the
compile database could not be used. When nothing was found, a gap says what was not there:

| Code | Meaning |
|---|---|
| `NAME_NOT_FOUND` | No such name was read |
| `NAME_IS_FUNCTION` | The name is a function. Ask with `function` |
| `FILE_NOT_FOUND` | No C file with the path in `at` was read, here or in the `path` that you gave |
| `NOTHING_ON_LINE` | The line uses no field, call or condition |

Each `NOT_FOLLOWED` says what could hide another use, with the lines or files:

- Lines that mention the field, but its owner or what they do is not known.
- Fields with the name of the variable that you asked for. The answer is only about the variable,
  so ask for each field too.
- Lines about the same field of another object, such as one on the stack, if you gave only the
  end of the name.
- Lines that store the address of the field, for example in a table.
- Lines that give a pointer to the field, or to its structure, to code outside
  the project.
- Helpers that read or write plain bytes of many kinds of objects, if an object
  with the field is one of them.
- Lines that take its `offsetof`, for example in a table of options.
- C++, assembler, grammar and template files that mention the field.
- Submodules that are not there, or a `path` that leaves out other directories.
- Files with more `#if` combinations than were read.
- Files that are over 4 MiB, too deeply nested or too complex to read in full.

Check those lines with `search_source`.

A list that was cut has its full size in the same key plus `_total`. For more
sites, send the arguments in `next`.

## How large a project can be

The first question about a commit reads all its C code, on up to eight cores. The server then
keeps it in memory for the next questions. Measured through the server on 4 cores:

| Project | Lines of C | First question | Memory kept | Later questions |
|---|---|---|---|---|
| Git | 448,000 | 43 s | 0.8 GB | 0.1 to 2 s |
| Redis | 447,000 | 1 minute | 0.9 GB | 0.1 to 1.5 s |
| Linux, only `net/` | 1,330,000 | 1 to 1.5 minutes | 2.6 GB | 0.1 to 1 s |
| OpenSSL | 1,005,000 | 2 minutes | 2.1 GB | 1.6 s, up to 14 s |
| PostgreSQL | 1,808,000 | 5 minutes | 2.9 GB | 0.2 to 4 s |
| FFmpeg | 1,917,000 | 5.5 minutes | 5 GB | 0.4 to 3.5 s |
| All of Linux | | `TRACE_LIMIT`, with the directories that fit | | |

Reading the files uses all cores, but following the pointers after that uses only one. That second
part takes most of the time for PostgreSQL. With one core, Git and OpenSSL took nearly twice as
long.

- `TRACE_NOT_READY` means that the project is still being read. Send the same call again. The
  server goes on reading in between, and answers questions about other projects meanwhile, mostly
  within 3 seconds. The command line waits by itself, but it reads the project again on every run.
- `TRACE_STOPPED` means that a process that read the project was stopped, most likely because the
  memory of the server ran out while several commits or projects were read. Wait a minute and send the same call
  again. If it happens twice within an hour while only this project is read, the answer is `TRACE_LIMIT`.
- `TRACE_LIMIT` means that one commit has too much C code, as the Linux kernel does, or that it
  does not fit in the memory there is. One hundredth of the server's memory can be C code, so 82 MiB with the usual 8 GiB.
  [Give it more memory](mcp-servers.md#give-a-server-more-memory-or-cores), or
  send the call with one of the directories that the message names as `path`. Uses outside that
  directory are then missing, and `gaps` says so. Without this error, do not set `path`.
- The server keeps up to eight projects, if they fit in that limit together. If not, a project
  that is in use keeps its place until nobody has asked about it for 2 minutes, or until 10
  minutes after it was read. One that nobody has had an answer from yet stays for 5 minutes, and
  one makes room for another commit of the same code after 30 seconds without a question. The
  other project waits and is read after that. `TRACE_NOT_READY` then
  names the project it waits for, how long that takes and how much memory both need. The first
  project is read again when it is asked for. One that has waited for 10 minutes gets the next free
  room, before other projects that need it. One that nobody has asked about for 15 minutes does
  not wait any more, and a new commit begins to wait anew. If new
  commits come every 15 minutes or sooner, give `commit` so that the question keeps its place. A ninth project takes the place of an unused or small one.
- So if agents work on two such projects all the time, each project answers only for a part of the time.
  Ask about one after the other, or give the server more memory. FFmpeg and PostgreSQL together need 13 GB.
- `BUILD_CHANGED` means that `compile_commands.json` is another one than on the page before, so
  start again without the cursor.

## Add a build if you have one

A `compile_commands.json` is never required. If there is one at the root of
the checkout or in its `build` folder, or you name one with
`--compile-commands`, sites also get `built`: `true` if that build includes
the line, `false` if it does not, and no key if that cannot be told, for example
because of a header outside the project. If two headers have the same name, it
shows which one a file includes. It never removes a site from the answer. If it
could not be used, `coverage.build_problem` says why.

## What it cannot tell you

- It reads the text of the code. A condition in `when` is not proof that it
  held, and a call path is not proof that it ran.
- C++ and other languages are not traced. C++ files that mention the field
  are listed under `gaps`.
- It compares no commits, and it does not say which tests a change affects.
  Compare commits with [`source-diff`](file-diff.md).
- It does not rank the sites against the values of a whole counter dump. Ask
  for each counter, and compare `also_changes` with the dump yourself.
- A pointer that is computed in a way it cannot follow gives a possible use
  with `sure: false`, or a line under `gaps`.
- Code that walks past the end of one field into the next one, such as a
  `memcpy` to `&s.a` that is longer than `a`, counts as a use of `a` only.
- A write to what lies behind a header, such as `memcpy(&h[1], data, n)`, can count
  as a change of the header.
- A pointer that comes back from a function with `alloc` in its name counts as
  new memory, even if the function returns part of a buffer that it was given.
- A pointer is not followed through more than about 60 functions in a row.
- `((struct link *)p)->next = 0` counts as a change of `struct link`, not of
  the structure that `p` really points at.
- What a macro leaves out is not listed. If a hook is empty everywhere in the
  project, `HOOK(p->n++)` changes nothing in the code that was read.
