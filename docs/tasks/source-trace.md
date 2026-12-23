# Trace a C field without a build

Use this to answer “What changes this counter, under which conditions, and
how did the program get there?” It reads the C code of one Git commit,
submodules included. It needs no build, no compiler and no network. You need
Linux, Git, CPython 3.11 or later and a trusted local checkout.

An agent uses the `trace_source` tool of the [source server](source-agent.md),
next to `search_source`. On a command line, run it from the SPT checkout:

```bash
repo=/path/to/project
commit=$(git -C "$repo" rev-parse HEAD)
trace() {
    python3 -B -E -s -m commands.source_trace --repo "$repo" --repository project --commit "$commit" "$@"
}
trace --name g_stats.tcp.drop
```

Uncommitted edits are not read. For a submodule, first run
`git submodule update --init --recursive`. It is read at the commit that the
project pins.

## Ask one of three questions

**`name`: every place that changes a field.** Give a full path such as
`g_stats.tcp.drop`, only its end (`tcp.drop`, `drop`), a whole global, or
`struct tcp_pcb.state` for a field of every object of a type. A key from a
counter dump works too, such as `RX.drops`, even if the field has another name.
Capitals do not matter. If several fields fit, `status` is `ambiguous`, and
each of the `candidates` works as the next `name`. With `--kinds reads` or
`--kinds all` the answer lists the reads as well.

Each site has the line, the function and what happens (`rmw` with `op` and
`step`, `write` with `value`, `clear` for a `memset`). It also has:

| Key | Meaning |
|---|---|
| `when` | The nearest conditions around the line. `early-exit` is an earlier `if` that would have left. |
| `from_goto` | For code under a label, each `goto` that leads there, with its own condition. |
| `also_changes` | Fields that the same straight run of code changes. They tell two sites of one counter apart. |
| `if` | The `#if` lines around it. Both sides of an `#if` are read. |
| `through` | How the code reaches the field, if not by its name: a pointer or a macro. |
| `sure`, `why` | `sure: false` is a possible use. A pointer could be this object or another one. |

`initializers` lists lines such as `.drops = 5` that give a field of this name
its first value. They can belong to another type with the same field name.
`paths` shows how calls lead to each function, product code before tests.

**`at`: one line in full.** `trace --at src/tcp_in.c:432` lists every
condition around the line. For each value in a condition it shows where the
value comes from: the fields it reads, the assignments to a local variable,
the arguments that callers pass, or what a called function returns. Repeat
with one of those lines to go another step back.

**`function`: one function.** Its callers with their arguments, its calls,
what it returns, and the fields it uses. If several files have a function of
that name, use `name@path` from the `candidates`.

## Read the status and the gaps

| `status` | Meaning |
|---|---|
| `ok` | At least one use, or the function or line that you asked for. |
| `empty` | The field is there, everything was read, and nothing uses it this way. |
| `unknown` | Nothing was found, but `gaps` or `note` says what could hide a use. |
| `ambiguous` | Pick one of the `candidates` and ask again. |
| `error` | No answer. `error.message` says what to do. |

`gaps` can also stand beside an `ok` answer. It names the lines where the
field's name appears but its owner is not known, C++ files that mention it,
submodules that are not there, and files with more `#if` combinations than
were read. Check those lines with `search_source`.

A list that was cut has its full size in the same key plus `_total`. For more
sites, repeat the same request with `page.next_cursor`.

The first question about a commit reads the whole project, about one second
for each 10,000 lines. The server then keeps it in memory, and the next
questions take less than a second. A large project can need several calls:
on `TRACE_NOT_READY`, send the same call again and it goes on from there. The
command line does this by itself, but reads the project again on every run.
Set `path` to one directory only if the answer is `TRACE_LIMIT`, because uses
outside that directory are then missing.

## Add a build if you have one

A `compile_commands.json` is never required. If there is one at the root of
the checkout or in its `build` folder, or you name one with
`--compile-commands`, sites also get `built`: `true` if that build includes
the line, `false` if it does not, and no key if that cannot be told. It also
settles which of two headers with the same name a file includes. It never
removes a site from the answer. If it could not be used,
`coverage.build_problem` says why.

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
