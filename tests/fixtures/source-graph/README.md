# Source-graph fixture

A small synthetic C project for measuring a source indexer that finds where module counters
are read and written. It comes with a frozen answer key, a compiler oracle that checks the key,
and an evaluator that scores an indexer's rows against it. Everything builds in a few seconds.

## Files

| Path | What it is |
|---|---|
| `main/` | Text of the main repository: `src/*.c`, `include/*.h`, `README` |
| `tally/` | Text of the library pinned as the submodule `lib/tally` |
| `build_fixture.py` | Builds both Git repositories with fixed names, dates and content |
| `commits.json` | The commit IDs the builder must produce |
| `compile_db.py` | Writes one `compile_commands.json` at the root, for configuration `base` or `trace` |
| `expected.json` | The frozen answer key |
| `oracle.py` | Regenerates the key's compiler-visible columns from clang or GCC |
| `check_key.py` | Checks the key's hand-written columns against the source text, without a compiler |
| `evaluate.py` | Scores a candidate rows file against the key |

The tests are in `tests/test_source_graph_fixture.py`.

## How to use it

```sh
python3 tests/fixtures/source-graph/build_fixture.py /tmp/fx          # Git repositories; prints commit IDs
python3 tests/fixtures/source-graph/compile_db.py /tmp/fx --config trace
python3 tests/fixtures/source-graph/oracle.py /tmp/fx --backend clang \
    --check tests/fixtures/source-graph/expected.json --config trace
python3 tests/fixtures/source-graph/evaluate.py rows.json --config trace
```

`build_fixture.py DEST --no-git` writes the same files without Git, for hosts that have a
compiler but no Git. The compile database names `build/*.o` outputs; create `build/` first
if you run the commands as they are.

## Planted cases

Each key row has a `case`. Misses are reported under it.

| Case | Where |
|---|---|
| `plain` | Direct reads, writes and `++` on a named global |
| `assign-add` | `x = x + 1`: one `rmw` row with op `compound`, not a read and a write |
| `same-field-name` | `errors` in both `g_link.stats` and `g_store.stats` |
| `pointer-parameter` | `struct link_stats *st` parameter, one instance (`type`) |
| `pointer-local` | `struct store_stats *s = &g_store.stats` (`alias`) |
| `pointer-global` | `static struct pool_stats *g_pool_sp = &g_pool.stats` (`global-alias`) |
| `pointer-member` | `slot->stats->used`, a struct member pointer (`type`) |
| `helper-address` | `bump(&g_store.stats.retries)` and `(*c)++` inside it (`escape`, then `join`) |
| `getter` | `conf_get()` returns `&g_conf`; `conf_get()->stats.reloads++` (`join`) |
| `dump-x-macro`, `dump` | `fx_dump` prints JSON; keys are field names from the `LINK_COUNTERS` list |
| `ifdef` | `traced` with `-DFX_TRACE`, `untraced` without; the field itself is under `#ifdef` |
| `callback` | Handlers reached only through the `handlers` function-pointer table |
| `stray-macro` | `LINK_DROP()` used once, in another module |
| `submodule-global`, `submodule-macro` | `g_tally` and `TALLY_MISS()` from the submodule, used in the main repository |

Also planted, outside the rows: a local `struct store_state g_store` that shadows the global,
the name in a comment and in a string, macro bodies that name counters (all in `decoys`), and
counters written but never read (`write_only`, among them `g_store.stats.retries`).

## The key

`rows` lists every access to the tracked globals (`globals`) after resolving pointers:

- `file`, `line`: the site; a macro site is at the macro's use;
- `function`: the enclosing function, or null for a file-scope initializer;
- `path`: the field path from the global, such as `g_pool.stats.used`;
- `expr`: the lvalue as written, such as `slot->stats->used`;
- `kind`: `read`, `write`, `rmw` (with `op` `inc`, `dec` or `compound`), `addr`, or `escape`
  (with `callee` and argument index `arg`);
- `method`: `direct`, `macro`, `alias`, `global-alias`, `type` or `join`;
- `guard`: the innermost syntactic guard, `{kind, text, line}`, or null. `#ifdef` is not a
  guard here: it is the row's `configs`. The text is the condition as written, without the
  outer parentheses, and `line` is the line of the statement that holds it:

  | Kind | Line | Text |
  |---|---|---|
  | `if` | the `if` | `C` from `if (C)` |
  | `else` | the `if` | `!(C)` |
  | `early-exit` | the last `if` before the row whose arm returns | `!(C)` |
  | `loop` | the `for` or `while` | the loop condition: `i < arg` from `for (i = 0; i < arg; i++)` |
  | `case` | the `case` or `default` label | `switch (S) case V` or `switch (S) default` |
  | `short-circuit` | the row's own line | the left operand alone: `arg > 0` from `arg > 0 && g_link.up` |

- `configs`: the configurations the row exists in.

`decoys` are sites that name a counter but are not accesses, each with a `cause`. A decoy
with a null `path` covers every path at its line. `labels` maps each dump key to its field,
with the line that prints it. `call_paths` gives the chain of calls from `main` to selected
sites, with `direct` or `indirect` edges and the line of each call.

## What the oracle checks

The oracle compiles each unit with its own arguments from `compile_commands.json` and lists
the accesses the compiler sees: file, line, function, kind, `expr`, callee and argument. It
keeps a row when the lvalue starts at a tracked global, checked by declaration, or goes
through a pointer. The test compares that set with the key's rows for the configuration.

- clang: from `-ast-dump=json`; gives the `rmw` operator and file-scope initializers.
- gcc: from `-fdump-tree-gimple-lineno`; GIMPLE turns `++`, `+= 1` and `x = x + 1` into the
  same load, add and store, so it checks `rmw` without the operator, and it has no
  file-scope initializers. It assumes one access per lvalue per line, which the fixture keeps.

A compiler cannot say which instance a pointer reaches, so `path` and `method` for pointer
rows, guards, labels and call paths are by hand. `check_key.py` checks those against the
source text: each path against the struct definitions, a pointer row's path against the type
its pointer points to, each method against how the pointer was set, each guard against the
statement on its line, each label against the printf argument for its key, and each call
line against the call on it. The tests also change each of these columns in a copy of the
key and expect the check to fail.

## Evaluator

The candidate is `{"rows": [...]}` or a bare list, with optional `labels` and `call_paths`.
The key file itself is a valid candidate and gets full marks. Rows match on file, line and
path. The score gives:

- precision and recall overall and per kind;
- function, guard and method accuracy over matched rows. The guard line is not scored;
- false `direct` claims, misses by case and false positives by cause;
- precision and recall for labels, over (dump key, path) pairs, and for exact call paths.

Labels are a list as in the key, or a `{key: path}` object. Only the list form can name
configurations, so with `--config base` an object that maps `traced` is charged for it. See
the docstring in `evaluate.py`.
