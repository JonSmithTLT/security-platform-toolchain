# Count how a C component writes struct fields

The source census reads one component of your own C project and prints **counts
only**. It answers the questions that decide how a field-access index should be
built for that code:

- Does the compile database load, and does `gcc -E` work for each unit with its own flags?
- How are struct fields written: directly on a file-scope struct, through a pointer
  to a whole struct, through a pointer passed in, or by a macro?
- How many struct types that are written through pointers have one, several or no
  file-scope instance?
- How dense is conditional compilation, and how much of the code is in submodules?
- How much of the raw source a plain tree-sitter parse cannot read, if tree-sitter is installed.
- Do string literals that equal field names sit next to reads of those fields, as in a dump or JSON serializer?

The output holds no identifiers, paths, strings or code, so it can leave the site.

## What it does and does not do

- It reads the sources, `.gitmodules` and the compile database.
- For each C unit it runs the unit's own compiler command with `-E`, output to a pipe.
  First it reads any `@file` response file into the command. Then it removes `-c`,
  `-o`, `--output`, every `-M` dependency flag and their long GCC forms,
  `-save-temps`, `-fdump-*` and similar flags, so the compiler writes no file. It
  also removes `-P`, `-C` and `-dM`, which change what `-E` prints. It never compiles or links.
  It sets `LC_ALL=C` for the compiler, so failures are classed from English messages.
- It writes nothing into the tree, uses no network and needs nothing beyond Python.
- It is one file, [`scripts/source_census.py`](../../scripts/source_census.py),
  standard library only, Python 3.10 or later. Copy that file alone to the site.
- C++ units are counted and skipped.

## Run it

Make a compile database first. With CMake, configure with
`-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`. One merged `compile_commands.json` at the
repository root is fine: the `--component` filter picks the units.

Run it where the build runs, so the compiler finds the same headers and generated files.
From the repository root:

```bash
python3 source_census.py --root . --component src/net --output census.json
```

- `--compile-commands FILE` if the database is not at `ROOT/compile_commands.json`.
- `--component DIR` (repeat for several) keeps units whose source is under `DIR`.
  Without it every unit in the database is counted.
- `--compiler CMD` replaces each entry's compiler. `{directory}` in it becomes the
  unit's directory.
- `--jobs N` (default up to 4) and `--timeout SECONDS` per unit (default 120).
- `--config FILE` takes the same settings as JSON, plus `exclude` and `submodules`:

```json
{"component": ["src/net"], "exclude": ["src/net/tests/*"], "submodules": ["third_party/stack"],
 "compiler": "gcc", "jobs": 4, "timeout": 120}
```

`exclude` patterns match paths relative to the root. `submodules` adds to the paths in `.gitmodules`.

In a build image with Python 3.10 or later, mount the project at its own path, so
the paths in the compile database stay valid, and run the image's Python:

```bash
docker run --rm --network=none --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" \
    -v "$HOME/source_census.py:/tmp/source_census.py:ro" --entrypoint python3.11 "$image" \
    /tmp/source_census.py --root . --component src/net > census.json
```

The [Rocky 8 image](native-ci.md) has `python3.11`; use the name your image has.
If the image has no such Python, start a container from it that mounts the project
at the same path, and run the census on the host with only the compiler in the
container: `--compiler 'docker exec -w {directory} NAME gcc'`. Leave out `-i`: the
compiler needs no input.

A run on a component of about 100,000 lines takes seconds. Progress lines on
standard error give counts only; `--quiet` turns them off.

## What to send back

Send `census.json` as it is. Read it first: it is short, and every value is a
number, `true`, `false`, `null` or one of the tool's own words.

Before printing, the tool checks its own result. Every key must be one it knows,
and every value a number or one of its fixed words. So every word in the output is
one of the tool's own, and no identifier, path or string from the project can appear.
If the check fails, it prints nothing, writes no file and exits with
`census: self_check_failed`. Any other error, a bad argument included, prints only
a code, such as `census: bad_config`, and exits 2.

## What the counts mean

All counts are for the units in scope, in the configuration the compile database builds.
A site in a header is counted once, however many units include it.

| Section | Meaning |
|---|---|
| `compile_database` | Whether it loaded (`problem` says why not), entries, distinct units, units in scope, and entries set aside: duplicate, outside the root, excluded, C++ or other languages. |
| `preprocess` | Units tried, passed and failed, by class: `missing_header`, `error_directive`, `unknown_option`, `compiler_not_found`, `directory_missing`, `source_missing`, `response_file` (an `@file` that cannot be read), `empty_output` (exit 0 but no line markers on the pipe), `timeout`, `other`. Also the compiler version as numbers, the size of the output, and `analysis_failed`, units the reader could not follow. |
| `structs` | Struct and union types defined in the project, and file-scope struct variables: static, arrays, unions, and pointers to structs. `types_with_file_scope_instance` counts types that have at least one instance. A type is known by where it is defined: a header type is one type in every unit that includes it, and a tag defined in two `.c` files is two types. |
| `field_writes` | Sites that assign, compound-assign, increment or decrement a field, by form (below). `total` and `by_operation` count these forms only. `via_macro` counts sites whose source line does not show both the field name and the operator. `field_address_passed` counts `f(&global.field)` calls. |
| `pointer_struct_types` | For the struct types written through pointers: how many have one, several or no file-scope instance, and how many sites each group has. |
| `labels` | Statements or initializer rows where a string literal equals a field name read in the same statement (`string_equals_field_read`), names it as a JSON key `"name":` (`json_label_field_read`), or names it as `name=` or `name:` in a format (`format_label_field_read`), or equals the field in an `offsetof` (`string_with_offsetof`). Escapes such as `\"` are undone first. Each statement counts under one kind per field. `fields_labelled` counts distinct fields. |
| `conditionals` | `#if`, `#ifdef`, `#ifndef` and `#elif` lines per thousand lines, files with any, include guards (not counted as conditionals), directives between braces, the deepest nesting and the share of code lines inside a conditional. Braces are counted from the source text. Each `#else` or `#elif` arm starts from the depth at its `#if`, and braces inside an `#if` that tests `__cplusplus` are ignored. |
| `submodules` | Submodules declared, and their share of units, files and lines. |
| `raw_parse` | With tree-sitter importable: files parsed raw (no preprocessing, no macro table), files and lines inside ERROR regions, and how many write sites fall in an ERROR region or outside any function a raw parse sees. Otherwise `skipped` with a reason. |
| `wall_seconds` | `total` elapsed time; `compiler_summed`, compiler time added up over units, which exceeds `total` when units run in parallel; `analysis`, reading time; `raw_parse`. |

Forms of a field write:

- `direct`: the chain starts at a file-scope struct variable and uses only `.` and
  indexes, as in `g.rx.drop++` or `g.pools[i].used--`. `indexed` counts those with an index.
- `pointer`: the written struct is reached through a pointer, as in `s->drop++`,
  `(*s).drop = 0`, `p[i].drop++` or `ctx->stats->drop++`. `from_*` says where the
  last pointer comes from: a parameter, a local, a file-scope pointer, a struct
  member, a function call, or a cast. `type_unknown` counts sites whose pointer
  type the reader could not tell.
- `local_struct`: a local or parameter struct held by value, including a local that
  shadows a global's name.
- `unresolved`: the root of the chain is not declared in the unit.

`scalar_pointer_param_writes` is counted apart and is not in `total`. It counts
writes through a scalar pointer parameter, `*c += n`, `(*c)++` or `*len = 0`. A
helper that updates a field whose address the caller passed has this form, but so
does every output parameter, so it is an upper bound. `read_modify_write` leaves
out plain stores. `in_field_address_callee` counts those in a function whose name
appears in some `f(&global.field)` call. Names are matched across units, and a call
through a pointer or a local copy of the address is not seen, so this is approximate.

Instances: a file-scope variable of the type counts once, an array counts its
length (two if the length is not a number), and a member of the type inside
another struct counts too. Only variables defined in the units in scope count,
so an instance defined in another component shows as `no_instance`.

## When it does not work

- `compile_database.problem` is `not_found`: give `--compile-commands`. The census
  still counts conditionals in the files under the root and runs the raw parse.
- Many `missing_header` failures: run the census after a build, in the same place,
  so generated headers exist. Or point `--compiler` at the build image.
- `compiler_not_found`: the compiler in the database is not on this machine. Use `--compiler`.
- `response_file`: an `@file` in a command is missing, for example because it is
  made during the build. Run the census after a build.
- `empty_output`: the compiler passed but printed no line markers, so nothing could
  be tied to a source file. A flag the census does not know may have sent the output elsewhere.
- `status` is `partial` when the database did not load, a unit failed or a unit
  could not be read. A run that checked nothing has `preprocess.ok` equal to 0.

## Limits

- The reader follows C declarations and expressions in preprocessed text. It is
  not a compiler: casts through `typeof`, function-pointer returns and K&R
  definitions can leave a pointer type unknown or a site unseen.
- Counts are for the configuration in the database. Code in `#if` arms that are
  off is not counted as sites, only as conditional lines.
- `via_macro` compares with the source line at the expansion. A macro call split
  over several lines counts as a macro.
- The flags it removes are a fixed list of GCC and Clang flags. A flag outside the
  list that makes the compiler write a file, such as one passed through `-Xclang`,
  is not removed. Run it on a copy of the tree if the commands use unusual flags.
- C only.

## Check it

`python -m pytest -q tests/test_source_census.py` builds small synthetic trees
and checks the counts against a hand-written key. Every count is checked except
timings, output size and the compiler version. The raw-parse counts are checked
with a stand-in parser. The tests also check that:

- the tree is unchanged after a run, including output and dependency flags inside a response file;
- every failure class is reported;
- a tag defined differently in two files is two types;
- no project word reaches the output, and a planted leak prints nothing.

The `gcc` cases are skipped where `gcc` is missing.
