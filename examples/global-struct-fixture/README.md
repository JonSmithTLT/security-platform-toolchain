# Global-struct fixture, oracle and scorer

A synthetic C program with one very large global config struct, plus the ground truth needed to
score a tool that exports globals: their layout, their initial values and which functions read
or write each field. All names and values are invented.

Nothing here runs Ghidra. The scorer reads a candidate export in JSON Lines, so any exporter can
be scored once it writes that shape.

## Files

| File | What it is |
|---|---|
| `gen_fixture.py` | Writes `gs_config.h`, `gs_config_data.c` and `intent.json` (the intended value of every leaf). Standard library only; values come from SHA-256 of the field path. |
| `gs_access.c`, `gs_access.h`, `gs_main.c` | Hand-written functions that touch the globals in known ways. |
| `access_key.json` | Hand-written list of every field access in those functions. |
| `build.py` | Builds the binaries and writes `build.json`. |
| `oracle.py` | Derives `oracle-o0.json` and `oracle-o2.json` from a build and fails on any inconsistency. |
| `score.py` | Scores a candidate export against an oracle, or writes the oracle as a reference export. |

## What the program contains

- `g_cfg` (`.data`, 67,712 bytes, 6,922 leaves): nested structs, arrays of structs, bitfields in
  8-bit and 32-bit units, a union, char arrays, string pointers, function pointers, enums, floats,
  bools, padding, and fields past offset 0xFFFF. 24 sub-structs reuse 16 generated types.
- `g_mod` (`.bss`): a module state struct with no initializer.
- `gs_cmds` (`.rodata`): a const table of structs holding string and function pointers.
- Access functions, one per pattern, kept as separate functions at -O2 with
  `noinline, noclone, noipa`:
  - **direct**: the named global (read, write, read-modify-write, bitfields, union views, an
    array element, a field past 0xFFFF);
  - **param**: a pointer to the whole struct passed as a parameter;
  - **global_ptr**: a module-level pointer (`gs_active`) initialized to `&g_cfg`;
  - **getter**: a function that returns `&g_cfg`;
  - **field_addr**: a helper given the address of one field, and the caller that takes it;
  - **indexed**: loops over arrays of structs, in the struct and in the const table.

## Build

```sh
python3 examples/global-struct-fixture/build.py /path/to/new/dir   # CC and STRIP may be set
python3 examples/global-struct-fixture/oracle.py /path/to/new/dir   # needs readelf and objdump
```

`build.py` writes four x86-64 ELF executables, all non-PIE:

- `gsfix-o0` (`-O0`);
- `gsfix-o2` (`-O2`);
- `gsfix-o2.sym`, which is `strip --strip-debug` of `gsfix-o2`: symbols with their sizes, no
  DWARF. An exporter sees each global only as an address and a size, with no types;
- `gsfix-o2.strip`, which is `strip --strip-all` of `gsfix-o2`.

Every unit is compiled with
`-std=gnu11 -g -gdwarf-4 -gno-record-gcc-switches -fno-common -fno-pie -fdebug-prefix-map=$OUT=/gsfix`
and linked with `-no-pie`. Paths are relative and the build directory is mapped out of the debug
info, so two builds in different directories give the same bytes. `build.json` records the
compiler and linker versions, every command, and the sha256 of every source and binary.

The reference compiler is GCC 8.5 in the Rocky 8 native image. The tests also pass with GCC 11,
15 and 16. They have not been run with GCC 13 and binutils 2.42, which the CI runner has. Hashes
differ between compilers; the oracle is derived per build, never committed.

## Oracle

`oracle-<variant>.json` holds, per global: address, size, section, `bss`, type, `leaf_count`,
`bytes_sha256` (none for `.bss`), padding ranges, and the leaves. Each leaf has:

- `key`: `<global address>+0x<offset>/<length>`, plus `.<bit offset>.<bit width>` for a bitfield;
- `offset`, `size`, `bit_offset`, `bit_size`: a bitfield uses the smallest byte span that holds
  it, with the bit offset counted from the least significant bit of its first byte;
- `views`: one per source path at that position (`path`, `type`, `type_class`). Union members at
  the same position share a leaf;
- `array`: set when an array of scalars is kept as one leaf; arrays of structs are expanded;
- `value`, plus `target` for pointers (`function`, `string` or `object`) and `hex` for char arrays.

`accesses` lists the expected accesses: function, entry address, global, path, kind, method,
`indexed`, `bitfield`, and the keys of every leaf it covers (all elements for a `[*]` loop).

`expected_noise` lists addresses inside a fixture global that a function's machine code uses
without accessing that field. At -O2 a loop's end bound is the address just past the array, which
falls in the next field. With GCC 8.5, 15 and 16 there are two: a compare against `banner`, the
field after `channels`, in `gs_reset_levels`, and one against `sub_00.f02_s32`, after `rules`, in
`gs_rule_weight_sum`. An exporter that reports every address it sees may list these as reads. They
are found with `objdump` on each build, so the list follows the compiler, and is usually empty at
-O0.

`data_references` lists other globals whose initial value points into a fixture global: here
`gs_active`, which points at `g_cfg`.

Where each part comes from, and what checks it:

| Part | Source | Cross-check (the oracle stops on any mismatch) |
|---|---|---|
| Layout | DWARF, read from `readelf --debug-dump=info` | The compiler's own `offsetof`, `sizeof` and bitfield probes, compiled into an object and read back; DWARF address and size against the symbol table; identical in the -O0 and -O2 builds |
| Values | Bytes of the ELF section at each global | The generator's intended value for every leaf |
| Accesses | `access_key.json` | The accesses found in GCC's GIMPLE dump of the same sources, with pointers followed through parameters, returns, the module pointer and field addresses |
| Stripped copy | `gsfix-o2.strip` | Same allocated sections, addresses and bytes as `gsfix-o2`; no symbols or DWARF |
| Copy without DWARF | `gsfix-o2.sym` | Same allocated sections, addresses and bytes as `gsfix-o2`; each fixture global keeps its symbol address and size; no DWARF |
| Expected noise | `objdump -d` of each build | None: it is a list to read precision by, not a check |

Why `readelf`: pyelftools is locked only in optional requirement groups. It is not installed in
the CI test environment or the native build image, so the oracle could not import it where it
runs. `readelf` comes with the compiler. ELF sections and symbols are read with the standard
library.

Access kinds are source level: `read`, `write`, `rmw` (one statement reads and writes the field)
and `addr` (the address is taken). A bitfield assignment is a `write` in the source even though
the machine code reads and rewrites its storage unit; the scorer accepts either.

## Score an export

```sh
python3 examples/global-struct-fixture/score.py DIR/oracle-o2.json export.jsonl
python3 examples/global-struct-fixture/score.py DIR/oracle-o2.json --write-reference ref.jsonl
```

The expected export shape and the matching rules are at the top of `score.py`. In short:

- a `global` header per global, with `leaf_count`, `chunk_ids` and `bytes_sha256`;
- `global_fields` chunks with a `range` and `rows` (key, offset, length, bit offset and width,
  views with values);
- access rows, with `function`, `keys`, `kind` and `method`, inside chunks (`direct_accesses`),
  inside `function` records (`global_accesses`), or alone on a line.

Unknown records and fields are ignored. Fields are matched by position, not by name, and each
row's key must agree with the row's own position.

An access key earns exact credit only when it names the field itself: the same span, an element
of an array of scalars, or the storage unit of a bitfield (up to 8 bytes, holding only
bitfields). A key over a whole struct or several fields is coarse. Coarse matches are reported
apart (`coarse`, `value_with_coarse`), never in `value`, and any coarse key keeps an export from
a perfect score. Precision is judged per key, so a row that adds a wrong field to a right one is
a phantom. A `[*]` loop counts as found only when a row says `"indexed": true` or the function's
rows name at least two of its elements; one plain element is reported as `pinned`. A read or
addr row on expected noise is left out of precision.

The report gives:

- **layout**: leaves covered, path and type class accuracy over the covered leaves, rows that
  match no leaf, rows whose key disagrees with their position;
- **values**: correct values out of all leaves outside `.bss`, by type class, with examples;
  a pointer's target name, when given, must be right;
- **truncation**: header and row counts and the header length against the oracle, the chunk
  list, contiguous chunk ranges, any record marked as timed out or truncated, and any fixture
  function whose `global_accesses_status` is not `complete`;
- **accesses**: recall by kind and by method (plus `indexed`), precision by kind and by the
  candidate's own method, each exact and with coarse matches; the dark, pinned and phantom
  lists; rows on expected noise (left out of precision); and data references found.

`--write-reference` writes the oracle itself in the export shape. It scores 100% and is the
model for an exporter's output.

`--untyped` checks only the global headers, for an export of `gsfix-o2.sym`: each global's
address, its length equal to the symbol size, `"typed": false`, and its bytes. Fields, values
and accesses of an untyped export are not scored.

## Limits

- The access set is what the source does. At -O2 a compiler may move an access, for example a
  byte loop into a `memset` call, so a perfect machine-level exporter can still miss a row there.
  Score the -O0 build as well to tell exporter faults from optimizer effects.
- An access to one element of an array of scalars (`hooks[2]`, `names[3]`, `counters[2]`) is
  keyed on the whole array, so an export that names the wrong element still matches.
- Expected noise comes from a scan of the disassembly for addresses inside the globals. It is a
  list of what to excuse, not a binary-level access trace; there is no dynamic memory trace.
- Not in the program: block copies of a struct (and so no `cover` access kind), a function
  reached only through a function-pointer table, and an initializer the compiler turns into
  merged stores. The only data reference is `gs_active`. The [reader fixtures](../reader-fixtures/README.md)
  have struct copies, a merged store and helpers that take a nested struct.
- An untyped export (of `gsfix-o2.sym`) is scored on its headers only.
- No PIE or shared-library variant, no C++ or vtables, and no DWARF 5 build.
- x86-64 Linux with GCC only. CI's GCC 13 and binutils 2.42 have not been tried.
