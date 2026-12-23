# Reader fixtures

Small C programs with known answers, for testing tools that read struct fields, enums and other types from an
analysed program. All names and values are invented. Nothing here runs Ghidra.

The [global-struct fixture](../global-struct-fixture/README.md) tests one very large global. These programs add the
cases it does not have.

## Programs

| Program | Source | What it tests |
|---|---|---|
| `vf` | `fields/` | Reads and writes of one global struct: directly, through a pointer to the struct or to a nested struct, through a pointer set at run time, stored in the struct or returned by a function. Also bitfields, loops, struct copies, a merged store and a helper that gets only a field's address. Traps use a second instance, or another type with fields at the same offsets. |
| `vt` | `aliases/` | Fields reached through a typedef, a typedef of a typedef, a pointer typedef, a union and types with no name. |
| `en` | `enums/en*` | Enums with negative, 8-bit and 64-bit members, two names for one value, flags, names that differ only in case, an enum named only by its typedef and one with no name. Two source files define a different `enum mode`. |
| `en-dup` | `enums/d*` | Two source files that define the same type name with other members, sizes, signs or kinds. |
| `en-sign` | `enums/s.c` | The same bits in signed and unsigned enums. |
| `en-switch` | `enums/w.c` | A `switch` over an enum. |
| `en-many` | `enums/mkmany.py` | One enum of 5,000 members and 3,000 enums of 10. |

## Build

```sh
python3 examples/reader-fixtures/build.py /path/to/new/dir   # CC and STRIP may be set
```

This needs GCC, `readelf` and `strip` on x86-64 Linux. Each program is built as `NAME-o0` (`-O0`) and `NAME-o2`
(`-O2`), with debug information. `vf`, `vt` and `en` also get two copies of the `-O2` program: `.sym` keeps only the
symbols and `.strip` keeps neither. Two builds with the same compiler give the same bytes in any directory.

## Answers

The three `key.json` files are written by hand from the source. The build checks the answers and stops if one is wrong:

| Answer | Checked against |
|---|---|
| Offset, size, bit position and owner of a field | Debug information, `offsetof`, `sizeof`, and the bits that an assignment to the bitfield sets |
| Which function reads or writes a field, directly or through a pointer | GCC's GIMPLE dump. A missing row and an extra row both stop the build. |
| Names for a value, values of a member, name, size and members of a type | Debug information |
| Enum members that a function uses | The names in the function's source. A missing name and an extra name both stop the build. |

`answers.json` in the build directory holds the keys, the position of every field in them, every enum with its source
files, and the sha256, functions and globals of each program.

In the field keys:

- `accesses` lists every read and write of `global`. `rmw` is one statement that reads and writes the field. `[*]`
  stands for any element, and its position is that of the first one. A copy of a struct has one row, for one chosen
  field in it.
- `pattern` says how the function reaches the field. The build checks only whether it is direct.
- `queries_without_access` lists fields that no function names. A copy of a whole struct can still touch them.
- `pointers` names what holds the address of `global` at run time.
- The `rules` say how to score cases with more than one fair reading.

In the enum key, a value is listed for every enum that can hold it at the enum's own width. `0xfffffffb` and `-5` both
name `ERR_IO`, a 4-byte member with the value -5. A `uses` row lists every member that the function names in its source,
not the other members with the same number. Not every function has a row.

## Limits

- There is no scorer here.
- Members of an anonymous struct or union (`struct { union { int a; }; }`) are not in the programs.
- `-O2` code can differ between compilers. The keys describe the source.
- The programs were built with GCC 8.5, 11, 15 and 16.
