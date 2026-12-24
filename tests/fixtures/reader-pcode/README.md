# Samples for the p-code reader

Replies of `get_function_pcode` (`granularity=basic`), recorded from GhidraMCP 7.1.0 in the pinned
reader image. `tests/test_reader_pcode.py` reads them with `commands/ghidra_reader/pcode.py`. All
programs are small, made for tests, and hold only invented names and values. They are C programs for
x86-64 Linux with debug information, built with GCC 8.5, or 16.2 for `libvault.so`.

| File | What it is |
|---|---|
| `gs-o0.txt`, `gs-o2.txt` | `tests/fixtures/global-struct`, built with `-O0` and `-O2` |
| `vf-o2.txt` | A second program with nested structs, timers and links in one global, `-O2` |
| `px-o2.txt`, `px-o0.txt` | The shared library `px_lib.c`. Ghidra places it at 0x100000. `px-o0.txt` has only `px_late` |
| `tb-o2.txt` | Two functions of `libvault.so` from `tests/fixtures/trace-bench`, `-O2` |
| `px_lib.c` | Source of the shared library |
| `px_tune.json` | One reply as it was sent |
| `fields.json` | What the scores need besides p-code, see below |

## Text format

A `.txt` file keeps the parts of a reply that the reader uses, with one line for each operation:

```
function NAME ADDRESS REGISTERS
block START STOP
SITE [OUTPUT = ]OPERATION INPUT...
```

`REGISTERS` is how many argument registers the function's parameters use, from the signature that
Ghidra shows. In these programs each parameter uses one. A value is `SPACE:OFFSET:SIZE`, all as in the
reply. `t` after the size means `is_addrtied`, and `gN` means `merge_group` N. Left out are the operation
codes and the flags that repeat the space. Compiler start-up functions and the empty callbacks of the
first fixture are left out too.

## fields.json

- `fields`: for each field, `at` is its first offset in the global, its size, the step to the next one
  and their number. `levels` lists the structs around it with their offsets.
- `key`: the answer key of the second program, written by hand before the program was built. The
  key of the first one is `tests/fixtures/global-struct/access_key.json`.
- `cases`: what other routes of the bridge returned for each program: the functions that use a type
  (`users`) or a field (`candidates`), and the direct references to a field (`direct`). `globals` has
  the addresses of the globals. `memory` has the memory of the program, rounded to 64 KiB.
