# Recorded exports for the join of functions and globals

`tests/test_reader_global_access.py` reads these records. They come from `export-verbose` of the reader image with
Ghidra 12.2, and `record.py` keeps the part of them that `commands/ghidra_reader/global_access.py` reads.

| File | Program |
|---|---|
| `cases.jsonl` | `gcc -g -O0 -no-pie cases.c` |
| `cases-no-types.jsonl` | the same program after `strip --strip-debug` |
| `big_endian.jsonl` | `clang --target=mips-linux-gnu -O1 -g -fno-inline -ffreestanding -nostdlib -static -mno-abicalls -fuse-ld=lld big_endian.c` |

`cases.c` has one function for each way to reach a field. Every name and value in it is invented.
