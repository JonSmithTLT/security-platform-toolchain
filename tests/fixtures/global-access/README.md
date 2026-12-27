# Recorded exports for the join of functions and globals

`tests/test_reader_global_access.py` and `tests/test_reader_pointer_access.py` read these records. They come from `export-verbose` of the reader image with
Ghidra 12.2, and `record.py` keeps the part of them that `global_access.py` and `pointer_access.py` in `commands/ghidra_reader` read.

| File | Program |
|---|---|
| `cases.jsonl` | `gcc -g -O0 -no-pie cases.c` |
| `cases-no-types.jsonl` | the same program after `strip --strip-debug` |
| `big_endian.jsonl` | `clang --target=mips-linux-gnu -O1 -g -fno-inline -ffreestanding -nostdlib -static -mno-abicalls -fuse-ld=lld big_endian.c` |
| `compiled-gcc.jsonl` | `gcc -g -O2 -fno-inline -fno-builtin -fno-tree-loop-distribute-patterns -ffreestanding -nostdlib -static -fcf-protection=none -no-pie compiled.c` |
| `compiled-stripped.jsonl` | the same program after `strip -s`, with `*` for `record.py` |
| `compiled-clang.jsonl` | `clang -g -O2 -fno-inline -fno-builtin -fno-vectorize -ffreestanding -nostdlib -static compiled.c` |
| `compiled-thumb.jsonl` | the same with `--target=armv7m-none-eabi -fuse-ld=lld -Wl,--entry=_start` |
| `behind.jsonl` | `gcc -g -O2 -fno-inline -fno-ipa-cp -fno-ipa-sra -fno-optimize-sibling-calls behind.c`, with `station,fixed,known,spare` and `types` for `record.py` |
| `behind-stripped.jsonl` | the same program after `strip`, with `*` for `record.py` |
| `saved.jsonl` | `gcc -g -O2 -fno-inline -fno-ipa-cp -fno-ipa-sra -fno-ipa-ra -fno-optimize-sibling-calls saved.c`, with `settings,state,made` and `types` for `record.py` |
| `saved-stripped.jsonl` | the same program after `strip`, with `*` for `record.py` |
| `traps.jsonl` | `gcc -g -O2 -ffreestanding -nostdlib -no-pie -fno-pic -Wl,-e,start,--unresolved-symbols=ignore-all traps.c`, with `*` and `types` for `record.py` |
| `traps-32.jsonl` | the same with `-m32` and after `strip`, with `*` for `record.py` |

`compiled.c` has what an optimizing compiler does with an index, a copy and a loop. `cases.c` has one function for each way to reach a field of a global, and `behind.c` for each way to a field of allocated memory. `saved.c` fills memory whose address it saves in a global. `writes.c` has functions that only read a field in a loop, and some that write it; `writes.s` is what one compiler made of it. `.github/ci/qualify-reader-globals.sh` reads their exports, and no test in Python does. `traps.c` has the uses that are easy to get wrong. Every name and value in it is invented.
