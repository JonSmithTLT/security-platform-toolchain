# unit-sanitized

Rocky 8 Native fixture template built with GCC AddressSanitizer and
UndefinedBehaviorSanitizer (`-fsanitize=address,undefined`). UBSan reports
and continues, as in the `qa-native` libFuzzer build, so AddressSanitizer
still names a memory error after any UBSan `runtime error` line.
Use it for a regression fixture that must report memory errors when a saved
crash input is replayed, for example by `qa-native replay`. A plain
`unit-derived` build exits cleanly on reads past a buffer or after `free`, so
a replay would call those bugs fixed.

- Prints `spt-unit-sanitized:ok` and exits `0` by default.
- Prints `spt-unit-sanitized:fail` and exits `2` when invoked with `--fail`.
- With `--probe-asan`, reads one byte past a heap allocation, so
  AddressSanitizer reports `heap-buffer-overflow` and exits nonzero.

Run the binary with `ASAN_OPTIONS=detect_leaks=0`, because a host
can forbid the `ptrace` call that LeakSanitizer needs. The binary needs the `libasan` and `libubsan`
runtimes, which the Rocky 8 Native and `qa-native` images both include.
This template ships only in the Rocky 8 Native image, not the legacy
`harness-builder` image.
