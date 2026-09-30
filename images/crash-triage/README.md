# crash-triage

Turns sanitizer/crash evidence into normalized triage artifacts and a markdown
dossier.

First-class smoke path parses ASAN logs and emits:

- `normalized/crash-triage.json`
- `normalized/stacktrace.json`
- `normalized/crash-signature.json`
- `reports/triage.md`

Debugger support uses `gdb-multiarch` so the image can inspect crashes from
more than the native build architecture when the matching binary and symbols
are available.

The image also includes CASR (`casr-san`, `casr-gdb`, `casr-core`,
`casr-afl`, `casr-libfuzzer`, `casr-cluster`, and `casr-cli`) for crash
reporting, severity estimation, deduplication, and clustering. CASR GDB/core
workflows that use ptrace should be run with:

```bash
--cap-add=SYS_PTRACE --security-opt seccomp=unconfined
```

Interactive debugger sessions can use the `spt-gdb` selector:

```bash
GDB_UI=none spt-gdb <binary>
GDB_UI=gef spt-gdb <binary>
GDB_UI=pwndbg spt-gdb <binary>
```

`none` is the default so batch triage output does not depend on analyst UI
plugins. The wrapper disables debuginfod by default via an empty
`DEBUGINFOD_URLS`; set it explicitly if a connected debugging session should
fetch symbols.

`rr` is available for record/replay debugging, but useful recording generally
requires a privileged or relaxed container runtime, host CPU support for rr,
and compatible kernel perf settings. Treat it as an analyst workflow tool, not
as part of the default triage wrapper.
