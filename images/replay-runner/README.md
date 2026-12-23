# replay-runner

Replays fuzzing **crash inputs** and **PoC files** against a target binary to
confirm reproducibility and collect crash metadata.

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `REPLAY_TARGET` | *(required)* | Path to the target binary |
| `CRASH_DIR` | `/workspace/crashes` | Directory of crash/PoC inputs |
| `REPLAY_TIMEOUT` | `30` | Per-replay timeout in seconds |
| `REPLAY_USE_VALGRIND` | `0` | Set to `1` to run under Valgrind |
| `ARTIFACTS_DIR` | `/artifacts` | Output directory |

## Outputs

```
$ARTIFACTS_DIR/
├── job-report.json          # status=failure if any crash reproduced
├── logs/                    # (captured by entrypoint)
└── results/replay-runner/
    ├── raw/replay-results.json   # per-crash JSON records
    ├── normalized/replay-result.json  # the same with status and crash key
    └── evidence/                 # copies of reproduced crash inputs
```

`status` is `still_repro` or `fixed`. `fixed` means that the input did not
crash this time. It is no proof that the bug is fixed. `crash_key` helps to
see whether two crashes may be the same bug, and `reports` lists all errors
of the run: see
[Compare two crashes](../../docs/tasks/crash-key.md). This image takes no
earlier result, so `comparison` is always `no_baseline`. It has no symbolizer
for clang: the key of a clang build then holds only for that build.

## Tips

* Build your target with AddressSanitizer (`-fsanitize=address`) for richer
  crash output.
* Mount the AFL++ `crashes/` directory from a previous fuzzing run as
  `CRASH_DIR`.
