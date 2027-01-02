# Set the limits for your project

**Bottom line:** one file in your project, `spt.toml`, holds how long jobs run,
and how much memory and how many cores they get. One command writes it with every setting and its
default. You change it once, and the jobs use it.

## Write the file

In the SPT checkout, with the folder of your project, which is the one that you
mount into the images:

```bash
python3.12 scripts/spt settings ~/MY_PROJECT
```

Open `spt.toml` there and remove the `#` in front of a setting to change it:

```toml
[fuzz]
timeout = "3d"
cores = "all"

[ghidra-export]
analysis-timeout = "30d"
heap-mb = 16000
```

Run the same command again to check the file. It names a misspelled setting and
otherwise lists what the file changes:

```text
  [fuzz] timeout = "3d"
  [fuzz] cores = "all"
  [ghidra-export] analysis-timeout = "30d"
  [ghidra-export] heap-mb = 16000
```

Then start jobs as before. A job says what it took from the file:

```text
Settings from /workspace/spt.toml: timeout 3d, cores all.
```

## What wins

1. An option on the command line, such as `--timeout 2h`.
2. `spt.toml`.
3. The default.

`--settings FILE` takes another file, and `--settings none` takes none. A job
does not start if the file has a mistake.

## Times

Write `90s`, `15m`, `12h`, `3d` or `1d12h`. A plain number is seconds. For
fuzzing and code analysis, 0 means no limit, and that is the default. A Ghidra
export has none either, unless you set one.

## What is in the file

[The file itself](../../examples/spt.toml) explains every setting.

| Part | Command | Where the job looks for `spt.toml` |
|---|---|---|
| `[fuzz]`, `[replay]`, `[triage-log]` | The commands of [qa-native](../images/qa-native.md) with these names | The folder at `/workspace` |
| `[protocol]` | `run` of [qa-protocol](../images/qa-protocol.md) | The folder at `/workspace`. With `qa_protocol_target.py`, the folder of `--workspace` |
| `[protocol-target]` | `qa_protocol_target.py run` | The folder of `--workspace` |
| `[fixtures]` | `fixtures --mode minimise` of qa-native | The folder at `/workspace` |
| `[protocol-replay]` | `qa_protocol_target.py replay` | Only the file of `--settings`. The replay command that a campaign prints names it |
| `[native]` | A preset and `analyze-source` of [native-rocky8](../images/native-rocky8.md) | The folder at `/workspace` |
| `[text]` | `run-text` of [spt-scanners](../images/scanners.md) | The folder at `/workspace` |
| `[folders]` | The same. It says which folders are tests, documents or pipeline files | The same |
| `[ghidra-export]` | `export-verbose` of the [Ghidra reader](../images/ghidra-reader.md) | Next to the program. For a program on a Ghidra Server, next to the export |

`qa_protocol_target.py` runs on your machine and needs Python 3.11 or later to
read the file.

Give `[replay]` the `max-allocation-mb` of `[fuzz]`, or a crash can come back
differently. If you change a limit of `[ghidra-export]` other than `timeout`,
`cores`, `heap-mb`, `retry-slow`, `no-sqlite` or the intervals, start a new export: `--resume` refuses one with other
limits for the analysis or for one function.

### Folders and words

```toml
[folders]
tests = ["tests", "**/testdata"]
product = ["tests/simulator"]

[text]
words = { "blacklist" = "blocklist" }
leave-out = ["tests"]
```

- `[folders]` says what your folders and files are: `tests`, `documents`, `pipeline` or `product`. The
  paths are as in [`.spt-scan-exclude`](../../images/scanners/README.md#leave-files-out-on-purpose).
- A path that two of them name belongs to the first of `product`, `tests`, `documents` and `pipeline`. So
  `tests/simulator` above is not a test.
- `leave-out` names parts of `[folders]`, not folders.

## What is not in the file

- **What a job works on**: the program, the folders and the arguments. They are
  always on the command line.
- **The scanners.** A project that is scanned could otherwise weaken its own scan without a word.
  They take these with `-e`:

  | Variable | Default | What it does |
  |---|---|---|
  | `IMAGE_SCAN_DB_WARN_DAYS` | 35 | Warn when the vulnerability database is older |
  | `IMAGE_SCAN_DB_MAX_AGE_DAYS` | 90 | Do not scan when it is older |
  | `SECRETS_MAX_ARCHIVE_DEPTH` | 4 | How many archives inside archives are opened |
  | `OSV_EXCLUDE` | none | Folders to skip, with commas between them |
  | `SCAN_EXCLUDE_FILE` | `.spt-scan-exclude` | The [list of what to leave out](../../images/scanners/README.md#leave-files-out-on-purpose). `none`: use no list |

  The text check is the only one that reads `[text]` and `[folders]`. It looks for no faults.

- **The always-running servers.** They serve all projects. Their
  [memory and ports](mcp-servers.md#give-a-server-more-memory-or-cores) are options of their setup.
- **`analyze` and `run-script`** of the Ghidra reader. They have
  [options](ghidra-local.md) only.

These limits are fixed: one hour without any answer while a program is copied from
a Ghidra Server, 60 seconds for a crashed program to finish its core dump, 5
minutes to replace a protocol target, and 10 minutes for a protocol target without
a container of its own to accept connections again.
