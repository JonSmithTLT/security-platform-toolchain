# run-text

A command of the [scanners image](../README.md). Writes every text in the source code of a project to
two files: messages, help texts, names in quotes, docstrings and the text of pages. Another program can
then check the wording, and lead each finding back to its file and line.

It builds nothing and runs nothing of the project. It judges no text.

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `TARGET_REPO` | `/workspace` | The folder to read |
| `ARTIFACTS_DIR` | `/artifacts` | Output directory |

## Outputs

```text
$ARTIFACTS_DIR/
├── text.txt              # only the texts, each with an empty line after it
├── text.json             # each text with its place, its use and its lines in text.txt
├── job-report.json
├── logs/text.log
└── results/text/
    └── not-scanned.jsonl # what could not be read, if there is anything
```

One item of `text.json`:

```json
{"file": "parcel.c", "line": 5, "end_line": 6, "language": "c", "kind": "string", "used_in": "log_error",
 "text": "Parcel %d is late, ask the depot", "txt_line": 26, "txt_end_line": 26, "words": []}
```

- To find the source of line 26 in `text.txt`, take the item whose `txt_line` to `txt_end_line` has it.
  A text with line breaks has several lines.
- A value inside a text is `{}`. An escape such as `\n` is what it means.
- `text.json` has the [form of every SPT answer](../../../docs/tasks/answers.md), and
  [its schema](../../../schemas/answers/spt.collected-text.1.json) names every field.
- Strings can hold passwords, so only the user who starts the image can read the two files.

## Which files it reads

- All files of the folder that Git doesn't ignore, tracked and new ones. `files.git_ignored` counts the
  files and folders that it ignores. Without a `.git`, it reads all files.
- A link is not followed. A source file of more than 20 MB is not read, and is a gap.
- The language goes by the ending of the name. A file without one goes by its first line, such as
  `#!/bin/bash`. `files.unknown` counts the files in other languages.
- Files are UTF-8. A byte that is not is read as Windows-1252, and `files.not_utf8` counts
  such files. UTF-16 is not read, and is a gap.
- No setting in the project's `.git/config` is used, except `core.ignoreCase`. So a copied project can't
  start a program here.

`left_out` counts what is no text for a reader: comments, names in `#include` and `import`, and
empty strings.

## Exit codes

| Code | `status` in the job report | Meaning |
|---|---|---|
| `0` | `ok` | Both files are written. |
| `30` | `partial` | Both files are written, but [something could not be read](../README.md#what-a-scan-could-not-read). |
| `20` | `error` | No files. `error.message` says why. |

It never gives 10: a text is no finding.
