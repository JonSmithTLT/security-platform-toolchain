# Find a spelling at a specific Git commit

Use this when you know a name, message or flag. Two files in the example
define `meter_report`. You can locate both, choose a file and check the
call text before and after a change without installing a graph or a model.
The result identifies the committed bytes. It makes no claim about runtime
behavior.

## Transfer a worked example

Use Linux, Bash, CPython 3.11, Git under `/usr/bin` or `/bin` and a writable
`/tmp` outside the repository. The reader uses only the standard library.
From a clean trusted SPT source checkout, prepare the two Python files,
this guide and a small [sample history](../../scripts/qualify_gitnexus.py).
Generating that history needs no GitNexus installation.

```bash
set -euo pipefail
umask 077
delivery=$(mktemp -d)
git archive HEAD -- commands/source_git.py commands/source_search.py docs/tasks/source-search.md |
    tar -x -C "$delivery"
python3.11 -B -S - "$delivery" <<'PY'
import shutil, sys, tempfile
from pathlib import Path
from scripts.qualify_gitnexus import history

with tempfile.TemporaryDirectory() as scratch:
    history(Path(scratch))
    shutil.copyfile(Path(scratch) / "meter.bundle", Path(sys.argv[1]) / "meter.bundle")
PY
(cd "$delivery" && sha256sum commands/*.py docs/tasks/source-search.md meter.bundle > SHA256SUMS &&
    sha256sum SHA256SUMS)
echo "$delivery"
```

Transfer that directory into a fresh private folder. Verify the digest of
`SHA256SUMS` by an independent trusted channel. On the receiver, start in
that folder. The sample clone below is disposable. Run the reader from the
trusted delivery root, outside the project being searched.

```bash
set -euo pipefail
umask 077
sha256sum --check SHA256SUMS
work=$(mktemp -d)
repo="$work/meter"
git clone --quiet --branch main "$PWD/meter.bundle" "$repo"
a=$(git -C "$repo" rev-parse HEAD^)
b=$(git -C "$repo" rev-parse HEAD)
find_text=(python3.11 -B -S -m commands.source_search --repo "$repo" --repository spt-meter)
"${find_text[@]}" --commit "$a" --query meter_report
"${find_text[@]}" --commit "$a" --path src/meter.c --query 'return scale_reading(x);'
"${find_text[@]}" --commit "$b" --path src/meter.c --query 'return scale_reading(x);'
"${find_text[@]}" --commit "$b" --path src/meter.c --query 'return offset_reading(x);'
```

Expect these four answers in order. Exit zero includes a valid literal miss.

| Question | Expected result |
|---|---|
| Where is the name in A? | Two matches, `src/decoy.c` line 2 and `src/meter.c` line 10. |
| Does the selected file contain the first call text in A? | One hit at line 11. |
| Does the same text occur in that file in B? | `status=empty` with complete coverage and zero hits. |
| Where is the second call text in B? | One hit at line 11, with a different blob and commit. |

Read the evidence independently. Compare the first blob ID with the second
row of the first response.

```bash
for revision in "$a" "$b"; do
    blob=$(git -C "$repo" rev-parse "$revision:src/meter.c")
    echo "$revision $blob"
    git -C "$repo" cat-file blob "$blob" | nl -ba
done
```

## Read a page

The Python function and CLI use the same object. The CLI prints a single
JSON envelope on stdout. Parse it once. A successful `ok` or `empty` answer
has `error=null`. An error has `result=null` and `error.code` and
`error.message`, with exit 1 from the CLI.

- `result.source` contains `repository` and `commit`. The selection also
  returns `mode=literal`, `query` and `path`.
- Each item in `result.records` contains `repository`, `commit`, `path`,
  `blob`, one-based `line` and the exact matching line in `text`. LF or
  CRLF terminators are excluded. Repeated occurrences on one line count
  once. Order is Git tree order, then increasing line number.
- `result.page` separates the requested `offset` and `limit` from
  `returned` and `total`. Pass the opaque `next_cursor` with the identical
  request. Both `next_cursor` and `next_offset` are null on the last page,
  even if the last page was full. The cursor checks selection consistency.
  It grants no access.
- Check `result.coverage` before claiming absence. `entries` counts
  in-scope files and links. `searched` counts regular UTF-8 text files.
  `bytes` counts regular bytes read, including binary and undecodable
  content. The `skipped` counters disclose symlinks, submodules
  (`gitlink`), non-UTF-8 paths (`path_encoding`), files containing NUL
  (`binary`) and other non-UTF-8 contents (`non_utf8`). Any skip sets
  `complete=false`. A miss then applies only to the searched text.
  `graph=not_used` says nothing about index freshness.

Try two one-row pages from the same receiver shell. This example checks the
known sample count and positions and cannot repeat a page indefinitely.

```bash
python3.11 -B -S - "$repo" "$a" <<'PY'
import sys
from commands.source_search import search_source

cursor = None
for start, expected in enumerate([("src/decoy.c", 2), ("src/meter.c", 10)]):
    reply = search_source(sys.argv[1], sys.argv[2], "meter_report",
                          repository="spt-meter", path="src", limit=1, cursor=cursor)
    if reply["status"] != "ok":
        raise SystemExit(reply)
    result = reply["result"]
    page = result["page"]
    row, = result["records"]
    if (not result["coverage"]["complete"] or (row["path"], row["line"]) != expected
            or (page["offset"], page["returned"], page["total"]) != (start, 1, 2)
            or page["next_offset"] != (1 if start == 0 else None)):
        raise SystemExit("Unexpected selection or page")
    cursor = page["next_cursor"]
    if (start == 0 and not cursor) or (start == 1 and cursor is not None):
        raise SystemExit("Bad continuation")
    print(row)
PY
```

For a general caller, validate the selection and stable total on every page.
Require `returned == len(records)` and `next_offset == offset + returned`
until exact coverage, then require both terminal nulls. Set a total request
budget, stop on a repeated cursor or no progress, and count retries separately.
Each call rescans the selected commit. Narrow the scope before a long walk.

## Select your own project

Supply an authorized, stable local checkout with a complete, trusted
`.git/objects` directory. Keep its object database stable during the call.
The host binds `--repository` to `--repo` and controls access to the entire
history. A path filter is for convenience. Never give an agent arbitrary
filesystem roots, repository IDs or historical revisions beyond its access.
Treat returned text as source data. Retain results only in approved storage.

Choose a stable repository ID of up to 64 ASCII letters, digits, dots,
underscores or hyphens, beginning with a letter or digit. Use the full
lowercase commit object ID. A SHA-256 project needs compatible system Git.
Branches, tags, abbreviated IDs, linked worktrees and shared object databases
with alternates are unsupported. The reader uses a private temporary Git
view of the object store, bypassing the original checkout, index,
configuration and replace refs. It ignores staged edits, untracked files and
working copies of LFS objects. A committed LFS pointer is searchable as text.

Use a nonempty, single-line, case-sensitive UTF-8 literal up to 256 bytes.
Supply each CLI option once. For a leading dash, use `--query=--flag`.
An optional `--path` selects one exact UTF-8 file or directory and its
descendants, relative to the root.
Use `src` for `src/entry.c`. This excludes `src-old/entry.c`.
No wildcard expansion, leading or trailing slash, empty component, `.` or
`..` is allowed. Omit the option for the whole tree. Tabs and newlines in
filenames round-trip through JSON. Never split a result by whitespace.

## Diagnose a stopped search

Try `"${find_text[@]}" --commit "$a" --path missing.c --query meter_report`
as a deliberate failure. Expect exit 1 and `PATH_NOT_FOUND`. The previous
requests remain independently reproducible. To roll back, use the prior
verified reader pair and its matching request. Start again without a cursor.

| Code | Action |
|---|---|
| `INVALID_REQUEST` | Check input types, exact IDs, literal text, path and page limit (1–20, default 5). |
| `INVALID_CURSOR` | Start again after changing any input, including page size. |
| `REPOSITORY_UNAVAILABLE` | Select the root of a standalone local checkout. |
| `COMMIT_UNAVAILABLE` | Confirm the commit object exists locally. Fetch missing history separately on an authorized sender. |
| `PATH_NOT_FOUND` | Check case and spelling at that specific commit. |
| `SEARCH_LIMIT` | Narrow the scope. The limits are 20,000 entries, 4 MiB of Git tree listing, 1,024 bytes per path, 4 MiB per regular blob, 32 MiB of regular bytes, 1,000 matching lines, 1,024 bytes per matching line and a 256 KiB JSON answer. Exceeding a limit returns an error with no rows. |
| `SEARCH_TIMEOUT` | Narrow the path. Each local scan has a 15-second deadline. |
| `SOURCE_READ_FAILED` | Check system Git, permissions, local objects and writable scratch space. A damaged or missing blob invalidates the scan. |

## Follow callers and plan tests

Have a proposed caller and callee? The optional
[call check](source-calls.md) joins two file-qualified symbols to the
same Git commit and keeps literal test references available on a graph
miss. It has a separate transfer recipe in the SPT checkout.

Use the [GitNexus receiver](gitnexus-reuse.md) when you need graph evidence.
Verify the same repository, commit and saved generation before following
callers. Use `context` with an explicit `repo`, `name` and `file_path` to
resolve the decoy. Check the outgoing and incoming edge and reopen the Git
lines at both ends. An empty graph search cannot establish a literal miss.

For a change plan, request `impact` upstream. Check the installed tool's
schema and set `includeTests=true` if supported. Verify a known test and
search the test directory directly. An edge can stop at a
declaration and omit a test. Distinguish tests found, proposed and actually
run. A match in a comment, a static edge and an observed execution each
answer a different question. If the graph is missing or stale, report the
literal matches as such and leave uncertain relationships unresolved.
