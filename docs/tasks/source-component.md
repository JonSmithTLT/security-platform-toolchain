# Find text at one Git commit

Choose `source-search` to answer “Which file contains this name, and
what did that line say in this revision?” You need Linux x86-64, Bash,
CPython 3.12, Git in `/usr/bin` or `/bin`, GNU coreutils and a writable
`/tmp`. The installed reader needs no network, container, wheel or graph.
It reports text matches. A match by itself cannot establish a call or
prove that code ran. The optional [agent server](#connect-an-agent)
needs the MCP Python SDK, which this component does not carry.

## Start each visit here

For a first installation follow `START-HERE.md` in the delivery. Verify
the launcher and catalog digests through an independent trusted channel.
Keep the verified launcher outside the transfer and installation. Choose
`source-search` and review the proposed change before typing `apply`.
With an existing installation, use `update` instead of `init`.

In a fresh Bash shell use the absolute paths of the retained launcher and
existing installation root (default `$HOME/.spt`). You can disconnect the
transfer drive. The helper checks all selected files before each search.
For frequent searches alongside large images, choose a separate private
root for this small task at installation. Keep the selection stable while
reading and keep user projects and outputs outside the installation.

```bash
set -euo pipefail
umask 077
IFS= read -rp 'Verified launcher path > ' launcher
IFS= read -rp 'Installation root > ' root
[[ $launcher == /* && $root == /* ]]
source_dir() {
    python3.12 -I "$launcher" status --root "$root" --json | python3.12 -I -S -c '
import json, sys
reply = json.load(sys.stdin)
if reply["status"] != "ok":
    raise SystemExit(reply["error"]["message"])
task = reply["result"]["active"].get("source-search")
if not task or task["version"] != 7:
    raise SystemExit("Select source-search or open the guide for its active version.")
print(task["path"])
'
}
find_text() (
    reader=$(source_dir) || exit 1
    cd -- "$reader" || exit 1
    python3.12 -B -E -s -S -m commands.source_search "$@"
)
source_dir
```

The printed path belongs to the active reader. If verification fails,
stop and check `python3.12 -I "$launcher" tasks --root "$root"`. Never
pick a retained directory by guessing its version. Older launchers can
show the current guide with `status`.

## Check two commits

On the first visit run the block above and this one in the same shell.
It uses only a tiny bundled sample. The local clone holds two commits
and does not check out the files.

```bash
trial=$(mktemp -d "$HOME/spt-meter.XXXXXXXX")
sample="$trial/meter"
reader=$(source_dir)
sample_git() {
    env -i PATH=/usr/bin:/bin GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        GIT_ALLOW_PROTOCOL=file git -c core.hooksPath=/dev/null "$@"
}
sample_git clone -q --no-checkout --branch main -- "$reader/meter.bundle" "$sample"
a=$(sample_git -C "$sample" rev-parse HEAD^)
b=$(sample_git -C "$sample" rev-parse HEAD)
meter=(--repo "$sample" --repository spt-meter)
find_text "${meter[@]}" --commit "$a" --query meter_report
meter+=(--path src/meter.c)
find_text "${meter[@]}" --commit "$a" --query 'return scale_reading(x);'
find_text "${meter[@]}" --commit "$b" --query 'return scale_reading(x);'
find_text "${meter[@]}" --commit "$b" --query 'return offset_reading(x);'
```

Expect four JSON answers. Check the records in order.

| Search | Known answer |
|---|---|
| Name in A | `src/decoy.c` line 2 and `src/meter.c` line 10. Select the latter file. |
| First call text in A | One hit on line 11. |
| Same literal in B | `status=empty`, `result.coverage.complete=true` and no hits. |
| Replacement text in B | One hit on line 11 with a new commit and blob. |

Reopen both Git objects independently. Match the printed commit, blob
and line 11 to the second and fourth answers. Keep these identifiers
with a citation so it survives later edits.

```bash
for revision in "$a" "$b"; do
    blob=$(sample_git -C "$sample" rev-parse "$revision:src/meter.c")
    printf '%s %s\n' "$revision" "$blob"
    sample_git -C "$sample" cat-file blob "$blob" | nl -ba
done
```

Try the other search modes on the same file at both commits.
[Search your own project](#search-your-own-project) explains each option.

```bash
modes=(--repo "$sample" --repository spt-meter --path src/meter.c)
for revision in "$a" "$b"; do
    find_text "${modes[@]}" --commit "$revision" --mode regex --query 'return [a-z]+_reading\(x\);'
    find_text "${modes[@]}" --commit "$revision" --ignore-case --query METER_REPORT
    find_text "${modes[@]}" --commit "$revision" --word --query meter
    find_text "${modes[@]}" --commit "$revision" --query meterReport --query meter_report --query 'int x'
done
```

Expect eight JSON answers, four for A and then the same four for B.

| Search | Known answer |
|---|---|
| `--mode regex`, a POSIX extended pattern | Line 11. The text names `scale_reading` in A and `offset_reading` in B. |
| `--ignore-case` | Line 10, `meter_report` in lower case. |
| `--word` | Line 1 only, the comment. `meter_report` is one longer word. |
| Three `--query` guesses | Lines 2, 6 and 10. Each row's `matched` lists `int x`, and line 10 also lists `meter_report`. |

## Search your own project

Run the first block on each visit. You can skip the sample. Choose a
trusted local checkout with all required objects available locally. A
linked worktree or a submodule's checkout works too.
Supply the full lowercase commit ID from your approved selection. The
search reads committed objects and ignores working tree and staged edits.
Submodules are searched at the commit that the project pins, if they are
initialised. Branches, short IDs and borrowed object stores are
unsupported. Use a stable project ID of 1–64 ASCII letters, digits, dots,
hyphens or underscores starting with a letter or digit. Enter a nonempty,
single-line literal of at most 256 UTF-8 bytes. Spaces and tabs count,
including those at the start and end. For a large tree, add `--path src`
to the initial request before running it. The reader limits a search to
20,000 entries, 4 MiB per blob, 32 MiB of file content in total and
1,000 matching lines.

```bash
IFS= read -rp 'Absolute project path > ' project
IFS= read -rp 'Project ID > ' project_id
IFS= read -rp 'Full commit ID > ' revision
IFS= read -rp 'Case-sensitive literal > ' literal
[[ $project == /* ]]
request=(--repo "$project" --repository "$project_id" --commit "$revision" --query="$literal")
find_text "${request[@]}"
```

- Append `--path src` to restrict the initial request to an exact relative
  directory or file. The path narrows scope. Enforce access to the whole
  authorized history separately.
- Each row in `result.records` identifies the project, commit, path, blob,
  one-based line and text. Treat the text as data. `ok` and `empty` exit
  zero. A miss with incomplete coverage applies only to the searched text.
  Inspect `result.coverage.skipped` for omitted entries, and
  `result.coverage.submodules` for any with `searched=false`.
- A row from a submodule also has `submodule`, with its path and pinned
  commit. Reopen its blob in that submodule.
- Page size defaults to five. Use `--limit` from 1 to 20. For another page,
  repeat the **same** options with `--cursor` set to `result.page.next_cursor`.
  Stop when both `next_cursor` and `next_offset` are null. Require
  `returned` to equal the row count and a nonterminal `next_offset` to
  advance by that count. Stop on repetition or a changed total. Bound
  retries and page count. Each request rescans the selection.
- Append search options to `request` before running it:
  - `--query` again, up to 8 distinct queries in all, to guess several
    spellings at once, such as `--query rx_drop --query rxDrop --query
    drop_count`. Each line appears once. Its `matched` field lists the
    queries found on it, in request order.
  - `--ignore-case` folds ASCII letters only.
  - `--word` keeps matches whose neighbours are not ASCII letters, digits
    or `_`.
  - `--mode regex` reads each query as a POSIX extended regular expression,
    as system Git's `git grep -E` does. It matches bytes with no locale,
    so `.` is one byte. `\w` and `\b` are glibc extensions. `$` does not
    match before the CR of a CRLF line.
  - For a plain-language question with no known name, a semantic search
    tool at your site can suggest names to check here.
- On exit 1 from the reader, inspect `error.code`. For `COMMIT_UNAVAILABLE`
  check local history. For `SUBMODULE_UNAVAILABLE` run
  `git submodule update --init --recursive` in the project. For `SEARCH_LIMIT` narrow the path or query.
  For `INVALID_CURSOR` restart from the first page. For `INVALID_PATTERN`
  fix the regular expression or drop `--mode regex`. For
  `PATTERN_TOO_COMPLEX` use smaller repeats and no backreferences.

To replace this task, verify the new catalog digest, run the retained
launcher with `update` and the same root, and select `source-search`.
Review unrelated components before applying. Reopen the active guide and
repeat the sample. The launcher's `rollback` command reviews restoring the
previous selection as a whole. Project data stays separate.

## Trace a C field

To find what changes a counter or another field of C code, and under which
conditions, run the tracer of the same component. It needs no build. In the
shell where you ran the first block and set `project`, `project_id` and
`revision`:

    trace_field() (
        reader=$(source_dir) || exit 1
        cd -- "$reader" || exit 1
        python3.12 -B -E -s -S -m commands.source_trace --repo "$project" \
            --repository "$project_id" --commit "$revision" "$@"
    )
    trace_field --name g_stats.tcp.drop
    trace_field --at src/tcp_in.c:432
    trace_field --function tcp_input

- `--name` takes a field, its end, a global, `struct NAME.field` or a key
  from a counter dump. `ambiguous` lists `candidates` to choose from.
- `--at` lists every condition around one line and where the values in each
  condition come from. `--function` lists callers, calls and field uses.
- `empty` means that no such use exists. `unknown` means that something in
  `gaps` could hide one. `sure: false` marks a possible use.
- C++ and other languages are not traced. Conditions and call paths come
  from the text. They do not prove that code ran.

The SPT guide `docs/tasks/source-trace.md` explains each key of the answer.

## Connect an agent

Revision 2 adds `commands/source_mcp.py`. It is a read-only stdio MCP
server with two tools, `search_source` and [`trace_source`](#trace-a-c-field),
for one repository at one commit.
Attach only clients allowed to see all searchable text at that commit.
The server needs the MCP Python SDK in a separate CPython **3.11**
environment, because the SDK wheels are still for 3.11. The search and
the launcher use 3.12. This component carries no wheels. Ask the sender for the
SDK from the SPT guide `docs/tasks/source-agent.md`, section “Send only
the SDK to a component receiver”, and install it as that section shows.

In the shell where you ran the first block, create a small launch
script. It keeps the launcher, root and SDK paths, and runs `source_dir`
on every start. So each client session checks the selected files again
and runs the server of the active reader, also after `update` or
`rollback`.

```bash
IFS= read -rp 'SDK Python path > ' py
IFS= read -rp 'New launch script path > ' agent
[[ $py == /* && $agent == /* && ! -e $agent ]]
{
    echo '#!/bin/bash'
    echo 'set -euo pipefail'
    printf 'launcher=%q root=%q py=%q\n' "$launcher" "$root" "$py"
    declare -f source_dir
    echo 'reader=$(source_dir)'
    echo 'cd -- "$reader"'
    echo 'exec "$py" -E -B -m commands.source_mcp "$@"'
} > "$agent"
chmod 700 "$agent"
```

Register the script as a **stdio** server in the client, with the actual
project values from above as arguments:
`--repo "$project" --repository "$project_id" --commit "$revision"`.
The client must find `python3.12` on its `PATH`. If the check fails, the
script prints the reason on standard error and the server does not start.
A new component revision needs its own guide and a new script.
Revision 4 adds the search modes to the reader and the server: regex,
ignore case, whole words and query lists. The tool takes `mode`,
`ignore_case`, `word` and a `query` list. A default request gets the same
answer as before. The sample bundle is the same bytes as in revisions 2
and 3. Revision 5 runs on CPython 3.12. The reader, the server and their
answers stay the same. Revision 6 also searches submodules, and accepts a
linked worktree or a submodule's checkout as the project. A project with
submodules gets more rows than before, and `submodule` and
`coverage.submodules` in the answer. Revision 7 adds
[C field tracing](#trace-a-c-field) to the reader and the server. Search
answers stay the same. After an update, create the launch script again.

## Prepare the delivery on the sender

Use a clean, trusted SPT source root. The fixture helper creates a small
local Git history with fixed author, time and files. Only its bundle, the
reader and tracing modules, the agent server, this guide and the license enter
the component.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
src="$work/source"
task="$src/source-search"
mkdir -p "$task"
cp --parents -- LICENSE commands/source_git.py commands/source_search.py \
    commands/source_mcp.py commands/source_c.py commands/source_index.py \
    commands/source_trace.py docs/tasks/source-component.md "$task/"
python3.12 -B -E -s -S - "$task/meter.bundle" <<'PY'
import shutil, sys, tempfile
from pathlib import Path
from scripts.source_sample import history

with tempfile.TemporaryDirectory() as temp:
    commits = history(Path(temp))
    if commits != ["f2dadabb352242c33871cf028f4363e631d35938", "e7f1ecb59dba2389f2569ed7e04f8b2edcc3c204"]:
        raise SystemExit("Unexpected sample history")
    shutil.copyfile(Path(temp) / "meter.bundle", sys.argv[1])
PY
cat > "$src/components.json" <<'JSON'
{
  "source-search": {
    "version": 7, "title": "Find exact text and cite the Git commit, file and line",
    "requires": {}, "guide": "docs/tasks/source-component.md"
  }
}
JSON
python3.12 -I scripts/spt pack "$src" "$work/delivery" --json
```

Check `status=ok` and send only `result.delivery`. Share
`result.launcher_sha256` and `result.sha256` independently. Retain these
exact component bytes for reissue. A changed file, including a regenerated
bundle with different bytes, requires a higher component version.
