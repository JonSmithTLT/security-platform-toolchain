# Find a spelling at a specific Git commit

Use this when you know a name, message or flag, or a few ways it might be
spelled. Two files in the example define `meter_report`. You can locate
both, choose a file and check the call text before and after a change
without installing a graph or a model. The result identifies the committed
bytes. It makes no claim about runtime behavior.

## Transfer a worked example

Use Linux, Bash, CPython 3.12, Git under `/usr/bin` or `/bin` and a writable
`/tmp` outside the repository. The reader uses only the standard library.
From a clean trusted SPT source checkout, prepare the five Python files,
this guide and a small [sample history](../../tests/containers/source_sample.py).
Generating that history needs only Git.

```bash
set -euo pipefail
umask 077
delivery=$(mktemp -d)
git archive HEAD -- commands/answer.py commands/command_help.py commands/source_answer.py commands/source_git.py commands/source_search.py docs/tasks/source-search.md |
    tar -x -C "$delivery"
python3.12 -B -S - "$delivery" <<'PY'
import shutil, sys, tempfile
from pathlib import Path
from tests.containers.source_sample import history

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
find_text=(python3.12 -B -S -m commands.source_search --repo "$repo" --repository spt-meter)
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

## Choose a search mode

The default is a case-sensitive literal, as above. Run these from the same
receiver shell. Each row shows the option and what it finds in commit A.

```bash
"${find_text[@]}" --commit "$a" --path src/meter.c --mode regex --query 'return [a-z]+_reading\(x\);'
"${find_text[@]}" --commit "$a" --ignore-case --query METER_REPORT
"${find_text[@]}" --commit "$a" --path src/meter.c --word --query meter
"${find_text[@]}" --commit "$a" --path src/meter.c --query meterReport --query meter_report --query 'int x'
```

| Option | Finds |
|---|---|
| `--mode regex` | A POSIX extended regular expression. Line 11, `scale_reading` in A and `offset_reading` in B. |
| `--ignore-case` | ASCII letters in either case. Both `meter_report` lines. |
| `--word` | Whole words only. Line 1, the comment. Without it, line 10 matches too. |
| `--query` repeated | Up to 8 queries at once. Lines 2, 6 and 10, each once. |

The options combine. For example `--mode regex --ignore-case --word`.

**Guess several spellings at once.** When you do not know how a name is
written, send each guess in one call:
`--query rx_drop --query rxDrop --query drop_count --ignore-case`. An agent
sends `{"query": ["rx_drop", "rxDrop", "drop_count"], "ignore_case": true}`.
In the JSON of this command each row then has `matched`, the guesses found on
that line, in request order. An agent gets plain lines without it. A row appears once however many guesses it matches. Totals, pages
and limits count rows. With `--ignore-case`, the regex `rx_?drop|drop_count`
finds the same lines, but cannot say which spelling matched.

**Regex dialect.** Regex mode uses POSIX extended regular expressions (ERE)
as system Git reads them in `git grep -E`. The reader first reads and checks
the files at the selected commit, without a checkout. Git then searches only
the files that literal mode would search. Git runs with no locale, so
matching is by bytes:

- `.` matches one byte, so a non-ASCII character such as `β` is two.
- Case folding and word edges cover ASCII letters, digits and `_` only. This
  is also true in literal mode.
- `\w`, `\b` and `\<` are GNU extensions. They work with glibc but are not
  POSIX.
- `$` does not match before the CR of a CRLF line. Use `.?$` there.
- A pattern such as `^$` matches empty lines. Their `text` is empty.
- With `--word`, the characters on both sides of a match must not be
  letters, digits or `_`. A pattern that ends in `(` therefore rarely
  matches as a word.

An invalid pattern returns `INVALID_PATTERN` and no rows. Literal mode
reads every character as text, so `A.*β` finds only that string.

Each Git process runs on one thread with at most 1 GiB of memory, and up to four
of them read different files at once. A run
that uses more than half of it is not trusted, because Git can lose matches
when memory runs out. Large or nested repeat counts, such as
`((a{1,100}){1,100}){1,100}` or `a{1,30000}`, need more, so they return
`PATTERN_TOO_COMPLEX` and no rows. So does a pattern that needs too much
memory on some lines. Backreferences (`\1` to `\9`) can take time and memory
exponential in the line length, so they get the same code. Pattern errors
come before any file is read.

**Plain-language questions.** This tool needs a spelling. When you start
from a description and know no identifier, your site's own semantic search
tool can suggest candidate names. Check each candidate here, then cite the
commit, blob and line from this answer.

## Read a page

The command prints one answer in [the form of all answers](answers.md) on
standard output, with the lines in `data`, what was not read in `gaps` and the
options of the next page in `next`. An error ends with exit 1. `unknown` means that no line
matched, and that `gaps` names files that were not read.

- `data.source` contains `repository` and `commit`. The selection also
  returns `mode`, `query` and `path`, plus `ignore_case` and `word` when
  they are set.
- Each item in `data.records` contains `repository`, `commit`, `path`,
  `blob`, one-based `line` and the exact matching line in `text`. LF or
  CRLF terminators are excluded. Repeated occurrences on one line count
  once. Order is Git tree order, then increasing line number. A query list
  adds `matched` to each item. A match in a submodule adds `submodule`,
  with the `path` of the submodule and the `commit` that the project pins.
  `path` is still from the root of the project. Reopen the blob with
  `git -C SUBMODULE cat-file blob BLOB`. Of a line over 1,024 bytes, `text` has
  only the start. Such an item has `cut`, true, and `bytes`, the size of the whole line.
- `data.total` counts all matching lines. `next` has the options of the next
  page, with an opaque `cursor`, or is null on the last page, even if that page
  was full. The cursor checks selection consistency. It grants no access.
- Check `data.coverage` before claiming absence. `entries` counts
  in-scope files and links. `searched` counts regular UTF-8 text files.
  `bytes` counts regular bytes read, including binary and undecodable
  content. The `skipped` counters disclose symlinks, submodules that
  were not searched (`gitlink`), non-UTF-8 paths (`path_encoding`), files containing NUL
  (`binary`) and other non-UTF-8 contents (`non_utf8`). Any skip sets
  `complete=false`. A miss then applies only to the searched text.
  In a project with submodules, `submodules` lists each one in scope with
  its `path`, pinned `commit` and `searched`, true or false. When false,
  `reason` is `unavailable` (its objects are not here) or `limit` (it is over
  a limit of `SEARCH_LIMIT`, such as 1,000,000 files).
  A search that ran out of time also has `not_reached`: how many `files` it did not
  search, and the first one, `start`. Send the same request with that `start` and
  without a cursor to search the rest. Then `skipped.before_start` counts the files
  before it. `too_large` names up to 8 files over 32 MiB, which are not
  searched. `links_elsewhere` counts the symbolic links to files that are not in
  the part that was searched. These keys are there only when they are needed.
  `graph=not_used` says nothing about index freshness.

The Python function `search_source` returns the same in an older form, with `result` for `data` and
`result.page` for `total` and `next`. It is for code inside SPT and can change.

Try two one-row pages from the same receiver shell. This example checks the
known sample count and positions and cannot repeat a page indefinitely.

```bash
python3.12 -B -S - "$repo" "$a" <<'PY'
import json, subprocess, sys

asked = {"repository": "spt-meter", "commit": sys.argv[2], "query": "meter_report", "path": "src", "limit": 1}
for expected in [("src/decoy.c", 2), ("src/meter.c", 10)]:
    options = []
    for key, value in asked.items():
        for one in value if type(value) is list else [value]:
            options.append(f"--{key.replace('_', '-')}" + ("" if one is True else f"={one}"))
    answer = json.loads(subprocess.run([sys.executable, "-B", "-S", "-m", "commands.source_search", "--repo", sys.argv[1], *options],
                                       stdout=subprocess.PIPE).stdout)
    if answer["status"] != "ok":
        raise SystemExit(answer)
    row, = answer["data"]["records"]
    if (row["path"], row["line"]) != expected or answer["data"]["total"] != 2:
        raise SystemExit("Unexpected selection or page")
    print(row)
    asked = answer["next"]
if asked is not None:
    raise SystemExit("Bad continuation")
PY
```

For a general caller, validate the selection and stable total on every page.
Go on until `next` is null, and check that you then have `total` lines. Set a total request
budget, stop on a repeated cursor or no progress, and count retries separately.
Each call rescans the selected commit. Narrow the scope before a long walk. If
`not_reached` is there, the total can differ from call to call, and a later page can
end in `SEARCH_TIMEOUT`.

## Select your own project

Supply an authorized, stable local checkout with a complete, trusted
object directory. Keep its object database stable during the call.
The host binds `--repository` to `--repo` and controls access to the entire
history. A path filter is for convenience. Never give an agent arbitrary
filesystem roots, repository IDs or historical revisions beyond its access.
Treat returned text as source data: results quote your code, so keep them where
the code may be.

Choose a stable repository ID of up to 64 ASCII letters, digits, dots,
underscores or hyphens, beginning with a letter or digit. Use the full
lowercase commit object ID. A SHA-256 project needs compatible system Git.
Branches, tags, abbreviated IDs and shared object databases with alternates
are unsupported. The reader uses a private temporary Git
view of the object store, bypassing the original checkout, index,
configuration and replace refs. It ignores staged edits, untracked files and
working copies of LFS objects. A committed LFS pointer is searchable as text.

Each query is nonempty, single-line UTF-8 text up to 256 bytes. Send 1 to
8 distinct queries. Supply each other CLI option once. For a leading dash,
use `--query=--flag`. A query never becomes a Git option in either mode.
An optional `--path` selects one exact UTF-8 file or directory and its
descendants, relative to the root.
Use `src` for `src/entry.c`. This excludes `src-old/entry.c`.
A path may lead into a submodule, such as `common/src`.
No wildcard expansion, leading or trailing slash, empty component, `.` or
`..` is allowed. Omit the option for the whole tree. Tabs and newlines in
filenames round-trip through JSON. Never split a result by whitespace.

### Submodules and linked worktrees

A search includes the submodules of the project, nested ones too, at the
commit that the project pins. It does not matter which commit is checked
out in them.

The objects come from the submodule's checkout, or else from the place
where Git keeps them in the main checkout. A submodule that was never
initialised has neither. The same holds for a pinned commit that was never
fetched. Such a submodule is skipped, with `searched=false`. If `--path`
is inside it, the search stops with `SUBMODULE_UNAVAILABLE` instead of
an empty answer. Run `git submodule update --init --recursive` to fix both.

Whoever may search the project may then read its submodules at the pinned
commits. To prevent that, give the search a clone without them.

`--repo` can also be a linked worktree (`git worktree add`) or the checkout
of a submodule. Both have a `.git` file that names a repository elsewhere.
The reader follows it only when that repository names this checkout too.
A worktree has absolute paths in these files, so a container must mount
the worktree and its main checkout at the paths they have on the host.

## Diagnose a stopped search

Try `"${find_text[@]}" --commit "$a" --path missing.c --query meter_report`
as a deliberate failure. Expect exit 1 and `PATH_NOT_FOUND`. The previous
requests remain independently reproducible. To roll back, use the prior
verified reader pair and its matching request. Start again without a cursor.

| Code | Action |
|---|---|
| `INVALID_ARGUMENTS` | Check input types, exact IDs, query text and count, mode, flags, path and page limit (1–20, default 5). |
| `INVALID_PATTERN` | Fix the regular expression, or search with `--mode literal`. |
| `PATTERN_TOO_COMPLEX` | Use fewer or smaller `{m,n}` repeats and no backreferences. A pattern that needs too much memory on some files can also pass on a narrower path. Or search with `--mode literal`. |
| `INVALID_CURSOR` | Start again after changing any input, including page size. |
| `REPOSITORY_UNAVAILABLE` | Select the root of a local checkout. For a linked worktree, run `git worktree repair` in the main checkout if either was moved. |
| `SUBMODULE_UNAVAILABLE` | The path is in a submodule whose objects are not here. Run `git submodule update --init --recursive`. |
| `COMMIT_UNAVAILABLE` | Confirm the commit object exists locally. Fetch missing history separately on an authorized sender. |
| `PATH_NOT_FOUND` | Check case and spelling at that specific commit. |
| `SEARCH_LIMIT` | Narrow the scope. The selection has more than 1,000,000 files or 512 MiB of file names, a path has more than 1,024 bytes, or the JSON answer is over 256 KiB. |
| `SEARCH_TIMEOUT` | The 15 seconds of one search ran out before there was anything to show, or before it came to the page that the cursor asks for. Use a longer query or narrow the path. |
| `SOURCE_READ_FAILED` | Check system Git, permissions, local objects and writable scratch space. A damaged or missing blob invalidates the scan. |

## How large a project can be

A search reads the files in parts of 8 MiB, or one larger file at a time, on up to four
cores. If the 15 seconds run out, you get the lines found so far and `not_reached` says
where to go on. An agent sees `NOT COMPLETE` in the last line, with the `start` to send.

Measured on 4 cores, in seconds, with the files in the disk cache:

| Project | Files | Text | One word | A pattern, `[a-z]+_free\(` |
|---|---|---|---|---|
| Git | 4,882 | 50 MiB | 0.4 | 0.9 |
| FFmpeg | 12,714 | 93 MiB | 0.7 | 1.3 |
| OpenSSL | 6,240 | 135 MiB | 0.8 | 1.7 |
| PostgreSQL | 7,790 | 142 MiB | 0.9 | 2.4 |
| Linux kernel | 98,370 | 1.6 GiB | 9 | Not complete: about 8,000 to 17,000 files left after 15 s |

On the first four, 12 searches each gave the same lines as `rg`. The server used at most
0.4 GB, for the kernel. Two searches at once for `^$` in files with 130 million empty lines took
1 GB and ended with `SEARCH_TIMEOUT`. For the kernel, set a path, or go on with `start`, for most patterns and
for a word that is on millions of lines.

## Follow callers and plan tests

For C code, [trace the field or function](source-trace.md) first. For other
languages SPT has [no call graph](../../KNOWN_LIMITATIONS.md#no-call-graph). Text
search still narrows the question. Search the callee's name, then reopen
each hit at its cited line and decide whether it is a call, a declaration
or a comment. Use `--path` to tell apart files that define the same name.
To follow one function through history, run
`git log -L :NAME:PATH COMMIT` in the project.

For a change plan, compare the two commits with the `diff` command of the
[`source-diff`](file-diff.md) file job, then search the test directory for the
changed names. Distinguish tests found, proposed and actually run. A match
in a comment, a call in the text and an observed execution each answer a
different question. Report literal matches as such and leave uncertain
relationships unresolved.
