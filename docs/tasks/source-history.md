# Find the commit that changed a line

**Bottom line:** give the tool `source_history` a line, a commit or a text. It names the commit, its author and
date, the lines before and after, and the tags that have it.

An agent uses it on the [always-running server](mcp-servers.md) or in a [pinned session](source-agent.md), next to
`search_source` and [`trace_source`](source-trace.md). A program asks [`/v1/source_history`](source-agent.md#ask-from-a-program).
On a command line, run it from the SPT checkout:

```bash
repo=/path/to/project
commit=$(git -C "$repo" rev-parse HEAD)
python3 -B -E -s -m commands.source_history --repo "$repo" --commit "$commit" --at src/parse.c:42
```

It reads the checkout and changes nothing in it. No setting of the repository can make it start a program.

## Ask one of three questions

| Question | Argument | Answer |
|---|---|---|
| Which commit last changed this line? | `at`, such as `src/parse.c:42` | That commit. One that only changed white space is passed over |
| What did this commit change? | `change`, 7 digits of its ID or more. `path` for one file of it | The commit |
| When did this text come or go? | `text`, and `path` so that it is quick | The commits that added or removed it, the newest first. `limit` at a time (default 5), and `next` for more |

The history is read back from the commit that is checked out. The always-running server reads it back from the files as they are
now, so a line has the number that it has in your editor, or from `commit`. On the command line, edits that are
not committed are not read. A submodule has a history of its own: ask in
its repository.

## Read the answer

The answer has [the form of all answers](answers.md). Each of the `changes` has:

| Key | Meaning |
|---|---|
| `commit`, `author`, `date`, `title`, `message` | The commit. `date` is when the author made the change |
| `files`, `hunks` | What it changed, against its first parent: for each place the line numbers before and after, and the lines `removed` and `added`. With `text`, only the places that have it, and `match` is the first line with it. `hunks_without_text` counts the others |
| `tags` | The tags that have this commit, the oldest first |
| `copies` | Other commits with the same author, date and title, such as a fix for an older release, with their own `tags`. `same_lines` says whether they change exactly the same lines. It is not there if that was too much to compare. With `at` and `change` only |
| `earlier` | With `at`: the `commit` and `at` to ask with next, for the code that this change replaced there |

- **A tag that is not listed does not have this commit**, if the checkout has that tag and `gaps` says nothing about tags or
  a shallow checkout. It can still have the same change, written by hand or with
  another title. To know whether a release has a crash, [replay it there](find-fix.md).
- A long list ends early, and the key with `_total` beside it has its full size. The whole commit is `git show`.
- With `text` and `path`, a commit that moved the file is listed too. `files` then has its `old_path`: ask with that for what
  was before.
- With `text`, a merge is listed if it has the text in a file more or less often than each of its parents. One that only takes the version
  of one side is not. `has_text` beside `changes` says whether a file has the text now.
- `MOVES_NOT_KNOWN` in `gaps` means that there was too little time to look for all files that moved. One that a commit moved and changed can then be shown as a new file.
- `HISTORY_CUT` in `gaps` means a shallow checkout. The commit named for an old line can then be wrong.
- `TAGS_NOT_KNOWN` means that not all tags could be read, or the time ran out before. Ask for that commit with `change`.

One call has 15 seconds. On FFmpeg, with 120,000 commits and 400 tags, a line took 3 seconds. A text without the `path` of a
file can take longer than that. The answer then has what was found so far, and `HISTORY_NOT_READ_TO_THE_END` in `gaps`. If
nothing was found in that time, it is the error `HISTORY_TIMEOUT`.
