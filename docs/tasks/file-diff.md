# Check which paths changed

Choose `source-diff` for a file-level comparison. Follow the file jobs
setup guide to prepare the verified Bash array `jobs`. For a development
checkout with the reporting environment active, the equivalent array is
`jobs=(python3.12 -I -B scripts/file_jobs.py)` from the checkout root.
Use Git in `/bin` or `/usr/bin` for comparisons and the sample. Loose
file inventory needs no Git. Neither task requires a container or graph.

## Compare two local commits

In the same Bash session, create a small private project with two commits,
then make an uncommitted edit. The edit should appear only in the second
report. Keep the printed path to reopen the results.

```bash
set -euo pipefail
umask 077
trial=$(mktemp -d)
echo "$trial"
repo="$trial/sample project"
sample_git() {
    env -i PATH=/bin:/usr/bin GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        GIT_ALLOW_PROTOCOL= git -c core.hooksPath=/dev/null -c user.name=Example \
        -c user.email=example@example.invalid "$@"
}
sample_git init -q "$repo"
printf 'first\n' > "$repo/release notes.txt"
sample_git -C "$repo" add -- "release notes.txt"
sample_git -C "$repo" commit -qm first
a=$(sample_git -C "$repo" rev-parse HEAD)
printf 'second\n' >> "$repo/release notes.txt"
sample_git -C "$repo" commit -qam second
b=$(sample_git -C "$repo" rev-parse HEAD)
printf 'draft\n' > "$repo/local only.txt"

JOB_ID=pair "${jobs[@]}" diff --input "$repo" --base "$a" --head "$b" --artifacts "$trial/pair"
JOB_ID=local "${jobs[@]}" diff --input "$repo" --artifacts "$trial/local"
for request in pair local; do
    cat "$trial/$request/job-report.json"
    cat "$trial/$request/results/diff-impact/raw/impact.json"
done
```

Check exit zero, `status` `ok`, and in `data` the `job.id`, `mode` and a numeric
`changed_file_count` on each job. The `commits` result should name
only `release notes.txt` and record both full commit IDs. The
`working-tree` result should name only `local only.txt`. The text
copy `changed-files.txt` has one UTF-8 path per line in the same order.
The JSON list preserves spaces and Unicode. Each rename can contribute
both its old and new paths.

## Pick the right input

| Input and options | Mode | What the list measures |
|---|---|---|
| Trusted worktree with `--base REF` and optional `--head REF` | `commits` | Paths changed between local commits. Head defaults to `HEAD`. Identical commits give a count of zero. |
| Trusted worktree, no revision options | `working-tree` | Staged and unstaged edits and individual untracked paths subject to Git ignore rules. A clean tree gives zero. |
| Source-only directory, no revision options | `inventory` | All regular files, excluding symlinks. No change history is implied. An empty directory fails. |

Use a stable, trusted, self-contained copy with all objects available
locally. Git still reads repository configuration. The command ignores
the calling shell's Git selection, system and global Git configuration
and replacement objects. To reproduce an earlier comparison, pass both
full commit IDs from `impact.json` and choose a fresh output directory
outside the input. Pass either ID to the
[source search](source-search.md) for a literal lookup at that revision. A path list alone
cannot establish which functions or tests are affected.

## Recognize a failed comparison

```bash
if JOB_ID=missing "${jobs[@]}" diff --input "$repo" --base missing-revision --artifacts "$trial/missing"; then
    echo "Unexpected success" >&2
    exit 1
fi
cat "$trial/missing/job-report.json" "$trial/missing/logs/diff-impact.log"
test ! -e "$trial/missing/results/diff-impact/raw/changed-files.txt"
```

Expect a nonzero exit, the error `JOB_FAILED` in the job report, `status` `failure` and an error
in the tool result, and no count or raw list. Check local history, file permissions and path
encoding. Paths containing a line break cannot fit the text format.
Select a fresh destination before retrying. A missing job report or a
report from an earlier run cannot prove a clean tree. This job replaces
the retired `run-diff-impact` image. See `MIGRATING-1.0.md` in the source checkout.
