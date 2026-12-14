# Which files changed?

Use `diff-impact` to compare two Git commits, inspect uncommitted work or
list files in a source-only copy. Use the mode in the result to decide
which list you have. The image does not infer affected functions, tests
or dependencies.

## Try the transferred image

Bring the Linux image, [receiver check](../../scripts/qualify_diff.py),
[examples](../../examples/diff-impact/) and this guide with their relative
paths. Compare the local image ID with the trusted delivery record.
[Make](../../Makefile) builds on `spt-python-runtime`. [Compose](../../docker-compose.yml)
and the Dockerfile default use `spt-base`. Qualify the image you actually use.
Compose shares an artifact mount. Override it with a fresh directory
outside the source for each run, or use the direct commands below.

Use Linux, Bash, Python 3.11 and Git as an ordinary user. Choose rootless
Podman or a local Docker daemon with standard host IDs. Start in the
delivery directory. Set `image` to your verified local tag.

```bash
set -euo pipefail
engine=podman  # or docker
image=localhost/spt-diff-impact:trial
"$engine" image inspect --format '{{.Id}}' "$image"
work=$(mktemp -d)
echo "$work"
python3.11 scripts/qualify_diff.py --engine "$engine" --output "$work/checks" "$image"
cat "$work/checks/commits/results/diff-impact/raw/impact.json"
```

The check creates a local history. Expect `added folder/new.txt`,
`changed file.txt` and `removed.txt` between commits. The unchanged file
must be absent. The script also verifies clean results, two local changes,
inventory mode and two rejected comparisons. All runs use the default
entrypoint, read-only input, a separate output and no network.

## Compare or inspect a project

Stay in the same shell. Try the sample first. For your own work, select a
**private disposable copy** of the complete trusted worktree and its `.git`
directory. The `:Z` mount may relabel the copy on SELinux. A linked checkout
may point to Git metadata outside the mount. Use a self-contained copy.
Keep the tree stable during the job and use a new output directory each
time. See [Linux file access](linux-container-access.md) for UID checks.

```bash
repo="$work/checks/sample project"
identity=(--userns=keep-id:uid=1001,gid=1001)
if [[ "$engine" == docker ]]; then identity=(--user "$(id -u):$(id -g)"); fi
run=("$engine" run --rm --pull=never --network=none --read-only
     "${identity[@]}" --cap-drop=ALL --security-opt=no-new-privileges
     --tmpfs /tmp:rw,nosuid,nodev,noexec -v "$repo:/workspace:ro,Z")

out=$(mktemp -d "$work/compare.XXXXXXXX")
"${run[@]}" -e "JOB_ID=compare-${out##*/}" --env-file examples/diff-impact/accepted.env \
  -v "$out:/artifacts:rw,Z" "$image"
cat "$out/job-report.json" "$out/results/diff-impact/raw/impact.json"
```

[accepted.env](../../examples/diff-impact/accepted.env) compares `HEAD~1`
with `HEAD`. For a reproducible comparison, replace `--env-file …` with
`-e DIFF_BASE="$first_commit" -e DIFF_HEAD="$last_commit"` using full
commit IDs available locally. Read the resolved IDs from `impact.json`.

| Request | Result mode | Meaning |
|---|---|---|
| Set `DIFF_BASE`, optionally `DIFF_HEAD` (default `HEAD`) | `commits` | Paths changed between those two commits. Local edits are excluded. |
| Omit both in a Git worktree | `working-tree` | Staged, unstaged and individual untracked files. Git ignore rules apply to untracked files. |
| Omit both in a directory without Git history | `inventory` | Regular files in the copy, excluding symlinks. The count is the inventory size. |

The default `TARGET_REPO` is `/workspace` and `ARTIFACTS_DIR` is `/artifacts`.
On success require exit zero, the expected job ID, `status=success` and
the intended `mode`. Read `changed_files` from `results/diff-impact/raw/impact.json`.
It is sorted, relative to the root, and preserves spaces and Unicode.
Renames count as removal and addition. `changed-files.txt` has one path
per line. A clean Git comparison produces an empty list and the integer
`changed_file_count=0`. An empty source-only directory fails so that a
missing mount cannot look clean.

## Check a failure

```bash
bad=$(mktemp -d "$work/reject.XXXXXXXX")
if "${run[@]}" -e "JOB_ID=reject-${bad##*/}" --env-file examples/diff-impact/rejected.env \
    -v "$bad:/artifacts:rw,Z" "$image"; then
  echo "Unexpected success" >&2
  exit 1
fi
cat "$bad/job-report.json" "$bad/logs/diff-impact.log"
```

[rejected.env](../../examples/diff-impact/rejected.env) selects a missing
commit in the sample. Require a failure and no raw list. The command also
rejects a comparison without Git history, an explicit non-default head
without a base, broken or inaccessible Git metadata, nested repositories
in inventory mode, and paths that cannot be written as one UTF-8 line
(including CR or LF). Check the mount, ownership, log and available history.
Reuse of a prior job directory is refused before writing a new report.
A failed launch or missing fresh report never counts as a clean comparison.

Earlier images could return an inventory for a requested comparison,
split names at spaces or emit a text count for a clean worktree.
When changing versions, keep the previous tag, run the receiver check and
require the mode and numeric count before switching downstream jobs.
