# Check a transferred file set

Select `file-inventory` to answer one question after moving files.
Did every expected file arrive under the right name with identical
bytes? The sender runs `inventory` and the receiver runs `verify`.
Both work offline with the reporting environment. Neither command
executes input files.

Use the verified Bash array `jobs` from file jobs setup. In a trusted
development checkout with the reporting environment active, run from
the checkout root with `jobs=(python3.12 -I -B scripts/file_jobs.py)`.
The examples use Bash, standard Linux utilities and `jq`. Keep the
same shell open. Use private, stable copies and a new artifact
directory outside the inputs for each run. Job reports and logs can
include local paths.

## Make a sender inventory

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "$work"
mkdir -p "$work/source/notes"
printf 'First example.\n' > "$work/source/item.txt"
printf 'Second example.\n' > "$work/source/notes/item.txt"
JOB_ID=send "${jobs[@]}" inventory --input "$work/source" --artifacts "$work/sent"
raw=results/re-lightweight/raw
inv="$work/sent/$raw/inventory.jsonl"
approved=$(jq -er 'select(.status=="ok") | .data | select(.job.id=="send" and .file_count==2)
    | .inventory_sha256' "$work/sent/job-report.json")
jq -s -e 'map(.path)==["item.txt","notes/item.txt"]' "$inv"
```

Review the file list and count against what you intended to send.
Transfer the payload and `inventory.jsonl` separately from each other
on disk. Keep the inventory outside the payload tree. Deliver the
approved `inventory_sha256` through an independent trusted channel.
Someone able to replace both the inventory and its digest could
substitute different files. The example retains the original digest
in the sender's shell to simulate this separation.

## Make a plain copy of a tree with links

An unpacked root file system or a cloned Git repository often holds
symbolic links, hard links or names that the job refuses. One of them
fails the whole inventory. Make a plain copy, then inventory and send the
copy. Set `tree` to the original and `plain` to a new path outside it.

```bash
cp -r "${tree:?}" "${plain:?}"
# Print and remove symbolic links, pipes, sockets and devices.
find "$plain" ! -type d ! -type f -print -delete
# Print names with a backslash, a control character or bytes that are not UTF-8.
find "$plain" | LC_ALL=C.UTF-8 grep -avxE '[^\\[:cntrl:]]*' || true
```

The copy holds hard-linked files as separate files. Rename or remove the
files that the last command prints. Keep both lists: the inventory does
not cover what you removed.

## Verify the relocated copy

```bash
cp -R "$work/source" "$work/received"
expect=(--inventory "$inv" --inventory-sha256 "$approved")
JOB_ID=receive "${jobs[@]}" verify --input "$work/received" "${expect[@]}" \
    --artifacts "$work/checked"
jq -e --arg hash "$approved" '
    .status=="ok" and (.data | .job.id=="receive" and .verified==true
    and .inventory_sha256==$hash and .file_count==2)
' "$work/checked/job-report.json"
```

Use exit zero and the checked success report together. The digest
covers the exact JSONL bytes, including newlines. Each `spt.file-inventory/1`
row records the scope, total file count, relative path, size in bytes
and lowercase SHA-256. Directory mode covers every regular file,
including hidden and empty files. Single-file mode retains the basename.
Names are case-sensitive UTF-8 with `/` separators. Use simple paths
without traversal, drives, backslashes or control characters.

Verification rejects missing, extra, duplicate or changed files and
incomplete inventories. Both commands reject empty selections, links
(including hard links) and special files. Keep inputs unchanged until
completion. A second scan checks for observed changes, but concurrent
writers can invalidate the result. Empty directories, timestamps,
ownership and permissions are outside the comparison.

## Detect a change even when the byte count matches

```bash
printf 'Third example.\n' > "$work/received/item.txt"
if JOB_ID=changed "${jobs[@]}" verify --input "$work/received" "${expect[@]}" \
    --artifacts "$work/rejected" > "$work/failure.json"
then
    echo "Unexpected acceptance of a changed file" >&2
    exit 1
fi
jq -e '.error.code=="JOB_FAILED" and (.error.message | contains("File digest mismatch"))' \
    "$work/failure.json"
jq -e '.status=="error" and .data.verified==false' "$work/rejected/job-report.json"
```

Inspect `logs/re-lightweight.log` and the reported path, restore the
approved copy and retry in a fresh output directory. A failed run reports
zero verified files. Never accept partial output or a job missing its
final `manifest.json`. The job manifest covers the saved job artifacts.
Its digest serves a different purpose from `--inventory-sha256`.

## Optionally identify trusted examples

Use `--inspect` only for trusted local files. It requires the host
`file` utility with its magic database and GNU `strings` from binutils
on the system path (`/bin` or `/usr/bin`). The extra text can contain
private content. Review disclosure before sharing any artifacts.

```bash
JOB_ID=describe "${jobs[@]}" inventory --inspect --input "$work/source" \
    --artifacts "$work/described"
jq -s -e 'all(.[]; .mime_type=="text/plain" and (.description | length)>0)
    and (map(.strings_path) | unique | length)==2' \
    "$work/described/$raw/inventory.jsonl"
```

Each `strings_path` names a separate file under `raw/`, even for matching
basenames. Each holds up to 200 complete lines and 1 MiB of printable
strings of at least six characters. Check `strings_truncated` before
interpreting coverage. The answer has the gap `STRINGS_LEFT_OUT` with the number of such files. Identification can vary by host. Ordinary
inventory and verification need neither utility. Verification checks
the payload without regenerating identification data.

The `re-lightweight` image and its `run-re-lightweight` command are
retired. Its inventories stop at 100 files by default and name container
paths, and on larger trees it failed without a job report. They cannot
establish a complete transfer. Generate a fresh inventory with this
command before moving files. For the other differences see
`MIGRATING-1.0.md` in the source checkout.
