# Check one selected Git commit with a prepared offline graph

Start with exact lines. For a static call and a keyword check, an
operator can build a **new** receiver for one commit and check it in
separate containers. This experimental command never selects an active
graph, updates an existing index or grants container access to an agent.

## Transfer and start with exact Git evidence

Use a trusted SPT checkout or the [verified Python archive](gitnexus-fts.md#transfer-the-optional-check)
(`fts-check.tar` including `commands/source_prepared.py`). Run from its
extraction root outside the selected checkout with Linux x86-64, Bash,
system Git and CPython 3.11. This first step needs no provider, native
library or container engine.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
echo "$work"
python3.11 -B -E -s -S - "$work" <<'PY'
import sys
from pathlib import Path
from scripts.qualify_gitnexus import history
history(Path(sys.argv[1]))
PY
repo="$work/original"
a=$(git -C "$repo" rev-parse HEAD^)
b=$(git -C "$repo" rev-parse HEAD)
exact=(python3.11 -B -E -s -S -m commands.source_search --repo "$repo" --repository spt-meter)
for rev in "$a" "$b"; do
    "${exact[@]}" --commit "$rev" --path src/meter.c --query scale_reading
done
```

A has the definition on line 2 and a use on line 11. B keeps the
definition but changes the call. Inspect `result.records` for repository,
commit, blob, path, one-based line and source text. Review `coverage` and
`page.next_cursor` before assuming completeness. Continue using
[exact search](source-search.md) whenever it answers the question.

## Prepare one private candidate

Use a trusted project and confirm permission to run GitNexus and the
selected native code. First qualify the
[local image and approved extension](gitnexus-fts.md#compare-approved-extension-bytes)
on the same receiver. Check the prepared trial for two passing controls at
both revisions. You need the verified full local image ID for the pinned
SPT GitNexus 1.6.3 image, the separate FTS directory with `fts.json` and
`libfts.lbug_extension`, and an independently approved SHA-256 for
`fts.json`. The Python archive carries neither native artifact.
Use a non-root account and a local Podman or Docker engine.

```bash
read -rp 'Engine (podman or docker) > ' engine
read -rp 'Approved full local image ID > ' id
read -rp 'Absolute path of approved FTS directory > ' bundle
read -rp 'Trusted SHA-256 for fts.json > ' sha
prepared=(python3.11 -B -E -s -S -m commands.source_prepared)
shared=(--repository spt-meter --engine "$engine" --image "$id" --bundle "$bundle" --sha256 "$sha")
"${prepared[@]}" prepare "${shared[@]}" --repo "$repo" --commit "$a" --output "$work/a"
git -C "$repo" rev-parse "$a^{tree}" "$a:src/meter.c"
cat "$work/a/prepared.json"
```

`prepare` reads the specified commit from local Git objects. It ignores
worktree edits, untracked files and replace refs in the input. A private,
shallow checkout at `a/project` is detached at the chosen commit. Only
that copy is mounted for stock offline analysis. A native probe verifies
the extension by name and mapped file. Another container creates five
keyword indexes in the fresh database. The analysis archive under `build`
predates that step. Keep the complete receiver directory together, including
`project`, `index`, `registry`, `build` and `prepared.json`. Treat all
outputs, logs and source excerpts as private.

Exit 0 here means the candidate was built. It still needs a call check.
Verify the receipt against the chosen commit, tree, repository, image,
adapter hashes, build report, profile and approved manifest. Store the
reviewed `generation_sha256` independently. The digest binds the worktree,
report, profile, registry and index on this host. It cannot authenticate
their origin or authorize a new generation on its own.

## Check the selected pair and compare B

Keep the same shell. Enter only a reviewed digest. Each `check` reads Git
first and rechecks the saved state. It uses temporary copies of the
registry and index to avoid relabeling saved files. Each MCP session
gets an empty source mount, read-only state, a fresh home and no network.
Allow space in `/tmp` for a duplicate index and the staged extension.

```bash
read -rp 'Approved generation_sha256 for A > ' ga
pair=(--caller meter_report --caller-path src/meter.c --callee-path src/meter.c)
check_a=(check "${shared[@]}" --repo "$work/a/project" --commit "$a" --generation "$ga")
"${prepared[@]}" "${check_a[@]}" "${pair[@]}" --callee scale_reading

"${prepared[@]}" prepare "${shared[@]}" --repo "$repo" --commit "$b" --output "$work/b"
git -C "$repo" rev-parse "$b^{tree}" "$b:src/meter.c"
cat "$work/b/prepared.json"
```

Verify B independently. Check that a remaining definition alone cannot
confirm the old edge. Then inspect the new callee and reopen A.

```bash
read -rp 'Approved generation_sha256 for B > ' gb
check_b=(check "${shared[@]}" --repo "$work/b/project" --commit "$b" --generation "$gb")
rc=0
"${prepared[@]}" "${check_b[@]}" "${pair[@]}" --callee scale_reading > "$work/old.json" || rc=$?
cat "$work/old.json"
test "$rc" -eq 2
python3.11 -B -E -s -S - "$work/old.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    reply = json.load(stream)
if reply["error"]["code"] != "EDGE_NOT_CORROBORATED" or reply["result"]["graph"] is not None:
    raise SystemExit("Check why the old edge could not be verified")
PY
"${prepared[@]}" "${check_b[@]}" "${pair[@]}" --callee offset_reading
"${prepared[@]}" "${check_a[@]}" "${pair[@]}" --callee scale_reading
```

A should cite `scale_reading` on line 2. B should cite `offset_reading` on
line 6. Both should cite `meter_report` on lines 10–12 and the first mention
on line 11. A second `meter_report` in `src/decoy.c` makes the path essential.
Compare the reported blob with `git rev-parse` above. Read the full span
before asserting a specific call site. A static relationship and a text
mention say nothing about actual execution.

When reopening a generation, compare the commit, blob, path, cited lines
and direction. Keyword order can change for the same index. Use
`query.controls[].match.position` only to describe that individual query.
Never use the rank as an identity, continuation token or change signal.

| Check outcome | Available evidence and next step |
|---|---|
| 0, `ok` | `result.graph.kind=static_call` and `result.query.status=passed`. Inspect `query.controls` for both matches. Each bounded response had the expected ID, path and span and the ordered results differed. |
| 2, `partial`, graph present | `query.status=inconclusive`. Keep the Git lines and static edge. Use exact search for text. Warnings, repeated responses or missed controls cannot establish absence. |
| 2, `partial`, graph null | Use Git citations only. `query.status=not_checked` means no keyword evidence was accepted. Verify paths, profile, digest and receiver. Ambiguity or a missing direction leaves the edge unresolved. |
| 1, `error` | No accepted result. Check `error.code`, full commit, repository root, inputs and local object availability. If preparation failed, use a fresh directory on retry. |

A passing check covers these two known queries only. It cannot identify
the backend used for each result, measure general recall or verify vector
search. See the [query and edge limits](source-calls.md#check-two-known-queries-offline)
for exact bounds and failure codes.

## Use a different permitted repository

- Replace `spt-meter` consistently with one stable ID, use a full lowercase
  SHA-1 commit and choose distinct ASCII names and exact relative file paths.
  The receiver requires a self-contained checkout. Keep it private and
  free of concurrent writers.
- This first workflow reads the entire committed tree within the
  [source limits](source-search.md). It rejects symlinks, submodules,
  non-UTF-8 paths, reserved `.gitnexus` entries and checkout conversions
  that change file bytes. `CHECK_GITIGNORE` requires a committed root
  `.gitignore` with a literal `.gitnexus` line so the provider can analyze
  a read-only checkout. Use Git alone for an unsupported project.
- `NEW_OUTPUT_REQUIRED` means choose an unused path in an existing private
  parent outside the bundle, checkouts and saved receivers. Never prepare
  on top of a prior graph. If `PREPARATION_INCOMPLETE`, `STATE_CHANGED`,
  `DIRTY_PROJECT`, `WRONG_PROFILE` or `UNAPPROVED_GENERATION` occurs, keep
  the last approved receiver available. Check the original inputs and
  prepare a new candidate when needed. Do not approve a changed receipt
  automatically. Moving the state to a new machine requires a new preparation
  and review there.
