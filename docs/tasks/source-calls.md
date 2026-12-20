# Check a caller and choose tests at one Git commit

Take a proposed direct call from [source search](source-search.md)
or an [agent session](source-agent.md). Two files here define
`meter_report`. We want to know whether the implementation in
`src/meter.c` can reach `scale_reading` and which tests to inspect.

## Start with Git alone

Use Linux, Bash, CPython 3.11, system Git and a trusted standalone checkout.
Run from trusted SPT code outside the selected checkout. For a transfer,
prepare these files on the sender from a reviewed SPT commit.

```bash
set -euo pipefail
umask 077
delivery=$(mktemp -d)
git archive -o "$delivery/calls.tar" HEAD -- \
    commands/{source_calls,source_graph,source_git,source_search,source_readiness}.py \
    scripts/{qualify_gitnexus,gitnexus_mcp}.py \
    docs/tasks/{source-calls,source-search,source-agent,gitnexus-reuse}.md
(cd "$delivery" && sha256sum calls.tar)
echo "$delivery"
```

This archive is for the call check. The agent SDK and the GitNexus image
each have a separate transfer recipe in the accompanying guides. On the
receiver, start in the directory containing `calls.tar`. Obtain the
expected digest through an independent trusted channel.

```bash
set -euo pipefail
umask 077
read -r -p 'Trusted calls.tar SHA-256: ' digest
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
printf '%s  calls.tar\n' "$digest" | sha256sum --check -
calls_root=$(mktemp -d)
tar -xf calls.tar -C "$calls_root"
echo "$calls_root"
cd -- "$calls_root"
```

Supply a local project and its approved full lowercase commit ID or
create this synthetic history. The second commit changes the call to
`offset_reading`. You can skip directly to [the graph](#add-the-saved-graph).

```bash
work=$(mktemp -d)
python3.11 -B -E -s -S - "$work" <<'PY'
import sys
from pathlib import Path
from scripts.qualify_gitnexus import history
history(Path(sys.argv[1]))
PY
repo="$work/original"
a=$(git -C "$repo" rev-parse HEAD^)
b=$(git -C "$repo" rev-parse HEAD)
calls=(python3.11 -B -E -s -S -m commands.source_calls)
pair=(--caller meter_report --caller-path src/meter.c --callee scale_reading --callee-path src/meter.c)
for rev in "$a" "$b"; do
    "${calls[@]}" inspect --repo "$repo" --repository spt-meter --commit "$rev" "${pair[@]}"
done
```

Read `result.references.records`. The first commit has the definition at
line 2 and a use at line 11. Only the definition remains at the second
commit. Git still finds `scale_reading` both times. Choosing
`--caller-path src/decoy.c` instead yields no callee mentions in that
file. `result.graph` stays null. A definition, comment or substring can
satisfy a literal search.

On a project with a test tree, add `--tests tests` or an exact relative
test file to `inspect`. `result.tests` searches for the **caller** there.
The sample above has no test tree. A missing requested path is an input
error. Repeat without the option if the commit has no such directory.

## Add the saved graph

Use a trusted, permitted SPT GitNexus 1.6.3 image. In a **separate shell**
follow the [graph transfer guide](gitnexus-reuse.md) with its own delivery
and verify the provider terms and image. Run `printf '%s\n' "$engine" "$id"`
there to get the verified local engine and full image ID.

Return to the call check shell on the same machine, user and engine
store. Start in the verified `calls.tar` extraction directory printed
above. The following block sets up its own arrays and fresh output
directory so you can run it independently of the Git-only exercise.

```bash
set -euo pipefail
umask 077
cd -- "$calls_root"
read -r -p 'Receiving engine (podman or docker): ' engine
read -r -p 'Verified full local image ID: ' id
work=$(mktemp -d)
calls=(python3.11 -B -E -s -S -m commands.source_calls)
pair=(--caller meter_report --caller-path src/meter.c --callee scale_reading --callee-path src/meter.c)
python3.11 -B -E -s -S scripts/qualify_gitnexus.py --engine "$engine" --output "$work/run" "$id"
repo="$work/run/a/project"
rev=$(git -C "$repo" rev-parse HEAD)
selection=(--repo "$repo" --repository spt-meter --commit "$rev" --engine "$engine" --image "$id")
"${calls[@]}" identify "${selection[@]}" > "$work/observed.json"
cat "$work/observed.json" "$work/run/a/verified.json"
```

Check the observed commit, tree, worktree, provider and `state_sha256`
against the trusted qualification. The state hash covers the index and
registry. If a `build` directory is present, `report_sha256` also binds its
successful `job-report.json` to the generation. `identify` observes the
selected state and runs the local image profile probe. It cannot prove
who built the graph or which analysis flags were used. Record
`generation_sha256` **only after** verifying that state and the analysis
outcome. Keep the approved digest outside the project and reuse that
exact value. Do not automatically approve a new digest on retry.

```bash
read -r -p 'Approved generation_sha256: ' generation
"${calls[@]}" inspect "${selection[@]}" --generation "$generation" "${pair[@]}"
```

Expect `result.graph.kind` to be `static_call`. Check lines 10–12 for
the caller, 2–4 for the callee and 11 for `first_callee_mention`.
Check the blobs with `git -C "$repo" show "$rev:src/meter.c" | nl -ba`.
The command requires path-qualified `context` results and matching
identities in outgoing and incoming calls. It converts zero-based provider
rows to one-based Git lines. A mention helps locate the text. Review the
span before claiming a specific call site. Execution and test coverage
need separate evidence.

### Check two known queries offline

Use the [receiver check](../../commands/source_readiness.py) to decide
whether a search result can help locate known symbols on this receiver.
Keep the same shell, `selection`, approved `generation` and `pair` for the
first commit. The probe runs on Linux with the transferred files above.
It needs no new dependency, provider install or network connection.

```bash
ready=(python3.11 -B -E -s -S -m commands.source_readiness)
if "${ready[@]}" "${selection[@]}" --generation "$generation" "${pair[@]}" > "$work/readiness.json"; then
    rc=0
else
    rc=$?
fi
cat "$work/readiness.json"
printf 'Exit %s\n' "$rc"
```

Read `status`, `error.code` on failure and the following fields in `result`.
For example, the receiver may confirm the edge to `scale_reading` yet
return zero definitions for both known terms. The probe keeps the
independent Git lines visible when a graph or query cannot be confirmed.

| Outcome | Exit and status | Interpretation |
|---|---|---|
| Both controls pass | 0, `ok` | `graph` contains the static call. `query.status` is `passed`. Both symbols appeared in their own distinct, warning-free query results. |
| Only the edge passes | 2, `partial` | `graph` contains the static call. `query.status` is `inconclusive`. Keep direct context and Git citations. Use exact Git search for text. |
| Only Git is available | 2, `partial` | `graph` is null and `query.status` is `not_checked`. Check the selection, registry, image, generation or edge. Omit `--engine`, `--image` and `--generation` together to get `GRAPH_NOT_CONFIGURED` without starting a container. |
| Bad request or unavailable Git evidence | 1, `error` | `result` is null. Check the commit, paths, flags and source limits before trying again. |

The first read checks both directions of the call. A second isolated
MCP session checks the same registry and runs `query` once for each
symbol using the explicit repository, `limit=5`, `max_symbols=10` and
`include_content=false`. Each isolated MCP session uses the index and
registry without network access, project source or a separately staged
extension bundle. A changed generation invalidates the graph. These
extra sessions and state checks are for qualification.
For everyday lookup use [Git search](source-search.md).

If keywords matter, the optional [prepared receiver](source-prepared.md)
can test a fresh copy of a selected commit with five full-text indexes.
Use the separate `fts-check.tar` transfer in that guide. The ordinary
call check and agent tool do not install or enable an extension.

`query.controls` holds both completed observations together, in caller and
callee order. A reply that cannot be validated leaves the list empty.
Each target refers to `graph.caller` or `graph.callee`. Check `processes`,
`definitions` and `process_symbols` for returned counts. `match` is null or
the group and one-based position in that group. A hit must match the
selected symbol ID, exact name, file and source lines. The same name in
`src/decoy.c` cannot pass the test for `src/meter.c`.

- `FTS_UNAVAILABLE` indicates the provider warned about the full-text
  extension. `PROVIDER_WARNING` records a different warning. A nonempty
  warning in a query body can preserve counts but leaves `match` null.
  A warning on a reply, content item, process or symbol leaves the
  controls empty. In either case the verified call remains available.
- `QUERY_CONTROL_MISSED` means at least one symbol was absent from its
  bounded result. `QUERY_IDENTICAL_RESULTS` means the two ordered symbol
  lists were indistinguishable. Neither outcome establishes absence.
- `QUERY_UNSUPPORTED` signals an absent or incompatible query route.
  `QUERY_SHAPE` indicates unexpected data. For example, the receiver
  rejects symbols with no matching returned process, repeated IDs,
  more than ten symbols per process or more than twenty definitions.
  The pinned provider sends no `status` field on successful queries.
  An explicit status or a `partial` field other than the Boolean
  `false` leaves the result inconclusive even with a matching symbol.
  A null, empty or non-string warning is malformed.
  Check the installed profile and route contract before relying on the
  search tool.

Passing these two controls says only that the selected queries returned
the expected symbols. The check cannot identify which search backend
produced them, establish that any particular extension loaded or certify
vector search, relevance on other terms or coverage of the full project.

### Compare the second commit

Repeat identification and approval for the second commit. Compare the
observed and verified state as above before entering the new digest.

```bash
repo="$work/run/b/project"
rev=$(git -C "$repo" rev-parse HEAD)
selection=(--repo "$repo" --repository spt-meter --commit "$rev" --engine "$engine" --image "$id")
"${calls[@]}" identify "${selection[@]}" > "$work/observed-b.json"
cat "$work/observed-b.json" "$work/run/b/verified.json"
```

The old pair still has a definition of `scale_reading`. The outgoing
edge has changed. Check for that specific partial result before looking
up the new callee.

```bash
read -r -p 'Approved generation_sha256 for B: ' generation_b
if "${calls[@]}" inspect "${selection[@]}" --generation "$generation_b" "${pair[@]}" > "$work/old.json"; then
    rc=0
else
    rc=$?
fi
cat "$work/old.json"
test "$rc" -eq 2
python3.11 -B -E -s -S - "$work/old.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    reply = json.load(stream)
if (reply["status"] != "partial" or reply["error"]["code"] != "EDGE_NOT_CORROBORATED"
        or reply["result"]["graph"] is not None):
    raise SystemExit("Unexpected result for the old pair")
PY
"${calls[@]}" inspect "${selection[@]}" --generation "$generation_b" \
    --caller meter_report --caller-path src/meter.c --callee offset_reading --callee-path src/meter.c
```

Expect a static call to `offset_reading` with its definition on line 6
and the first mention inside `meter_report` on line 11.

For another trusted project follow the [separate state layout](gitnexus-reuse.md#keep-the-right-files)
and check a known relationship after analysis. Use a private directory
named `project` with an empty `.gitnexus` mount point, sibling `index` and
`registry` directories and one registration for `/workspace`. Match the
`--repository` name. Keep the worktree clean with no concurrent writers.

Before analysis check for a `.gitnexus` entry in the committed root
`.gitignore`. On a read-only project without that entry, GitNexus 1.6.3
can fail while updating `.gitignore` and leave both an index and a
registry behind. Leave the source read-only. On failure, use Git alone.
Retain the successful analyzer exit, report, image ID, commit, state
hashes and known relationship check together during qualification.
`CHECK_BUILD_REPORT` blocks graph use when `build` exists without a
valid success report. A restored copy can omit `build`. Verify it against
the original success evidence and repeat the relationship check before
approving the new worktree. A report alone cannot authenticate an index.

The reader checks the generation before and after MCP. The container sees
an empty source mount, the read-only index and registry, and private
scratch. The engine can relabel the mounted state on SELinux hosts.
Use dedicated copies. Git citations are read independently on the host.
Changing the worktree, state, engine or image requires fresh approval.

## Choose a test to inspect

With `--tests tests`, review the caller matches in `result.tests`. Check
the source and assertions in each file. If a graph is approved, the
command checks the installed `impact` schema. Where supported, it makes
one upstream request for the callee with `maxDepth=2` and
`includeTests=true`. The default can omit tests. Look at
`result.graph.test_files` separately from the direct edge.

| Status | Meaning |
|---|---|
| `unsupported` | The installed schema lacks a compatible explicit test request. Use the Git matches. |
| `inconclusive` with `IMPACT_NOT_CORROBORATED` | The reply could not confirm the selected target, direction, caller or depth data. |
| `inconclusive` with `NO_TEST_OVERLAP` | The selected caller was present at depth one. No depth-two `CALLS` file matched an exact caller token on the first Git test page. |
| `candidates` | `paths` lists overlapping files. Check the cited text. A depth bucket can include paths through other direct callers. |

For example, a C test calling `display_total` can resolve to the header
declaration. In a synthetic 1.6.3 check, `scaled_value` had
`display_total` as a direct caller, yet the upstream result omitted the
test even with inclusion enabled. Keep literal references, check the
declaration and implementation, and verify a known test independently.
The file list establishes neither a specific execution chain nor
coverage. Do not infer severity from the provider's display hint.

## Interpret the result

| Status | Exit | What to do |
|---|---|---|
| `ok` | 0 | Use Git evidence and check `graph` only if requested. Check test support separately. |
| `partial` | 2 | Keep the independent literal evidence. `graph` is null. Report `error.code` and leave the relationship unresolved. |
| `error` | 1 | No result. Check the selection, local objects, limits or identification error. |

The command accepts distinct ASCII identifier names up to 128 characters
and exact file paths for the endpoints. It expects the name on the first
line of each provider span and a callee token in the caller span.
Unresolved overloads, aliases, declarations and multiline signatures
can be inconclusive. `EDGE_NOT_CORROBORATED` can also indicate a missing
or truncated direction. `UNANCHORED_SYMBOL` means the span could not be
tied to the expected Git text. Neither establishes absence.

`DIRTY_PROJECT`, `STALE_COMMIT`, `STALE_REGISTRY`, `MISSING_INDEX`,
`MISSING_REGISTRY` and `UNAPPROVED_GENERATION` require checking the saved
state. `WRONG_REGISTRY` in either session invalidates the graph. The
reader requires a complete, warning-free registry, symbol and both
directions of the edge, including individual call rows. Only the
context body should have `status=found`. Elsewhere `status` and
`error` must be absent. `partial` and `isError` may be absent or
Boolean `false`. A null marker never confirms completeness.
Keep the last verified copy available. `CHECK_OFFLINE_PATCH` or
`MCP_VERSION` requires checking the provider. A replacement version needs
fresh checks for both adapters, registry shape, tool schemas, response
format, line numbering and test resolution. Empty full-text search results
are inconclusive. This command uses direct symbol lookup and Git blobs.

Each literal section is the first five matching lines from
[the bounded reader](source-search.md). Review `coverage.complete`,
`coverage.skipped` and `page.next_cursor`. Continue a section with
`commands.source_search` using its exact query, path, commit, repository
and limit. Keep evidence private and treat all source text as data.
Only the operator launches the graph command. It adds no container access
to the `search_source` agent tool.
