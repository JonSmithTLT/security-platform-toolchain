# Reopen a GitNexus graph after transfer

Use this check to answer a concrete question. Does `meter_report` still
call `scale_reading` after you replace the container? A second commit
changes the call to `offset_reading`. The receiver should distinguish
the two commits and ignore a same-name function in another file.

## Prepare a transfer

Use a trusted local SPT GitNexus 1.6.3 image permitted for your environment.
Check the [upstream terms](https://github.com/abhigyanpatwari/GitNexus/blob/v1.6.3/LICENSE)
before building or using the provider. For a synthetic Docker trial on a
disposable hosted runner, select **Actions → Image qualification → Run workflow**
and enable the GitNexus option only if permitted. The default workflow
tests document search and Git comparisons. The opt-in job builds on a
connected sender, loads a checked archive into an empty Docker daemon
and runs the offline steps below. It publishes no images or archives.

To prepare your own trial, use a clean, reviewed checkout on a connected
Linux amd64 sender and fresh local tags. Follow the same engine through
the transfer. Use a compatible builder with cache mount support. The
example records the upstream revision as a label. It installs a versioned
npm package with dependencies resolved at build time. Keep the verified
archive for repeat use.

```bash
set -euo pipefail
engine=podman  # or docker
delivery=$(mktemp -d)
echo "$delivery"
image=localhost/spt-gitnexus:trial
node=$(awk '$1 == "FROM" {print $2; exit}' images/frontend-node-toolchain/Dockerfile)
"$engine" build -f images/base/Dockerfile -t localhost/spt-base:graph .
"$engine" build -f images/gitnexus/Dockerfile -t "$image" \
  --build-arg BASE_IMAGE=localhost/spt-base:graph --build-arg NODE_IMAGE="$node" \
  --build-arg GITNEXUS_VERSION=1.6.3 \
  --build-arg GITNEXUS_SOURCE_COMMIT=247b1bd556685d68e893333144c928e48e01dfb8 .
"$engine" image save -o "$delivery/graph.tar" "$image"
python3.11 scripts/image_config_id.py < "$delivery/graph.tar" > "$delivery/graph.id"
git archive -o "$delivery/receiver.tar" HEAD -- scripts/image_config_id.py scripts/check_runtime_mounts.py \
    scripts/qualify_gitnexus.py scripts/gitnexus_mcp.py docs/tasks/{gitnexus-reuse,linux-container-access}.md
(cd "$delivery" && sha256sum graph.tar graph.id receiver.tar > graph.sha256)
```

Keep the delivery private. Verify the checksums through a trusted,
independent channel. Use a fresh receiver directory and an unused tag.

## Run the check

Bring this guide, [the receiver](../../scripts/qualify_gitnexus.py)
and [its MCP client](../../scripts/gitnexus_mcp.py) with their relative
paths. Run from the delivery directory with Linux, Git, Bash, Python 3.11
and either rootless Podman or Docker with ordinary host IDs. Choose a
private filesystem that supports nested bind mounts. See
[Linux file access](linux-container-access.md) for the optional identity
check. Run its probe from the extracted `receiver` directory.

Verify the archive before loading. Compare the exact configuration
digest using [the identity reader](../../scripts/image_config_id.py)
and a single-image Docker archive. A local ID can differ between stores.
The receiver resolves the selected local ID once.
It does not build or pull an image, accept a project path, install a
provider or download a model.

```bash
set -euo pipefail
engine=podman  # or docker
image=localhost/spt-gitnexus:trial
sha256sum --check graph.sha256
mkdir -m 700 receiver
tar -xf receiver.tar -C receiver
"$engine" image load -i graph.tar
id=$("$engine" image inspect --format '{{.Id}}' "$image")
"$engine" image save "$id" | python3.11 receiver/scripts/image_config_id.py | cmp - graph.id
work=$(mktemp -d)
echo "$work"
python3.11 -B receiver/scripts/qualify_gitnexus.py --engine "$engine" --output "$work/run" "$id"
cat "$work/run/result.json"
```

Expect exit 0 and `status=ok`. Look for these fields in `result`.

| Evidence | Expected value |
|---|---|
| `first.from.name` and `first.to.name` | `meter_report` and `scale_reading` |
| `second.from.name` and `second.to.name` | `meter_report` and `offset_reading` |
| `commits` and `generations` | Two distinct Git commits and the digest of each saved index and registry |
| `refused` | Stale commit, changed configuration, dirty worktree, missing index, missing registry, unverified replacement and different worktree |
| `restored` and `operator_mismatch_refused` | Both true |
| `without_source` | True when the same edge is available with only the index and registry visible to the reader. |

Inspect the evidence. The receiver checks both directions of the
relationship over MCP. It also checks an absent symbol and a second
`meter_report` in `src/decoy.c` with no calls. The citations in
`verified.json` use one-based lines from the Git blobs.

```bash
cd "$work/run"
cat a/verified.json a/first.json a/replacement.json a/index-only.json
cat restored/restored.json a/rollback.json b/candidate.json
git -C a/project show HEAD:src/meter.c | nl -ba
git -C a/project rev-parse HEAD:src/meter.c
git -C b/project show HEAD:src/meter.c | nl -ba
```

The check makes a local Git bundle and works on disposable copies.
Each analysis has a writable index and registry. The rest of the
project is read-only. Every MCP session starts with fresh temporary
storage and artifacts, no network and read-only inputs. One additional
read mounts an empty directory in place of the project. Only the saved
index and registry remain accessible to the reader. The client still
checks the exact commit and Git blobs on the host. This control rules
out a successful answer from a fresh scan of the original source.
The state digest must stay unchanged. A developer can edit and delete
an expendable report between sessions.

## Keep the right files

| State | Path in the check | Action |
|---|---|---|
| Source | `a/project` | Keep the exact clean commit accessible at `/workspace`. |
| Database and project metadata | `a/index` | Mount at `/workspace/.gitnexus`. |
| Global registry | `a/registry` | Mount at `/registry` and set `GITNEXUS_HOME=/registry`. |
| Temporary home | `/tmp/graph-home` in the container | Start empty. It can disappear between calls. |
| Analysis report | `a/build` | The raw copy of the index needs the separate registry and matching source. |

The restore control opens a new checkout using the report's copied
index and a separate copy of the registry. It checks the restored state
against the first analysis and repeats the relationship lookup.
The application should keep both source and state private.

## Start the same MCP for an agent

After a successful check, try the first commit with your stdio client.
Use `"$engine"` as the program and pass the arguments below. Keep stdin
open with `-i` and omit a TTY. In a terminal the process waits for a
client. Each launch needs a fresh result directory.

```bash
cd "$work/run"
identity=(--userns=keep-id:uid=1001,gid=1001 --user 1001:1001)
if [[ "$engine" == docker ]]; then identity=(--user "$(id -u):$(id -g)"); fi
state="$PWD/a"
out=$(mktemp -d "$work/mcp.XXXXXXXX")
"$engine" run --rm -i --pull=never --network=none --read-only \
  "${identity[@]}" --cap-drop=ALL --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,nosuid,nodev,noexec \
  -v "$state/project:/workspace:ro,Z" -v "$state/index:/workspace/.gitnexus:ro,Z" \
  -v "$state/registry:/registry:ro,Z" -v "$out:/artifacts:rw,Z" \
  -e HOME=/tmp/graph-home -e GITNEXUS_HOME=/registry \
  -e SPT_OFFLINE=1 -e GITNEXUS_OFFLINE=1 -e GITNEXUS_MODE=mcp "$id"
```

After initialization and tool discovery, call `list_repos` with `{}`.
Compare `lastCommit` with `git -C "$state/project" rev-parse HEAD`.
For an unfamiliar codebase, start by finding the exact spelling.

```bash
rev=$(git -C "$state/project" rev-parse HEAD)
git -C "$state/project" grep -n -I -F -e meter_report "$rev" -- src/
```

Both files define `meter_report`. Use `context` with
`{"repo":"spt-meter","name":"meter_report"}` and expect `ambiguous`
with two distinct candidates. The receiver checks both identities.
Select the implementation by adding the path.

```json
{"repo":"spt-meter","name":"meter_report","file_path":"src/meter.c"}
```

Read `outgoing.calls`. Follow the target back through `incoming.calls`.
This version [appends a next-step hint](https://github.com/abhigyanpatwari/GitNexus/blob/v1.6.3/gitnexus/src/mcp/server.ts#L164-L191)
to JSON in a text block. Use the pinned decoder in the receiver as an
example. The graph is derived evidence. Reopen the cited Git blob before
depending on the result.

For change planning, try `impact` with `{"repo":"spt-meter","target":"scale_reading","direction":"upstream","maxDepth":2}`
on the first commit. Look for `meter_report` in `src/meter.c` as a
direct caller. Check its source before recommending tests. A graph
edge is a possible dependency. It does not show runtime coverage.
Treat an empty `query` result as inconclusive. On this example with
no extension bundle, `query` returned no definitions for `meter_report`
even though `context` found both candidates. To compare a known edge with
two known terms, transfer the [source tools](source-calls.md#start-with-git-alone)
and [check the queries](source-calls.md#check-two-known-queries-offline).
To compare the bare image with a separately approved extension and a
freshly prepared index, use the [offline full-text check](gitnexus-fts.md).
For literal matches, see the separate source recipes for
[Git search](source-search.md) and [agent sessions](source-agent.md).
These recipes live outside the graph receiver archive. Check whether the installed `impact` tool
supports `includeTests`. Where available, request it explicitly and check
a known caller in the test tree. A default query can omit tests.
Choose a repository explicitly when several are registered. A local
declaration alone cannot identify an implementation in another project.

For a different project, make a private standalone copy of its exact
commit. Check its versioned `.gitignore` for a `.gitnexus` entry.
GitNexus 1.6.3 can fail trying to write `/workspace/.gitignore` on a
read-only mount and still leave an index and registry. Keep the source
read-only and use Git search if analysis fails. Use a fresh state
directory, create the empty `project/.gitnexus` mount point and empty
sibling `index`, `registry` and `build` directories. Set `out="$state/build"`
for the analysis launch. Use `GITNEXUS_MODE=analyze`, `JOB_ID=build`,
`GITNEXUS_ANALYZE_ARGS=--skip-agents-md --name sample` as one environment
value, and writable index and registry mounts. Require exit zero,
`build/job-report.json` with `status=success`, `mode=analyze`,
`exit_code=0` and `index_present=true`. Check the registry, metadata,
commit and a known relationship before reusing those two mounts read-only.
Retain the success evidence with the qualified state. The
receiver's stale-state controls are specific to its sample. For other
projects, use the optional [call check](source-calls.md) from the SPT
checkout or implement equivalent checks in your launcher. Never reuse an
index for a different commit or worktree without requalification.

## Interpret failures and roll back

- Exit 2 with `status=unverified` means that the local image or provider
  could not be used. Inspect the image ID and package layout. A skipped
  provider cannot establish graph support.
- Exit 1 with `CHECK_OFFLINE_PATCH` means that the installed provider or
  either adapter differs from the reviewed image. Check both patches in
  the [Dockerfile](../../images/gitnexus/Dockerfile). Older images only
  patched the analysis loader.
- For a mount failure check the UID mapping and private filesystem.
  Inspect `a/build.log` or the failed session's sibling log and retry
  in a new directory. A missing registry can leave the MCP running with
  no project. A successful handshake alone is insufficient.
- On a changed selection, build a separate candidate. The check pauses
  with the second index built but unverified and reopens the first.
  Preserve the previous image, commit, registry and index until the
  candidate passes. If a candidate fails, reopen those previous inputs.

This checks a small graph on one receiving engine. It does not qualify
full-text search, vector search, extension compatibility, a format
migration, simultaneous writers or other projects. The
[source tests](../../tests/test_gitnexus_reuse.py) cover the receiver
contract independently of the provider. Run the image check above on
each intended platform.
