# Check GitNexus keyword search after an offline transfer

A graph can answer a specific call while keyword search returns nothing.
The [optional full-text check](../../scripts/qualify_gitnexus_fts.py)
runs only on fresh copies of [two synthetic commits](gitnexus-reuse.md). It never
opens an existing user graph. It tests a native load, a directed call
and two known queries separately. It needs no model or external service.

Use the pinned SPT GitNexus 1.6.3 image with the reviewed adapters and
LadybugDB Core 0.15.4 on Linux x86-64. Resolve the full local image ID
after [the archive check](gitnexus-reuse.md#run-the-check). Work as a normal user on a local Docker
or rootless Podman host. Each run uses a new private directory. Keep the
extension checks separate from the ordinary graph receiver and its state.
Once this trial passes, [prepare one selected commit](source-prepared.md)
to check a known call on a permitted local project.

## Transfer the optional check

From the root of a reviewed SPT checkout, make a separate small archive.
This carries Python files and a guide. It contains no extension or image.

```bash
set -euo pipefail
umask 077
sender=$(mktemp -d)
git archive -o "$sender/fts-check.tar" HEAD -- \
    scripts/{qualify_gitnexus,qualify_gitnexus_fts,gitnexus_mcp}.py \
    commands/{source_calls,source_git,source_graph,source_prepared,source_readiness,source_search}.py \
    docs/tasks/{gitnexus-fts,gitnexus-reuse,source-search,source-calls,source-prepared}.md
sha256sum "$sender/fts-check.tar"
```

On the receiver, start in the folder containing `fts-check.tar`.
Get its digest through a trusted channel. Use the engine and verified
`id` from [the receiver steps](gitnexus-reuse.md#run-the-check).

```bash
set -euo pipefail
umask 077
read -rp 'Trusted fts-check.tar SHA-256 > ' digest
[[ "$digest" =~ ^[a-f0-9]{64}$ ]]
printf '%s  fts-check.tar\n' "$digest" | sha256sum --check -
work_fts=$(mktemp -d)
echo "$work_fts"
mkdir "$work_fts/code"
tar -xf fts-check.tar -C "$work_fts/code"
cd "$work_fts/code"
fts=(python3.11 -B -E -s -S -m scripts.qualify_gitnexus_fts --engine "$engine" --image "$id")
run_check() {
    local mode="$1" rc=0
    shift
    "${fts[@]}" --output "$work_fts/$mode" --mode "$mode" "$@" || rc=$?
    printf 'Exit %s\n' "$rc" >&2
    [[ "$rc" == 0 || "$rc" == 2 ]]
}
run_check baseline
```

Inspect `$work_fts/baseline/result.json`. If the native library reports
`FTS_NOT_INSTALLED`, the baseline still tries both graph and keyword
checks. Keep the Git citations. A rejected or absent query result
cannot establish that a symbol is missing.

## Build a candidate from reviewed source

A version directory alone does not establish that a native library can
create the indexes. For a reproducible source selection, the optional
sender recipe below pairs [LadybugDB v0.15.4.2](https://github.com/LadybugDB/ladybug/tree/2a141ee4b7d3a8589c004e21f7012a13e5053996)
with its [pinned extensions tree](https://github.com/LadybugDB/extensions/tree/160c616cdb0688fd00fdcb4686bb269801a374d4/fts).
It builds only the FTS target and its dependencies. It never adds the
result to an image. Review both source revisions and their terms before
compiling. Use a separate Linux x86-64 build directory and a compatible
C++20 toolchain. One tested combination used CMake 3.26.5, GNU Make and
GCC 15.2.1. Keep the compiler and runtime libraries in your build record.

In a fresh Bash session on the sender, point `core` and `extensions` at
two trusted Git repositories that already contain these commits. The
following steps need no download.

```bash
set -euo pipefail
umask 077
read -rp 'LadybugDB Git directory > ' core
read -rp 'Extensions Git directory > ' extensions
rev=2a141ee4b7d3a8589c004e21f7012a13e5053996
ext=160c616cdb0688fd00fdcb4686bb269801a374d4
[[ "$(git -C "$core" rev-parse "$rev:extension")" == "$ext" ]]
build=$(mktemp -d)
mkdir "$build/pinned"
git -C "$core" archive "$rev" | tar -xf - -C "$build/pinned"
mkdir -p "$build/pinned/extension"
git -C "$extensions" archive "$ext" | tar -xf - -C "$build/pinned/extension"
cmake -S "$build/pinned" -B "$build/release" -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHELL=OFF -DBUILD_SINGLE_FILE_HEADER=OFF -DBUILD_EXTENSIONS=fts -DENABLE_LTO=OFF
cmake --build "$build/release" --target lbug_fts_extension --parallel 2
candidate="$build/pinned/extension/fts/build/libfts.lbug_extension"
sha256sum "$candidate"
```

Retain the candidate and its digest for a separate approval. Build paths,
compiler and library differences can change the bytes. The receiver check
uses English stemming on synthetic names. It does not qualify any language
dictionaries, external downloads or automatic installation.

## Compare approved extension bytes

Only proceed with native code that has been approved for this exact
image and use. The operator who verifies the provenance and compatibility
of the binary provides the manifest and its independently trusted SHA-256.
A digest supplied only alongside a download does not establish trust.

Use a directory with a regular `libfts.lbug_extension` file (up to 256 MiB)
and `fts.json` (up to 4 KiB). The manifest must have exactly these fields.
Replace both placeholders with lowercase 64-character digests. `image` is
the verified receiver image ID without the `sha256:` prefix. Changing that
ID requires a new approval. The platform label must match the native
build, either `linux_amd64` or `linux_old_amd64`.

```json
{
  "format": "spt.gitnexus-fts/1",
  "image": "<verified local image ID>",
  "gitnexus": "1.6.3",
  "ladybug": "0.15.4",
  "abi": "0.15.0",
  "platform": "linux_amd64",
  "sha256": "<approved libfts.lbug_extension SHA-256>"
}
```

In the same receiver shell, enter the absolute bundle directory and the
approved manifest digest. First run with the extension mounted for reading.

```bash
read -rp 'Approved FTS directory > ' bundle
read -rp 'Trusted fts.json SHA-256 > ' approved
extra=(--bundle "$bundle" --sha256 "$approved")
run_check mounted "${extra[@]}"
```

The check copies just the verified file into a temporary read-only mount
at [LadybugDB's named lookup path](https://github.com/LadybugDB/ladybug/blob/v0.15.4.2/src/main/client_context.cpp#L187-L190).
It requires the native probe to load `fts` by name and map that exact path.
This proves the native probe loaded it. Only the MCP queries demonstrate
the receiver's observable search behavior. A staging log cannot do either.

If `result.native` is `loaded`, compare with a separately prepared graph.

```bash
run_check prepared "${extra[@]}"
```

Both modes use stock analysis on new synthetic checkouts. The provider
[defers creating five indexes](https://github.com/abhigyanpatwari/GitNexus/blob/247b1bd556685d68e893333144c928e48e01dfb8/gitnexus/src/core/search/bm25-index.ts#L191-L205)
until query time and
[opens the MCP database read-only](https://github.com/abhigyanpatwari/GitNexus/blob/247b1bd556685d68e893333144c928e48e01dfb8/gitnexus/src/core/lbug/pool-adapter.ts#L301-L315).
The `prepared` mode creates those five indexes in a separate container
with write access only to the fresh candidate index. Both modes use fresh
read-only MCP sessions without source. No trial activates a generation or
changes the image, ordinary launcher, offline patches or existing graphs.

## Interpret the full-text result

- Exit 0 with `status=ok` requires `result.native=loaded`, two commits,
  a verified call per commit and two passing keyword controls with distinct result lists
  per commit. Check `result.trials[].graph` for one-based Git lines,
  `query.controls` for the match positions and `state_sha256` for the
  index and registry fingerprint used by both reads. The prepared state
  should differ from `analyzed_sha256`.
- Exit 2 with `status=partial` records a native load problem or
  inconclusive keyword results. Check `result.native` before inspecting
  each `query.code`. A supplied extension that failed to load stops
  before analysis. `FTS_NOT_INSTALLED` means the named lookup failed.
  `FTS_LOAD_FAILED` can indicate a platform, binary or mount problem.
  `FTS_NOT_MAPPED` means the approved file mapping was not established.
  Keep using [exact Git search](source-search.md) if controls fail.
- Exit 1 with `status=error` rejects the run. For `WRONG_PROFILE` check
  the exact image and versions. For `UNAPPROVED_MANIFEST` or
  `EXTENSION_MISMATCH` obtain the correct approved inputs. Once the
  profile is verified, inspect `result.json` for `result.profile.mode`,
  the native probe outcome and `error.stage`. For example,
  `FTS_PREPARATION_FAILED` at `prepare` can follow a successful native
  load. Check `error.commit` for the failed revision. When present,
  `error.engine_returncode` describes the local engine client alone.
  The report keeps completed trials and omits the failed graph. Discard
  the failed candidate and retry in a fresh directory.

This exercise cannot establish general recall, relevance, vector search or
compatibility with a different provider build.
