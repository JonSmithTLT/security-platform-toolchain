# gitnexus

Real GitNexus CLI/MCP code intelligence image based on
`abhigyanpatwari/GitNexus`.

Start with [reopening a graph after transfer](../../docs/tasks/gitnexus-reuse.md).
That guide includes a two-commit fixture, an MCP launch and recovery checks.
The default command prints a version.

The connected Docker build installs the pinned npm package globally
(`GITNEXUS_VERSION=1.6.3` by default). It patches the CLI extension loader
and both [MCP database pool paths](https://github.com/abhigyanpatwari/GitNexus/blob/v1.6.3/gitnexus/src/core/lbug/pool-adapter.ts#L354-L370).
Set `GITNEXUS_OFFLINE=1` or `SPT_OFFLINE=1` to suppress the extension
install queries and use `--network none` to isolate the runtime. Rebuild
older images to pick up the MCP patch. A working graph query alone
does not verify full-text or vector extension availability.

For a permitted synthetic trial start with the
[connected build and transfer steps](../../docs/tasks/gitnexus-reuse.md#prepare-a-transfer).
The source marker is a provenance label. The receiver checks the installed
version and both patched modules independently.

Batch modes emit `results/gitnexus/raw/gitnexus-provenance.json` and
record `gitnexus_version`, `source_ref`, and `source_commit` in
`job-report.json`. The `mcp` and `serve` modes hand off to the provider
directly, before the report step.

## Modes

| `GITNEXUS_MODE` | Behavior |
| --- | --- |
| `version` | Print GitNexus version and emit SPT artifacts. |
| `analyze` | Run `gitnexus analyze` against `GITNEXUS_TARGET`. |
| `status` | Run `gitnexus status`. |
| `list` | Run `gitnexus list`. |
| `setup` | Run `gitnexus setup`. |
| `mcp` | Exec `gitnexus mcp` for stdio MCP use. |
| `serve` | Exec `gitnexus serve` for local HTTP/web UI bridge use. |

Default analyze args are empty because GitNexus CLI flags have changed across
releases. Set `GITNEXUS_ANALYZE_ARGS` only after confirming the pinned
GitNexus version supports those flags.

## LadybugDB Extensions

To try separately supplied extensions, first verify their compatibility
with the installed LadybugDB version. The following analysis example
requires local files. It cannot establish that subsequent MCP sessions
loaded the extensions or that full-text or vector queries work.

```bash
docker run --rm --network none \
  -e GITNEXUS_MODE=analyze \
  -e GITNEXUS_TARGET=/workspace \
  -e GITNEXUS_REQUIRE_LADYBUG_EXTENSIONS=1 \
  -e GITNEXUS_LADYBUG_EXTENSIONS_DIR=/data/ladybug-extensions \
  -e GITNEXUS_OFFLINE=1 \
  -e SPT_OFFLINE=1 \
  -v /opt/spt-data/sources/ladybug-extensions:/data/ladybug-extensions:ro \
  -v "$PWD:/workspace" \
  -v "$PWD/artifacts:/artifacts" \
  "$REGISTRY/spt-gitnexus:$TAG"
```

In offline mode the analysis loader tries local vector files. The read
pool tries `LOAD EXTENSION VECTOR` from its local environment. It can
continue with graph queries when the optional extension is unavailable.
Both paths use a local full-text extension load. Check each capability
with a real query before relying on it.

The wrapper stages the mounted files into several Ladybug/Kuzu-compatible local
cache layouts before running `gitnexus analyze`. When
`GITNEXUS_REQUIRE_LADYBUG_EXTENSIONS=1`, the wrapper fails if GitNexus still
logs an external extension download attempt.

The strict smoke records diagnostics in:

```text
results/gitnexus/raw/ladybug-extension-staging.txt
results/gitnexus/normalized/gitnexus-summary.json
```

`ladybug_classification` is one of:

- `extension_load_success`
- `network_fetch_attempted`
- `extensions_present_not_used`
- `extension_abi_mismatch`
- `extension_path_unknown`
- `extensions_missing`

## Example

```bash
docker run --rm --network none \
  -e GITNEXUS_MODE=analyze \
  -e GITNEXUS_TARGET=/workspace \
  -v "$PWD:/workspace" \
  -v "$PWD/artifacts:/artifacts" \
  "$REGISTRY/spt-gitnexus:$TAG"
```
