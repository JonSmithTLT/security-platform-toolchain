# Local Ghidra analysis, scripts and analyst modes

The Rocky Linux 8.10 `ghidra-reader` image keeps all shared Ghidra Server
operations (`repositories`, `browse`, `read`, `export`, `verify-export`, and
`mcp`) **strictly read-only**. For local binaries you control, the same image
provides explicit opt-in batch and interactive analyst modes.

## Guardrail: no Ghidra Server env

`analyze`, `run-script`, `export-verbose`, `headless`, and `bridge` refuse to run
(`SERVER_WRITE_FORBIDDEN`) if any `GHIDRA_SERVER_*` variable,
`SPT_GHIDRA_CONFIG`, or `SPT_GHIDRA_SERVER_CONFIG` is set. Their child
environments are strictly allowlisted, so server credentials cannot leak into a
write-capable session.

- `headless` requires an existing local `--project-dir` and binds to loopback
  (`127.0.0.1` or `::1`) unless `--allow-non-loopback` is passed. Scripts stay
  disabled unless `--allow-scripts` is passed.
- `bridge` only connects to loopback URLs (`http`/`https` on `127.0.0.1`,
  `localhost`, or `::1`) without embedded credentials (`LOCAL_ENDPOINT_ONLY`).
- Hard network isolation against connecting to an external Ghidra Server (or a
  local GUI already connected to one) still relies on running with
  `--network=none` and choosing only local projects.

## Mapping from legacy images

| Legacy mode | Replacement command | Notes |
|---|---|---|
| `ghidra-exporter` `headless-basic` | `analyze` | Local binary with analysis enabled by default; emits SPT artifacts. |
| `ghidra-exporter` `direct-script` | `run-script` | Requires `--script-dir` and a leaf `.java`/`.py` `--post-script` name. |
| none | `export-verbose` | Experimental. Resumable JSON Lines export of every function, type, string and global. See [verbose export](ghidra-verbose-export.md). |
| `ghidra-exporter` `mcp-scripted` | `export` | Existing read-only server export replaces the legacy port-check stub. |
| `ghidra-mcp` `headless` | `headless` | Local project directory only; token auth enabled by default. |
| `ghidra-mcp` `bridge` | `bridge` | Full upstream Bethington stdio bridge against a loopback endpoint only. |

## Batch analysis (`analyze`)

```bash
podman run --rm --pull=never --network=none --read-only \
  --userns=keep-id:uid=1001,gid=1001 --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \
  -v "$PWD/sample:/sample:ro,Z" \
  -v "$PWD/out:/artifacts:rw,Z" \
  "$image" analyze /sample/program --output /artifacts
```

Options: `--max-file-mib` (default `128`, max `1024`), `--timeout-seconds`
(default `300`, max `7200`), `--max-cpu` (default `2`, max `16`),
`--no-analysis`, `--project-dir` (omit for disposable `-deleteProject`),
`--project-name`, `--scratch-dir`, and `--job-id`.

Ghidra stops analysis at `--timeout-seconds` and still exits normally.
The result then says `"analysis": "enabled"` with
`"analysis_timed_out": true`, and the program holds only part of the
analysis. Raise the limit, or treat facts missing from that run as
unknown, not absent. The flag also appears in
`normalized/ghidra-export.json`, the summary and `job-report.json`.

Outputs under `--output`:

- `raw/analyzeHeadless.log`
- `normalized/ghidra-export.json`
- `reports/ghidra-export-summary.md`
- `tool-result.json` (validated against `schemas/tool-result.schema.json`)
- `job-report.json` (validated against `schemas/job-report.schema.json`)
- `artifact-manifest.json`

## Allowlisted post-script (`run-script`)

```bash
podman run --rm --pull=never --network=none --read-only \
  --userns=keep-id:uid=1001,gid=1001 --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g \
  -v "$PWD/sample:/sample:ro,Z" \
  -v "$PWD/scripts:/scripts:ro,Z" \
  -v "$PWD/out:/artifacts:rw,Z" \
  "$image" run-script /sample/program --output /artifacts \
  --script-dir /scripts --post-script MyScript.java
```

Only leaf `.java` or `.py` regular non-symlink files inside `--script-dir` are
accepted. The script SHA-256 is recorded in `normalized/ghidra-export.json`.

## Local-only `headless` and `bridge`

```bash
# Start local-only headless server (generates 0600 .spt-headless-token in /project)
# Give bridge access via --network=container:<headless-name> or run both on --network=host.
podman run --rm --name spt-headless --pull=never --network=host \
  --userns=keep-id:uid=1001,gid=1001 --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$PWD/project:/project:rw,Z" \
  "$image" headless --project-dir /project --bind 127.0.0.1 --port 8089

# Connect stdio bridge to the loopback headless endpoint
podman run --rm -i --pull=never --network=container:spt-headless \
  --userns=keep-id:uid=1001,gid=1001 --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$PWD/project/.spt-headless-token:/run/token:ro,Z" \
  "$image" bridge --url http://127.0.0.1:8089 --auth-token-file /run/token
```
