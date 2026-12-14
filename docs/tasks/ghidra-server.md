# Read one saved program without a desktop

Use the [opt-in reader image](ghidra-reader.md) with a reachable, authorized
Ghidra Server. First find the file by browsing, then verify a name or
annotation saved in that program. Use the shell for individual reads or the
stdio MCP server to keep two programs open while you work.
Use [export](ghidra-export.md) to capture the complete listing in one
session with a verified manifest, without a loop of CLI page requests.

The pilot targets Linux x86-64, Ghidra 12.2 on both sides, a read-only
username and password, and an explicit trust certificate. It reads
the **current saved revision** of one exact path. If revision 4 has been
replaced by revision 5, asking for 4 fails. A different product version
stored under a different folder has its own path and Ghidra revision.
The reader neither upgrades the project nor starts automatic analysis.

## Configure a source

1. Ask the server administrator for the advertised host, base port,
   trusted PEM certificate or CA, a read-only account and a known saved
   annotation to check. Confirm the container can reach the server's
   advertised addresses and required ports. A typical test setup needs
   the base port and the next two. A container's own loopback is local
   to the container.
2. Create a dedicated directory outside the checkout for three regular
   files. Give only the reader's host user access. Put the verified
   certificate in `ca.crt` and the single-line password in `password`.
   Use a secret manager or editor. Keep the password out of arguments,
   prompts and image layers. A final newline is allowed.
3. Save the following shape as `server.json`. Replace the example values.
   Choose a stable, non-secret `id` for each source and never reuse it for
   another server. Use an IPv4 address or DNS name without a scheme.

```json
{"id":"weather-lab","host":"ghidra.example.invalid","port":13100,"username":"viewer"}
```

Use the Bash session from the transfer guide with `image` set to the
verified tag. Set `READER_SETTINGS` to the absolute path of the dedicated
directory in that shell. The `:Z` option relabels it for private use.
Run readers sequentially or use a separate dedicated settings directory
for each simultaneous container. The example uses Podman's
default network and a read-only mount. Limit the network to the authorized
service in your environment. No Internet service is required at runtime.

```bash
settings="${READER_SETTINGS:?Set READER_SETTINGS to the absolute configuration directory}"
[[ "$settings" == /* && -d "$settings" ]] || exit 1
reader=(podman run --rm --pull=never --read-only
  --userns=keep-id:uid=1001,gid=1001 --cap-drop=ALL
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=768m
  -v "$settings:/run/spt:ro,Z")
"${reader[@]}" "$image" repositories
```

Expect `status` equal to `ok` with repository names under `records`,
or `empty` for an empty listing. The image starts a private Java backend,
discovers and checks the pinned MCP bridge and authenticates once per
invocation. The bridge receives a local session token. The remote
credential goes to the backend through its child environment.

## Find and check the exact file

Replace the example repository, folders and revision with the values
reported by your server. Quote paths that include spaces.

```bash
"${reader[@]}" "$image" browse --repository Weather
"${reader[@]}" "$image" browse --repository Weather --path /products
"${reader[@]}" "$image" browse --repository Weather --path /products/v1
"${reader[@]}" "$image" read --repository Weather \
  --path /products/v1/temperature --revision 4 --offset 0 --limit 10
```

Choose an entry with `kind` equal to `program`. Check `source.server`,
`repository`, `program_path` and `revision` on the returned function
page. Compare a known saved `plate_comment`, name and address. If the
annotation is later in the listing, repeat the read using `page.next_offset`.
Stop at JSON null. Confirm `page.total` rows in strictly increasing numeric
address order before using a whole listing. Reopen in a fresh session
and compare again. A CLI read starts and closes a fresh client each time.

## Keep a session open for an agent

Configure your MCP client to launch the following command over stdio.
Use `-i`, no TTY and an absolute host path. Allow enough startup time
for Java, tool discovery and sign-in. Do not run this by hand expecting
a prompt. Only MCP protocol messages go to standard output.

```bash
"${reader[@]}" -i "$image" mcp
```

For a client that takes a command and an argument list, set the command
to `podman` and supply each argument from `run` through `mcp` individually.
Expand shell variables first. The client sends the following six operations
using MCP `tools/call`. Each advertises an input and output schema.

| Tool | Example arguments | Result and next step |
|---|---|---|
| `repositories` | `{}` | Choose a visible repository by exact name. |
| `browse` | `{"repository":"Weather","path":"/products/v1"}` | Folders, programs and other files. Start at `/`. Use the full path and revision from the program row. |
| `open_program` | `{"repository":"Weather","program_path":"/products/v1/temperature","revision":4}` | Returns one opaque `program_id` after checking the working copy, read-only state, name, metadata and saved revision. |
| `programs` | `{}` | Inspect open handles and counts. Keep a separate handle for each program. |
| `functions` | `{"program_id":"HANDLE","offset":0,"limit":10}` | Substitute the returned handle. Use limits 1–20. Follow `page.next_offset` while holding the source and totals fixed. |
| `close_program` | `{"program_id":"HANDLE"}` | Discard without saving. A closed handle cannot be reused. |

For a linked pair, open both programs in **one repository** with distinct
filenames. Read the first, then the second, then the first again by handle.
The reader serializes upstream calls and sends a full path every time.
It never infers which program a caller meant. A program handle expires
on close or disconnect. Start another reader for another repository or
for files with the same basename. End the session by closing stdin.

## Interpret failures and coverage

Check the [structured result contract](../contributing/ghidra-results.md)
before storing anything. One object is available in `structuredContent`
and as equivalent JSON text. `partial` and `error` set MCP `isError`
and withhold all rows. CLI reads exit 1 on those results. Invalid CLI
syntax is handled by the argument parser. A failed MCP startup returns a
short diagnostic on stderr and exits before exposing tools.

| Code | Action |
|---|---|
| `CONFIG_INVALID` | Check the three filenames, settings keys, file permissions and format. |
| `BACKEND_FAILED`, `BRIDGE_INCOMPATIBLE`, `UNEXPECTED_SESSION` | Check `doctor` and the selected versions. Rebuild only from a reviewed profile. |
| `CONNECTION_FAILED`, `TIMEOUT` | Check network access, trust and account status. The upstream response may not identify the exact cause. |
| `INVALID_ARGUMENT`, `REPOSITORY_NOT_FOUND`, `UNKNOWN_PROGRAM` | Correct the input. Use canonical paths with no repeated separators, dot segments or trailing slash. List current handles. |
| `DUPLICATE_NAME`, `PROGRAM_LIMIT`, `OTHER_REPOSITORY` | Close a handle or start a separate session. The limit is two programs per reader. |
| `REVISION_MISMATCH`, `PROGRAM_MISMATCH`, `UNSAFE_WORKING_COPY` | Recheck the saved revision and checkout state with the owner. Never silently substitute the latest revision. |
| `UNSUPPORTED_ADDRESS_SPACE`, `INCONSISTENT_RESULT` | The requested listing could not be verified. Preserve the previous complete result. |
| `UPSTREAM_FAILED`, `SESSION_FAILED`, `SESSION_ENDED`, `DISCONNECT_FAILED`, `CLOSE_FAILED`, `CANCELLED` | Discard the interrupted read. Check the path and permissions, restart the client, browse and reopen with the same selection. |

After any uncertain upstream state the reader stops accepting new reads.
A page covers the address-sorted function listing only. `page.total` can
differ from `page.function_count`. `page.import_count` is measured
separately. Comparing counts cannot establish which imports are functions.
This interface does not describe all globals, structures, call edges,
overlays, external locations or dynamic binding. No desktop, local copy
of the original binary, embedding service or database is needed.
