# Read one saved program without a desktop

Use the [opt-in reader image](ghidra-reader.md) with a reachable, authorized
Ghidra Server. First find the file by browsing, then verify a name or
annotation saved in that program. Use the shell for individual reads or the
stdio MCP server to keep two programs open while you work.
Use [export](ghidra-export.md) to capture the complete listing in one
session with a verified manifest, without a loop of CLI page requests.
Use the [verbose export](ghidra-verbose-export.md#export-a-saved-program-from-a-ghidra-server)
for everything about a program, with its decompiled C, callers and types.
Without a server, an agent can [read a local
project](ghidra-local.md#read-a-local-project-with-an-agent).

The pilot targets Linux x86-64, Ghidra 12.2 on both sides, a read-only
username and password, and a server certificate that is checked. It reads
the **current saved revision** of one exact path. If revision 4 has been
replaced by revision 5, asking for 4 fails. A different product version
stored under a different folder has its own path and Ghidra revision.
The reader neither upgrades the project nor starts automatic analysis.

## Configure a source

1. Ask the server administrator for the advertised host, base port,
   PEM certificate or CA of the server, a read-only account and a known saved
   annotation to check. Confirm the container can reach the server's
   advertised addresses and required ports. A typical test setup needs
   the base port and the next two. A container's own loopback is local
   to the container.
2. Create a dedicated directory outside the checkout for these regular
   files. Give only the reader's host user access. Put the verified
   certificate in `ca.crt` and the single-line password in `password`.
   Leave out `ca.crt` only if a public authority issued the server's
   certificate. See [server certificates](#server-certificates).
   Use a secret manager or editor. Keep the password out of arguments,
   prompts and image layers. A final newline is allowed.
3. Save the following shape as `server.json`. Replace the example values.
   Choose a stable, non-secret `id` for each source and never reuse it for
   another server. Use an IPv4 address or DNS name without a scheme.

```json
{"id":"weather-lab","host":"ghidra.example.invalid","port":13100,"username":"viewer"}
```

Use the Bash session from the transfer guide with `image` set to its
verified ID or tag. Set `READER_SETTINGS` to the absolute path of the
dedicated directory. The `:Z` option relabels it for private use.
Run readers sequentially or use a separate dedicated settings directory
for each simultaneous container. Limit network access to the authorized
service. No Internet service is required at runtime.

For a component install, keep the `reader` array from its guide for
Docker or rootless Podman. For a standalone Podman archive, set up
that array and list the repositories as follows.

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
By default the upstream bridge loads tools lazily and lists only some
of them at first. So the reader starts it with `--no-lazy` and checks
that every tool it needs is listed with the expected inputs. A missing
tool stops the read with `BRIDGE_INCOMPATIBLE`.

## Server certificates

The reader always checks the certificate of the server, and no option
turns that off. With `ca.crt`, it trusts only what that file holds.
Without it, it trusts the public authorities that the image and its Java
trust. Most Ghidra Servers have a certificate of their own or of the
site, and then the reader stops with `CERTIFICATE_NOT_TRUSTED`.

If nobody can send you the certificate, take it from the server. Its
second port, the base port plus one, speaks TLS:

```bash
openssl s_client -connect ghidra.example.invalid:13101 < /dev/null 2> /dev/null \
  | openssl x509 > ca.crt
openssl x509 -in ca.crt -noout -subject -enddate -fingerprint -sha256
```

The certificate must also be for the `host` in `server.json`. If you
connect with an IP address or another name than the certificate has, the
reader stops with `CERTIFICATE_NOT_TRUSTED` too. Use the name that
`openssl x509 -in ca.crt -noout -ext subjectAltName` prints.

Compare the fingerprint with the administrator before you use the file.
Until then you only know that you talk to the same server each time. A
server without a configured keystore makes a new certificate when it
starts, so the file can stop working after a restart. Ask for a fixed
keystore (`ghidra.keystore` in `server.conf`).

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

Choose an entry with `kind` equal to `program` and use its `path`.
Upstream 7.1.0 returns `//name` for a file at the repository root, and
the reader rewrites it to `/name`. Check `source.server`,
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

For a client that takes a command and an argument list, use the engine
in `${reader[0]}` (`docker` or `podman`) as the command. Expand shell
variables and pass each argument from `run` through `mcp` individually,
including the same user mapping and settings mount. This default launch
exposes six operations through MCP `tools/call`. Each advertises an input
and output schema.
Use [`mcp --with-data`](ghidra-data.md) to add two read-only tools for
saved data definitions and named C structure and union layouts.
`mcp --research` turns on an experimental research mode. It adds
`struct_layout` from that page and three tools that [find
functions](#find-functions), also from a crash trace. It allows four open
programs. See [research mode](#research-mode).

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
It never infers which program a caller meant. Upstream `switch_program`
fails in headless mode, which keeps no current program, so every call
names its program. A program handle expires on close or disconnect.
Start another reader for another repository or
for files with the same basename. End the session by closing stdin.

Upstream `close_program` saves changes by default, and upstream
`import_file` runs automatic analysis by default. The saved-program
reader never calls `import_file` and does not rely on upstream defaults.
It sends `save=false` on every close and `auto_analyze=false` on every
open. It also requires the opened program to report read-only, with no
automatic analysis run during the open.

## Follow a function listing without repeating a page

Use [the export command](ghidra-export.md) for a whole saved listing.
For interactive reads, start SPT `functions` at offset zero. Keep one
position per open program. The limit is **1–20**. A request for 5,000
rows returns `INVALID_ARGUMENT` and no page.

| Request for 41 listed functions | Rows received | `page.offset` | `page.next_offset` |
|---|---:|---:|---:|
| First, limit 20 | 20 | 0 | 20 |
| Second, limit 20 | 20 | 20 | 40 |
| Last, limit 20 | 1 | 40 | `null` |

`page.offset` echoes the current request. Sending that value again
replays the same page on an unchanged program. Use `page.next_offset`
to advance. An exact multiple can end on a full page with a null continuation.
A client once read the echoed offset as a row count. It requested the
same page again and again until the backend failed. This is why SPT adds
`next_offset` and checks every continuation.

1. Check the [result status](../contributing/ghidra-results.md), selected
   source and revision. Require the requested offset and limit, a stable
   listing total and the expected number of records.
2. Stage a page once. A retry for the same source and offset must agree
   with the first result. Never append a replay. Check strictly increasing
   numeric addresses across the entire listing.
3. If a continuation exists, require it to equal the requested offset plus
   the number of returned records and to move forward. Stop on a mismatch.
   At JSON null, require exactly `page.total` unique records. Keep the prior
   complete result if any check fails.

### Use an existing Python MCP session

For an application that already controls an initialized SPT MCP session, the
[listing client](../../commands/listing_client.py) can take over the walk.
Use Python 3.11 with the reader dependencies, the matching source tree on
the Python path and a dedicated session. The caller owns that session and
must close its transport even on failure.

```python
from commands.listing_client import complete_listing


async def verify_saved_label(session):
    async with complete_listing(
        session, server="example", repository="Weather",
        program_path="/v1/temperature", revision=4,
    ) as rows:
        return [row["address"] for row in rows if row["name"] == "read_temperature"]
```

Use the server ID from the mounted configuration. The example names match
the [sample response](../contributing/ghidra-results.md). Substitute a real
selection and a known name. Process the iterator inside the context. The
client spools the listing to a temporary file, validates every page and
confirms the handle closed before exposing the first row. An empty listing
can be valid. For persistent search use the complete export and its receipt.

With 41 rows, expect requests at 0, 20 and 40. A lost response to the
second call can produce 0, 20, 20, 40 with exactly 41 rows exposed. The
client retries only unanswered `functions` calls that raise `TimeoutError`,
at most twice across the whole walk. A tool error, conflicting content,
missing `next_offset`, repeated address or unexpected total aborts the walk.
Opening and closing are never retried. Discard the session on failure.

Catch `commands.listing_client.ListingError` for a failed walk. Its
`verified_rows` counts only fully checked and staged pages in rows. A bad
second page leaves 20 verified rows. A conflicting close after 41 rows
reports 41 and still exposes no results. Use the number for diagnostics
only. MCP tool failures surface as `TOOL_ERROR`. Other SDK failures,
including SDK-specific timeout exceptions, stop with `SESSION_FAILED`.
Only a Python `TimeoutError` on a page is eligible for another call.

The default limits are 60 seconds per call and 1,800 seconds for the walk,
plus at most one bounded cleanup attempt. Adjust `call_seconds` and
`walk_seconds` to positive integer seconds for the selected job. Enforce
an outer deadline for transport shutdown. A new invocation starts at zero.
Bound retries across invocations in the scheduler. Keep the last successful
result available while handling a failed attempt.

### For clients migrating from Bethington 7.1.0

The underlying `find_functions` returns the requested `offset`, `limit`,
`count` and `total`. SPT adds the continuation. For example, the first
5,000 inventory rows from an upstream request at zero still say
`offset=0`. After validating the count against the actual rows and
checking that more remain, the next request starts at 5,000. An
unchanged offset in a response can be a correct echo. Compare the
**next outbound request** with the previous request when diagnosing a loop.

For a hypothetical 14,027-row upstream listing, the second page happens to
have both `offset=5000` and `count=5000`. The last has `offset=10000`
and `count=4027`. Checking the echo against the limit cannot detect the
end. An exact multiple can finish with a full page too.

Upstream `find_functions` walks and sorts every function in the program
on each call, then returns one page. Each call pays for the full walk
and sort, whatever the page size. So walking a big program in small
pages takes roughly quadratic time. Allow for this in deadlines.

Upstream `get_functions` is a separate detail lookup. Its limit is 20
addresses. A larger request can return `truncated=true` with both
`requested` and `count` equal to 20. [SPT checks the original address
list](../../commands/ghidra_reader/wire.py) and never uses a truncated
reply as complete. It [asks again in smaller
batches](../../commands/ghidra_reader/rebatch.py), down to one address,
and checks that the pieces add up to the original list.
MCP tool discovery uses a separate cursor. Never use that cursor to
page through a program.

### Research mode

`mcp --research` is an experimental option, off by default. It is for
debugging and for understanding a program. Tools that follow calls and
data are planned. These things change for you:

- **Three tools are added:** `program_info`, `find_function` and
  `at_address`. See [find functions](#find-functions).
- **`struct_layout` is listed.** It is the tool that
  [`--with-data`](ghidra-data.md#struct_layout) adds, with the same schema
  and the same replies.
- **Four programs can be open**, not two. Their file names must differ,
  because answers name a program by its file name. A second program of
  the same name gives `DUPLICATE_NAME`.
- **Java gets 2048 MB of memory**, not 768. Set another size from 512 to
  32768 with `--heap-mb`. That option also works without `--research`.
- **Give `/tmp` 1 GB.** When it is full, Ghidra can leave out matches
  without a word, also after there is room again. If an answer says
  `short_scan`, make room, then close the program and open it again.
- **Startup is stricter.** The bridge must offer the 19 upstream reads
  that this mode pins for its tools, also those that no tool uses yet. Each must be marked read-only and not
  destructive, and have the exact input schema this reader was written
  for. Otherwise the session stops with `BRIDGE_INCOMPATIBLE`.
- **Each open program is watched more closely.** Ghidra gives every open
  program a change token. The reader takes it when it opens the program.
  It compares it after each call that reads that program, and `programs`
  compares it for every open program. If it moved, or if the program has
  unsaved changes, the session ends with `UNSAFE_WORKING_COPY`.

```bash
research=("${reader[@]/size=768m/size=1g}")
"${research[@]}" -i "$image" mcp --research
```

If you limit the container's memory, allow at least 5 GB. In a test,
four large programs with 102,060 functions in all needed 3.8 GB. That
includes 0.5 GB for `/tmp`.

Leave the option out for normal work. You can combine it with
`--with-data`.

**Without a server:** `mcp --research --local-project DIR` gives the same
tools for a Ghidra project on your disk. See [read a local
project](ghidra-local.md#read-a-local-project-with-an-agent).

### Find functions

These tools need `mcp --research`. Open the programs first with
`open_program`, and use the handles that it returns.

| You want to | Tool | Smallest arguments |
|---|---|---|
| Know where a program is loaded, its processor, and which open library an import comes from | `program_info` | `{"program_id":"HANDLE"}` |
| Find a function when you know its name or a part of it | `find_function` | `{"program_ids":["HANDLE"],"query":"vault_o"}` |
| Turn a crash or stack trace into functions | `at_address` | `{"frames":[{"module":"libvault.so","offset":"0x11e0"}],"modules":[{"name":"libvault.so","program_id":"HANDLE"}]}` |

How to read each answer:

- `answer` is `none` only when nothing matched and nothing was skipped.
  `unknown` says what was skipped, and why.
- `detail` is `brief`, `standard` or `full`. It changes how much you see,
  not the facts or the ids. `searched.left_out` counts what is left out.
  For `at_address`, `full` is the same as `standard`.
- When there is more, `more.next` is the complete next call. Make it as it
  is.
- An `id` such as `function:001013e0` works only with its program. Keep
  the two together.
- When one of several programs fails or takes too long, `unknown` names
  it, and you still get the rows of the others.

#### program_info

It gives the image base, the processor (`language`), the counts, the
limits of this session and the loaded segments. `access` is `r-x` for
code. After loading, `.got` can be shown as `r--`, although the file says
that it is writable. The list `imports` has each imported function that
another open program defines:

```json
{"program": "relayd", "name": "vault_open", "to_program": "libvault.so", "method": "name", "to_address": "001013e0"}
```

**The match is by name only.** Ghidra's list does not say which library an
import comes from. It also lists a constructor of a library that no other
file can use, and does not mark it.

- **`library_not_open`** in `unknown` means that no open library defines
  some imports. `full` lists them, without `to_program`. Open their
  library too. With `not_read`, an open program could not be read, and it
  may be the one.
- **`is_candidate`** marks a program that is an executable. For it Ghidra
  lists every global function, also those that no library can use. So this
  import does not count as found.
- **`ambiguous_name`** means that two open libraries define the name, and
  you get both. Or one library has two versions of it, and then
  `to_address` is missing.
- **`linker_name`** is there for C++. It has the class and the types.
- **Imported data, such as `stderr`, is not in the list.**

The counts differ on purpose. `listed_function_count` is what
`find_function` can search: the functions and the imports.
`function_count` also has Ghidra's placeholders for the imports.

#### find_function

It searches the names in one to four open programs. `mode` is `contains`
(the default), `prefix` or `exact`. **`exact` follows the case. The other
two ignore it.** The text is not a pattern. Leave `query` out to list all
functions. `sort` is `address`, in the order of `program_ids`, or
`references`, with the most references first.

**`references` counts more than calls.** Tables, debug data and the start
of the program count too. A call through a stub counts for the stub, which
has its own row. So the first row is not always the function that is
called most.

```json
{"program": "libvault.so", "id": "function:001013e0", "name": "vault_open", "references": 3}
```

One name can have three rows, and only one of them has the code:

| Row | What it is |
|---|---|
| No mark | The function itself |
| `is_thunk` | A stub that only jumps to the function |
| `is_external` | An import. The code is in another library. It has no count, so it comes last |

**A function can have more than one name.** Ghidra shows one of them. If
only another one matches, the row has the name that Ghidra shows, and
`aliases` has the names that match:

```json
{"program": "libone.so", "id": "function:00101120", "name": "real_fn", "aliases": ["alias_fn"], "references": 3}
```

These other names come from the list of exports, so a name that is not
exported can still be missing.

**A name has no class or namespace.** Search `run`, not `A::run`. For C++,
`full` often shows the whole name in `plate_comment`. A linker name such as
`_ZN5Arena3runEv` finds only exported and imported functions, so
`unknown` then has `linker_name`. A function in an overlay has an
`address` instead of an `id`, with `ambiguous_space` in `unknown`.

A signature is Ghidra's guess unless the file has debug data.
`undefined f(void)` does not mean that the function takes no arguments.

#### at_address

Copy up to 64 frames from the trace, the innermost first. Give each open
program once in `modules`, with the name that the trace uses.

| The trace shows | Give for each frame | Also give |
|---|---|---|
| `libvault.so+0x11e0`, or `./libvault.so(+0x11e0)` | `module` and `offset` | Nothing |
| `0x7c82f007c1e0`, from a library or a position-independent program | `address`, and `module` if the trace has it | `load_base` in `modules` |
| `0x401136`, from a program with a fixed address | `address` | Nothing |
| `#1 0x7c82f007c1df in f (/lib/libvault.so+0x11df)`, from AddressSanitizer | `module`, `offset` and `address` | Nothing |
| An address that Ghidra shows | `address` | `load_base`: the `image_base` of `program_info` |

**If the trace has both the offset and the address, give both.** For a
program with a fixed address, some traces print the whole address as the
offset. The address then decides. If the two do not fit together, the
frame gets `needs_load_base`.

**`load_base` is the lowest address of the file in `/proc/PID/maps`.** For
a core dump, `info proc mappings` in gdb shows the same. Do not take it
from `info sharedlibrary`, which shows where the code starts. The base in
a kernel log line such as `libvault.so[7c82f007c000+1000]` can also be
that of the code only. A base that is not at the start of a page is not
used.

In `./libvault.so(vault_put+0x4a)` the offset counts from the function,
not from the file. Do not give it as `offset`.

```json
{"program": "libvault.so", "frame": 3, "id": "function:001017b0", "name": "vault_compact",
 "function_offset": "0x62", "address": "00101812", "kind": "return", "signature": "undefined vault_compact(void)",
 "call": {"address": "0010180d", "instruction": "CALL 0x00101710"}}
```

- **`frame`** counts from 0 in the list that you sent.
- **`kind` says how the address was read.** Apart from the innermost
  frame, a trace holds return addresses, the place after a call. The tool
  looks up the byte before it, so a call at the end of a function does not
  name the next function. `call` is the call that ends there. It shows
  that the address can be a return address, not that this call was made.
- **Leave `kind` out of your frames.** The tool then decides from the
  code. A frame that you call `return` but where no call ends becomes
  `fault`.
- **`fault` in a later frame** means that no call ends there. That is
  normal for the frame that a signal handler interrupted. Otherwise the
  load base or the file is probably wrong.
- **The first frame has no `kind`** if a call ends there. Its code can have
  failed right after the call, or it can be a return address.
- **`other`** is the function that the other reading gives, if the two
  differ. Look at it for the frame below a signal handler. If you know that
  this frame failed, give it `kind` `fault`.
- **`function_offset` counts from the start of the function.** It can be
  negative. The compiler moved a part of the function, such as
  `parse.cold`, and Ghidra counts it as the same function.
- **`is_linker_stub`** means that the address is in the stub that jumps to
  the named function, not in that function.
- **`part_of`** names the whole function for a part with a name of its own,
  such as `parse.part.0`. It goes by the name only.
- The call check works for x86 programs. For others `unknown` says
  `not_searched`.

A frame that cannot be placed is in `unknown` with its number, and the
other frames stay:

| `reason` | What to do |
|---|---|
| `needs_load_base` | Give `load_base` for that module, or an `offset`. If you gave them, check them: the base is not at the start of a page, or the offset and the address do not fit together. For a large program with a fixed address give the `address` |
| `library_not_open` | The module is not in `modules`. Open it if you need it |
| `outside_program` | The address is not in the program. Check the load base and that it is the same build |
| `no_function_at_address` | The address is in the program, but Ghidra has no function there |
| `ambiguous_name` | Two of the programs have this address, or the frame has only an `offset` and there are several modules. Give `module` |
| `ambiguous_space` | Two overlays share this address |
| `not_searched` | The frame has no `offset` and no `address`, or its text is not a hexadecimal number, such as `(nil)`. `unknown` shows the text |
| `not_read`, `upstream_error` | The program could not be read. `unknown` also has a gap for the program |

**The open program must be the file that crashed.** Another build has
other addresses, and the answer can then be wrong without a word. Compare
the build ID or the checksum.

## Interpret failures and coverage

Check the [structured result contract](../contributing/ghidra-results.md)
before storing anything. One object is available in `structuredContent`
and as equivalent JSON text. `partial` and `error` set MCP `isError`
and withhold all rows. CLI reads exit 1 on those results. A `truncated`
list keeps its rows without `isError`, and the CLI exits 1 on it too.
Older readers failed such a list with an error, so a caller that checks
only `isError` must now also check `status`. Invalid CLI
syntax is handled by the argument parser. A failed MCP startup returns a
short diagnostic on stderr and exits before exposing tools.

| Code | Action |
|---|---|
| `CONFIG_INVALID` | Check the filenames, settings keys, file permissions and format. |
| `BACKEND_FAILED`, `BRIDGE_INCOMPATIBLE`, `UNEXPECTED_SESSION` | Check `doctor` and the selected versions. Rebuild only from a reviewed profile. |
| `LOGIN_REFUSED` | The server refused the account or the password. Ghidra does not say which. The first password of a new account, or one that an administrator reset, works for a day only. Change it in the Ghidra desktop application, because the reader cannot. |
| `CERTIFICATE_NOT_TRUSTED` | See [server certificates](#server-certificates). |
| `SERVER_NOT_FOUND` | The host name cannot be resolved inside the container. |
| `CONNECTION_FAILED`, `TIMEOUT` | Check the host, the three ports and the network, and that `ca.crt` holds a PEM certificate. `--backend-log` keeps Ghidra's own message. |
| `INVALID_ARGUMENT`, `REPOSITORY_NOT_FOUND`, `UNKNOWN_PROGRAM` | Correct the input. Use canonical paths with no repeated separators, dot segments or trailing slash. List current handles. |
| `DUPLICATE_NAME`, `PROGRAM_LIMIT`, `OTHER_REPOSITORY` | Close a handle or start a separate session. The limit is two programs per reader, or four with `--research`. Open programs need different file names, because upstream names a program in its replies by the file name only. |
| `REVISION_MISMATCH`, `PROGRAM_MISMATCH`, `UNSAFE_WORKING_COPY` | Recheck the saved revision and checkout state with the owner. Never silently substitute the latest revision. |
| `BUSY` | Only for research tools. Another call was still running after 5 seconds. Nothing was read. Ask again. |
| `BRIDGE_GAVE_UP` | Only for research tools. The bridge stopped waiting for Ghidra twice, so the session has ended. Restart the client. |
| `UNSUPPORTED_ADDRESS_SPACE` | The program uses more than one address space, which this reader does not read. The reader closed it without saving. Other handles stay open. |
| `INCONSISTENT_RESULT` | The requested listing could not be verified. Preserve the previous complete result. Check `error.reason`. |
| `UPSTREAM_FAILED` | Upstream reported a failure. Discard the read and check `error.reason`. If `error.session` is `open`, the other handles still work. If `/tmp` was full, make room, then close the program and open it again. |
| `SESSION_FAILED`, `SESSION_ENDED`, `DISCONNECT_FAILED`, `CLOSE_FAILED`, `CANCELLED` | Discard the interrupted read. Check the path and permissions, restart the client, browse and reopen with the same selection. |

Every error returned by a tool call carries `error.session` and, where
known, a fixed `error.reason`. A CLI error line from a reader that failed
outside a call, such as `CONFIG_INVALID`, has no session to report.
See [what an error says](../contributing/ghidra-results.md#what-an-error-says).

| `error.reason` | What it means |
|---|---|
| `mcp_tool_error`, `invalid_envelope` | The bridge set the MCP error flag, or sent no valid flag. |
| `provider_error`, `provider_status` | The reply held an error object or a failure status. A status that says the reply was cut short gives `upstream_truncated` instead. |
| `provider_timeout` | The reply said the work timed out. The session ends, because the work may still run. |
| `nested_marker` | One row in the reply was marked as failed or cut short. |
| `upstream_truncated`, `response_too_large` | Even one row or one address came back cut short or over 8 MiB. The code is `UPSTREAM_FAILED` if upstream said so through its status, else `INCONSISTENT_RESULT`. |
| `invalid_json`, `invalid_response`, `validation_failed` | The reply was not valid JSON, or failed the reader's checks. |
| `timeout_exception` | The call timed out. The session ends, because the call may still run upstream. |
| `connection_reset`, `connection_error`, `io_error`, `unexpected_exception` | The link to the bridge failed. The session ends. |

After any uncertain upstream state the reader stops accepting new reads:
a timeout, a lost connection, an unknown failure, a reply about another
program, a recheck that fails, or any error from the upstream step that
opens the project, opens a program or closes a program, including a
reply that fails a check. After an error
in any other answered reply, the reader checks every open program
against its pinned saved revision. If they all match, the session stays
open (`error.session` is `open`).
`repositories` and `browse` cannot page. When upstream cuts their list
short, they return the rows with status `truncated` and an unknown
total. Never treat such a list as complete.

A `functions` page covers the address-sorted function listing only. `page.total` can
differ from `page.function_count`. `page.import_count` is measured
separately. Comparing counts cannot establish which imports are functions.
This interface does not describe all globals, structures, call edges,
overlays, external locations or dynamic binding. No desktop, local copy
of the original binary, embedding service or database is needed.

### Keep raw backend output for yourself

Java and bridge output can hold paths, names and request details, so the
reader drops it by default. To keep it while you look into a failure,
add `--backend-log /artifacts/NAME` to `mcp`, `repositories`, `browse`,
`read` or `export`, and mount a private directory at `/artifacts`.
The reader creates a new file with mode 0600 and refuses an existing
name. Each line starts with `backend-out`, `backend-err` or
`bridge-err`. The file stops at 8 MiB, and a last line counts the bytes
it did not keep. If a write fails, for example on a full disk, the
reader stops writing but goes on reading the output, so the read itself
is not affected. `export-verbose` has this option too. Its file holds
Ghidra's output as it is, without those line starts and without a limit.
Nothing from these files reaches a reply, the progress stream or
a diagnostic report. Use a new name for each run. The reader does not
rotate or delete these files: delete each one when you are done, keep
none longer than your local retention policy allows, and never share
one unread.
