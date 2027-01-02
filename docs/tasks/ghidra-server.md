# Read one saved program without a desktop

Use the [Ghidra reader image](../images/ghidra-reader.md) with a reachable, authorized
Ghidra Server. First find the file by browsing, then verify a name or
annotation saved in that program. Use the shell for individual reads or the
stdio MCP server to keep two programs open while you work.
Use [export](ghidra-export.md) to capture the complete listing in one
session with a verified manifest, without a loop of CLI page requests.
Use the [verbose export](ghidra-verbose-export.md#export-a-saved-program-from-a-ghidra-server)
for everything about a program, with its decompiled C, callers and types.
Without a server, an agent can [read a local
project](ghidra-local.md#read-a-local-project-with-an-agent).

This works on Linux x86-64, with a read-only username and password, and a
server certificate that is checked. The image has Ghidra 12.2, which
connects only to a Ghidra Server of version 12.1 or newer. For an older one,
see [an older server](#an-older-server). It was tested
with a server of version 12.2. It reads
the **current saved revision** of one exact path. You don't need to know its number: every
answer names the one that it read. If you ask for revision 4 and it has been
replaced by revision 5, that fails. A different product version
stored under a different folder has its own path and Ghidra revision.
The reader starts no automatic analysis and saves nothing. It also changes
nothing about the account: the server's log shows the sign-in, and that is all.
If an older Ghidra
saved the program, Ghidra 12.2 converts it in memory each time the reader
opens it, and disassembles it again. In a test with 53,000 functions that
took 83 seconds, and 6 once Ghidra 12.2 had saved the program. An update of
the server does not convert its programs. To do it once, check the program
out in Ghidra 12.2, save it and check it in. Older versions of Ghidra cannot
open that new revision, only the ones before it.

## Configure a source

1. Ask the server administrator for the advertised host, base port,
   PEM certificate or CA of the server, a read-only account and a known saved
   annotation to check. Confirm the container can reach the server's
   advertised addresses and required ports. A typical test setup needs
   the base port and the next two. A container's own loopback is local
   to the container.
2. Run this in a terminal, on the machine where the reader runs. It needs
   Python 3.12, Docker and the image:

   ```bash
   python3.12 mcp-servers/ghidra_login.py
   ```

   It asks for the server, the account, the certificate and the password.
   The password is not shown while you type. It then signs in, and stores
   the login only if that works. No file in your home folder has it.
   Run it again to change the password: Enter keeps the other answers, and `q` leaves it.

Set up the `reader` array and list the repositories.

```bash
image=registry.internal/security-platform/spt-ghidra-reader:latest
reader=(docker run --rm --pull=never --read-only
  --user "$(id -u):60999" --cap-drop=ALL
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g
  -v "spt-ghidra-$(id -u):/run/spt:ro")
"${reader[@]}" "$image" repositories
```

Keep the group `60999` in `--user`. Only that group may read the login.
Your own user still owns what an export writes. With rootless Docker, use
`--user 0:60999`.

Expect `status` equal to `ok` with repository names under `data.rows`,
or `empty` for an empty listing. The image starts a private Java backend,
discovers and checks the pinned MCP bridge and authenticates once per
invocation. The bridge receives a local session token. The remote
credential goes to the backend through its child environment.
By default the upstream bridge loads tools lazily and lists only some
of them at first. So the reader starts it with `--no-lazy` and checks
that every tool it needs is listed with the expected inputs. A missing
tool stops the read with `BRIDGE_INCOMPATIBLE`.

## Where the login is kept

The login is in a Docker volume, `spt-ghidra-` and your user number. It is
not encrypted. A server that starts again by itself, with nobody there to
type a password, needs a key that is always at hand, and then so has
everyone else who can read the machine as root.

| Who | Can they read the password? |
|---|---|
| Another user of the machine, without Docker | No |
| A program or AI agent that runs as you, without access to Docker | No. The reader runs with your user number but another group, so Linux does not let your other programs look into it. It also writes no core dumps |
| Someone with a copy or a backup of your home folder | No |
| Everyone who may use Docker on this machine, and root | **Yes.** Access to Docker is as good as root. If you can run `docker` without `sudo`, so can every program of yours that is not kept from it, for example by a sandbox |
| Someone with the disk, or a backup of the whole machine | **Yes**, unless the disk is encrypted |
| Any program that runs as you, with rootless Docker or Podman | **Yes**, because their storage is yours |

This is about the time after the setup. While you type the password, a
program that runs as you could still catch it, for example by watching the
terminal, or by changing SPT's files before you run them. So stop programs
that you do not trust first.

Use an account that may only read, and do not give an agent access to
Docker. `docker volume prune --all` deletes the login when no container uses
it. Then run the setup again. These options of `ghidra_login.py` help:

| Option | What it does |
|---|---|
| `--from FOLDER` | Takes `server.json`, `password` and `ca.crt` from a folder, checks them, and offers to delete the readable `password`. When the server cannot be reached, it stores them without a check, but never in place of a login that SPT has |
| `--name NAME` | Stores a further login. Use the name in `-v NAME:/run/spt:ro` |
| `--network NAME` | Signs in from this Docker network, for a server that only it reaches |
| `--remove` | Deletes the stored login |

### A folder instead

For Podman, or when another program such as a secret manager supplies the
login, mount a folder in its place with `-v "$settings:/run/spt:ro,Z"` and
`--user "$(id -u):$(id -g)"`. It holds:

- `password`: only the password, on one line;
- `ca.crt`: the certificate, unless a public authority issued it;
- `server.json`, in this shape. Choose a stable `id` for each server, and never
  use it for another one.

```json
{"id":"weather-lab","host":"ghidra.example.invalid","port":13100,"username":"viewer"}
```

Every program that runs as you can read that password. If other users can
read it too, or can change the settings, the reader stops with
`PASSWORD_EXPOSED`. `chmod 700` on the folder is enough. Docker Desktop can
show a folder of Windows as open to everyone, so use the stored login there.

### A name that only your machine knows

A container asks the network for names, and does not see the `/etc/hosts` of the machine. If the sign-in
does not find the server but your machine does, `ghidra_login.py` stores the server's IPv4 address
with the login, and says so. The certificate is still checked for the name. SPT
uses the address only while the container cannot find the name itself. If the server moves, run
`ghidra_login.py` again.

- In a folder, add the address to `server.json` yourself: `"address":"192.0.2.10"`.
- It does not help if the server sends its clients on to another name (`-ip` in its `server.conf`), because Java then
  knows only the name that you gave. Give that other name as the name of the server, or put both into your DNS.
- Java accepts no certificate for a name with an underscore. Use another name of the server, or its
  address, and its certificate must have that one.

## Server certificates

With the Ghidra of the image, the reader always checks the certificate of
the server, and no option turns that off. With `ca.crt`, it trusts only what that file holds.
Without it, it trusts the public authorities that the image and its Java
trust. Most Ghidra Servers have a certificate of their own or of the
site, and then the reader stops with `CERTIFICATE_NOT_TRUSTED`.

If you [put in a Ghidra before 12.2](ghidra-replace.md), it does not check who
issued the certificate without `ca.crt`, so always give the certificate there.

If nobody can send you the certificate, answer `server` when
`ghidra_login.py` asks for it. It shows the fingerprint of the certificate
that the server has, and goes on only when you say that it is the right one.
For a folder, take it yourself. The server's second port, the base port
plus one, speaks TLS:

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

## An older server

You do not have to update the server to read it. Two things stand in the way,
and each has its own fix:

| Server | Its version | The certificate that it makes itself |
|---|---|---|
| 12.1 or newer | Works with the image as it is | Names its host |
| 12.0.3, 12.0.4 | Needs Ghidra 12.0.4 in the image | Names its host |
| 9.0 to 12.0.2 | Needs Ghidra 12.0.4 in the image | Names no host, so the reader refuses it |

**The version.** The reader says `SERVER_VERSION_UNSUPPORTED`. [Put Ghidra
12.0.4 into the image](ghidra-replace.md), not the version of the server:
Ghidra 12.0.4 still connects to servers from 9.0 on, by its source code, and SPT
needs 12.0 or newer for exports. It was tested with servers of 10, 11 and 12.0.

**The certificate.** The reader checks it first, so you can see
`CERTIFICATE_NOT_TRUSTED` before anything about the version, also with the right
`ca.crt`. No host name helps then, because the certificate has none:

```bash
openssl x509 -in ca.crt -noout -subject -ext subjectAltName
```

If that prints only `CN = GhidraServer`, the administrator of the server gives it a
certificate for its name. This changes no program and no account:

1. On the server, make a key with the server's own Java. Replace `GHIDRA_HOST` with the name that
   the reader uses, and `ADDRESS` with the server's IPv4 address. It needs both: without the
   option `-ip`, the server sends its clients on to its address.

   ```bash
   keytool -genkeypair -keystore server.p12 -storetype PKCS12 -alias server \
     -keyalg RSA -keysize 2048 -validity 825 -dname "CN=GHIDRA_HOST" \
     -ext "SAN=DNS:GHIDRA_HOST,IP:ADDRESS" -ext KU=digitalSignature,keyEncipherment -ext EKU=serverAuth
   ```

   It asks for a new password for the file.
2. Put `server.p12` where only the server's account can read it. In `server/server.conf`,
   take the `#` off the two lines with `-Dghidra.keystore=` and `-Dghidra.password=`, and add
   the full path of the file and its password. Only the server's account may read `server.conf` then.
3. Restart the Ghidra Server, and take the new `ca.crt` as [above](#server-certificates).
   This certificate ends after 825 days. Then do these steps again.

This was tested with servers of 10 and 11. A program that an older Ghidra saved is converted
in memory only, as the start of this page says, so the server keeps it as it is. Bookmarks
are the one thing that an [export](ghidra-verbose-export.md) leaves out.

## Find and check the exact file

Replace the example repository and folders with the values
reported by your server. Quote paths that include spaces.

```bash
"${reader[@]}" "$image" browse --repository Weather
"${reader[@]}" "$image" browse --repository Weather --path /products
"${reader[@]}" "$image" browse --repository Weather --path /products/v1
"${reader[@]}" "$image" read --repository Weather \
  --path /products/v1/temperature --offset 0 --limit 10
```

Choose an entry with `kind` equal to `program` and use its `path`.
Upstream 7.1.0 returns `//name` for a file at the repository root, and
the reader rewrites it to `/name`. Check `server`,
`repository`, `program_path` and `revision` in `data.source` of the
function page. Compare a known saved `plate_comment`, name and address. If the
annotation is later in the listing, repeat the read with the `offset` in `next`.
Stop when `next` is null. Confirm `data.total` rows in strictly increasing numeric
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
including the same `--user` and the mount of the login. Each tool advertises
its input schema. Every answer has [the same seven keys](answers.md), and the
reader checks what it found against a full schema before it sends it.

These six tools open programs and list functions. The server also has
tools that [find functions](ghidra-research.md), also from a crash trace,
and that read [saved data and structure layouts](ghidra-data.md).

| Tool | Example arguments | Result and next step |
|---|---|---|
| `repositories` | `{}` | Choose a visible repository by exact name. |
| `browse` | `{"repository":"Weather","path":"/products/v1"}` | Folders, programs and other files. Start at `/`. Use the full path from the program row. |
| `open_program` | `{"repository":"Weather","program_path":"/products/v1/temperature"}` | Opens the newest saved revision, or the one in `revision`. Returns one opaque `program_id` after checking the working copy, read-only state, name, metadata and saved revision. |
| `programs` | `{}` | Inspect open handles and counts. Keep a separate handle for each program. |
| `functions` | `{"program_id":"HANDLE","offset":0,"limit":10}` | Substitute the returned handle. Use limits 1–20. Go on with `next` until it is null. |
| `close_program` | `{"program_id":"HANDLE"}` | Discard without saving. A closed handle cannot be reused. |

For linked programs, open up to four in **one repository** with distinct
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

## Ask from a program

The [always-running server](mcp-servers.md#add-your-ghidra-server) has each tool also as an address without MCP. Send a
`POST` with the arguments of the tool as JSON and the token of the setup, from the same machine:

```bash
header="Authorization: $(jq -r .Authorization ~/.config/spt-mcp/headers.json)"
client=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
curl --noproxy '*' -H "$header" -H "Mcp-Session-Id: $client" -H 'Content-Type: application/json' \
    -d '{"repository": "Weather", "path": "/products/v1"}' http://127.0.0.1:8802/v1/browse
```

The answer is the same as that of the tool, in [the one form of all answers](answers.md). Its `data` has `rows`, and `source` or
`programs` say which saved programs they are from.

- **Open programs belong to a client.** Choose one name of 32 hexadecimal digits for `Mcp-Session-Id` and send it with every
  call. A site with several users takes one name for each. All who send no name share four programs.
- **A `program_id` stays the same** for the same program and revision until the server starts again. `UNKNOWN_PROGRAM` has
  `retry` `restart`: call `open_program` again.
- **After 100 seconds a call that is not done answers `STILL_WORKING`,** with `retry` `same`. The work goes on. Send the same call
  again to wait for it.

| HTTP status | When |
|---|---|
| 200 | An answer |
| 400 | The question is wrong, such as an argument or a revision that is not the current one |
| 404 | No such repository, path, revision or open program |
| 500 | Ghidra reported a failure, or its answer failed a check |
| 503 | Ghidra starts, is busy or cannot sign in. `error.code` says which |
| 504 | Ghidra did not answer in time |

## Follow a function listing without repeating a page

Use [the export command](ghidra-export.md) for a whole saved listing.
For interactive reads, start SPT `functions` at offset zero. Keep one
position per open program. The limit is **1–20**. A request for 5,000
rows returns `INVALID_ARGUMENTS` and no page.

| Request for 41 listed functions | Rows received | `next` |
|---|---:|---|
| `offset` 0, `limit` 20 | 20 | The same arguments with `offset` 20 |
| `offset` 20, `limit` 20 | 20 | The same arguments with `offset` 40 |
| `offset` 40, `limit` 20 | 1 | `null` |

An exact multiple can end on a full page with `next` null.

1. Check the [status](answers.md), the selected
   source and revision. Require a stable
   `data.total` and the expected number of rows.
2. Stage a page once. A retry for the same source and offset must agree
   with the first result. Never append a replay. Check strictly increasing
   numeric addresses across the entire listing.
3. If there is a `next`, require its `offset` to equal the requested offset plus
   the number of returned rows. Stop on a mismatch.
   When it is null, require exactly `data.total` unique rows. Keep the prior
   complete result if any check fails.

### Use an existing Python MCP session

For an application that already controls an initialized SPT MCP session, the
[listing client](../../commands/listing_client.py) can take over the walk.
Use Python 3.12 with the reader dependencies, the matching source tree on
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
missing `next`, repeated address or unexpected total aborts the walk.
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
`count` and `total`. SPT adds `next`. For example, the first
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

## Interpret failures and coverage

Read `status`, `gaps` and `error` as [the guide to all answers](answers.md) says,
before you store anything. One object is available in `structuredContent`
and as equivalent JSON text. `error` sets MCP `isError`, and then there are no
rows. The commands exit 1 on it, and also when a list is `partial`. Invalid CLI
syntax is handled by the argument parser. A failed MCP startup returns a
short diagnostic on stderr and exits before exposing tools.

| Code | Action |
|---|---|
| `CONFIG_INVALID` | The login is missing or not valid, or the container does not run with the group `60999`. Run `ghidra_login.py` again. For a folder, check the filenames, settings keys, file permissions and format. |
| `PASSWORD_EXPOSED` | Other users can read the password in the mounted folder, or change the settings. Run `chmod 700` on the folder, and change the password if somebody may have read it. Better, let SPT [keep the login](#where-the-login-is-kept). |
| `BACKEND_FAILED`, `BRIDGE_INCOMPATIBLE`, `UNEXPECTED_SESSION` | Check `doctor` and the selected versions. Rebuild only from a reviewed profile. |
| `LOGIN_REFUSED` | The server refused the account or the password. Ghidra does not say which. The first password of a new account, or one that an administrator reset, works for a day only, however often the reader signs in with it. Change it in the Ghidra desktop application, because the reader never sets a password. Then run `ghidra_login.py` again. |
| `CERTIFICATE_NOT_TRUSTED` | See [server certificates](#server-certificates), and [an older server](#an-older-server) if yours is from before 12.0.3. |
| `SERVER_NOT_FOUND` | The host name cannot be resolved inside the container. A container does not know the names of the machine's own `/etc/hosts`. Run `ghidra_login.py` again: it [keeps the address](#a-name-that-only-your-machine-knows) with the login. |
| `SERVER_VERSION_UNSUPPORTED` | The Ghidra in the image cannot connect to a Ghidra Server of this version. Ghidra 12.2 needs a server of 12.1 or newer. For [an older server](#an-older-server), put Ghidra 12.0.4 into the image. Or copy the programs in Ghidra into a project that is not shared, and [read it as a local project](ghidra-local.md#read-a-local-project-with-an-agent). |
| `CONNECTION_FAILED`, `TIMEOUT` | Check the host, the three ports and the network, and that `ca.crt` holds a PEM certificate. `--backend-log` keeps Ghidra's own message. |
| `INVALID_ARGUMENTS`, `REPOSITORY_NOT_FOUND`, `UNKNOWN_PROGRAM` | Correct the input. A research tool names the wrong `argument`, or lists the `arguments` that it takes. With neither, two arguments do not go together, or the tool needs one of two. Use canonical paths with no repeated separators, dot segments or trailing slash. List current handles. |
| `DUPLICATE_NAME`, `PROGRAM_LIMIT`, `OTHER_REPOSITORY` | Close a handle or start a separate session. The limit is four programs per reader. Open programs need different file names, because upstream names a program in its replies by the file name only. A newer revision of the same program takes the place of the older one by itself, if you open it without `revision`. |
| `PATH_NOT_FOUND`, `NOT_A_PROGRAM` | The repository has no such program. Use a path from `browse`. If it worked before, somebody moved or deleted the program. |
| `REVISION_MISMATCH`, `PROGRAM_MISMATCH`, `UNSAFE_WORKING_COPY` | `REVISION_MISMATCH` of a program that was open: somebody saved a newer one. Open it again without `revision`. If you gave a `revision`, the message names the newest. For the others, recheck the checkout state with the owner. |
| `BUSY` | Only for research tools. Another call was still running after 5 seconds. Nothing was read. Ask again. |
| `TIMEOUT` during a call | Ghidra, its decompiler and the network did nothing for 180 seconds, so the session has ended. Restart the client. As long as they work, a call has no time limit. |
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
short, they return the rows with status `partial` and the gap
`UPSTREAM_CAP`. Never treat such a list as complete.

A `functions` page covers the address-sorted function listing only. `data.total` can
differ from `data.function_count`. `data.import_count` is measured
separately. Comparing counts cannot establish which imports are functions.
This interface does not describe all globals, structures, call edges,
overlays, external locations or dynamic binding. No desktop, local copy
of the original binary or database is needed.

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
