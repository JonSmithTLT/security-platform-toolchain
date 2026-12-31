# Results inside the saved-program reader

A caller gets [the one form of all SPT answers](../tasks/answers.md). This page is
about the step before it: the result that a tool of the reader builds and checks.
[`answers.py`](../../commands/ghidra_reader/answers.py) makes the answer from it as the
last step, for the MCP tools, for the HTTP paths of the always-running server and for
the commands `repositories`, `browse` and `read`. The exports, which use the reader
themselves, take the result as it is.
Local image diagnostics use a [separate command interface](../tasks/ghidra-reader.md).

| In the result | In the answer |
|---|---|
| `tool` | `data_schema`, such as `spt.ghidra-find-function/1` |
| `records` of `functions`, `browse` and the like, `source` | `data.rows`, `data.source` |
| `rows`, `programs`, `searched` and the lists of a research tool | The same names in `data`. `query` and `basis` are left out |
| `page.total`, `more.total`, `more.returned` | `data.total`, `data.returned` |
| `page.next_offset`, `page.next_cursor`, `more.next` | `next`: all arguments of the next call |
| `unknown`, and `unknown` in the row of a union | One entry of `gaps` for each reason and fact. The `code` is the reason in capitals. `at` has the program, the address and the subject |
| `answer` `none`, or `unknown` | `status` `empty`, or `unknown` |
| `status` `truncated` | `status` `partial` with the gap `UPSTREAM_CAP` |
| `status` `partial`, `error` | `status` `error`. `error` also has a `message` and `retry` |

The files in [`schemas/answers`](../../schemas/answers/) say what `data` has.
A test compares them with the schemas in the code, so change both:
`json.dumps(answers.schema(tool), indent=2)` and a line feed is the file of one
tool. Every other test of the reader also turns its results into answers and
checks their form.

## The result of the default tools

```json
{
  "schema": "spt.tool-result/2",
  "tool": "functions",
  "kind": "function",
  "status": "ok",
  "source": {
    "server": "example",
    "repository": "Weather",
    "program_path": "/v1/temperature",
    "revision": 4
  },
  "records": [
    {
      "address": "001000",
      "name": "read_temperature",
      "is_thunk": false,
      "is_external": false,
      "signature": "int read_temperature(void)",
      "plate_comment": null
    }
  ],
  "page": {"offset": 0, "limit": 1, "total": 3, "next_offset": 1, "function_count": 4, "import_count": 1},
  "error": null
}
```

All eight top-level fields are required. `kind` describes every item
in `records`. An unavailable optional field is JSON null. An absent
annotation cannot establish that a program has no comments elsewhere.
A server ID identifies the configured source. Bind it permanently to
one server. The path and the numeric Ghidra revision identify the saved
program together with that server ID and repository. A folder name like
`v1` alone cannot establish a release.

| Operation | Kind | Contents of a successful row |
|---|---|---|
| `repositories` | `repository` | Repository name |
| `browse` | `entry` | Name, full path, kind and optional revision |
| `open_program` | `program` | Session handle, repository, program path, revision, three separate counts and read-only flag |
| `programs` | `program` | Same fields for each open program |
| `functions` | `function` | Flat hexadecimal address, name, two boolean flags, nullable signature and nullable plate comment |
| `close_program` | `closed_program` | Closed session handle |
| `defined_data` | `defined_data` | Block, hexadecimal address, label, type and size in bytes |
| `struct_layout` | `structure` | Name, type path, size, alignment, fields with names, byte offsets, sizes and types, the whole layout's field count (`field_total`) and whether this row holds every field (`fields_complete`). Shared bytes, unnamed members, unions and nested members are marked as the [data guide](../tasks/ghidra-data.md#struct_layout) describes. |

The [schema factory](../../commands/ghidra_reader/responses.py) defines
the exact keys and types per operation. The
[migration guide](../../MIGRATING-2.0.md#ghidra-reader-results) lists
what changed for a caller since 1.0. Successful `open_program`,
`functions`, `defined_data` and `struct_layout` results include `source`.
`functions` and `defined_data` have a non-null `page` on success,
including an empty page. `struct_layout` has a non-null `page` only for
a layout over 256 fields or a call with a `cursor`. It continues with
`page.next_cursor`, not an offset. Such an `ok` reply holds one page of
fields, not the whole layout. Earlier readers refused these layouts
with `UNSUPPORTED_LAYOUT`. The row says so itself: `field_total` is the
whole layout's count, the same as `page.total`, and `fields_complete` is
`true` only for a row that holds every field. Every page of a layout
over 256 fields has `fields_complete: false`. A union has
`field_total: null` and `fields_complete: false`, because its members
are unknown. Check `fields_complete` even on an `ok` reply. An empty
`struct_layout` means this lookup did not return a matching name.
A populated layout describes saved fields, without proving runtime
targets or source-level packing.

The scope of `functions` is the flat, address-sorted listing. The metadata
count (`function_count`), listing count (`listed_function_count` on the
program, `total` on each page) and import count (`import_count`) are
measured independently. Page through `total`. For example, 21 listed
rows, 26 metadata functions and 5 imports do not prove which imports
are functions. The reader rejects a listing larger than the metadata
count or a shortfall larger than the entire import count. It never
fabricates the missing records. The [route guide](../tasks/ghidra-server.md)
describes the limits of this selection.

## What each status means

| Status | What the code that reads the result does |
|---|---|
| `ok` | Accept the validated rows. Follow `next_offset` on either paged route, and `next_cursor` on a paged `struct_layout`. |
| `empty` | Accept a complete zero-row result. An offset past the end says nothing about earlier pages. |
| `truncated` | Only `repositories` and `browse`, which cannot page. Upstream cut the list short. The rows are real, but the list is not complete and its total is unknown. Never treat it as complete. |
| `partial` | Discard this read. Keep the last complete snapshot. |
| `error` | Stop and handle `error.code`. Keep the last complete snapshot. |

Failed or incomplete reads always have `records: []`, `page: null`
and a machine-readable error code. Never publish a snapshot if any of its
pages failed. Keep the chosen source, total and extraction settings fixed.
Begin at offset zero with a limit of 1 to 20. Count the actual records
in each page. For `defined_data`, also check `page.returned` against that
count. The function page has no `returned` key. On both routes, `offset`
echoes the request. Follow only `next_offset`. A non-null value must equal
the requested offset plus the row count and advance. Only JSON null ends
the scan. Require the exact promised total at the end.

A `truncated` result has this page and no error:

```json
{"returned": 2, "total": null, "truncated_by": "upstream"}
```

Function addresses must increase numerically across pages. For defined
data, check increasing numeric addresses **within each block** across the
page chain. Different blocks may reuse an address. Cite the source, block
and address together. The [saved function export](../tasks/ghidra-export.md)
does not include the two optional data routes.

## What an error says

`error.code` keeps its meaning. An error returned by a tool call adds
`session`, and can add `reason`:

- `session` is `open` when later calls in the same session still work,
  and `ended` when every later call gets `SESSION_ENDED`. Every error
  from a tool call has it, including the `struct_layout` refusals
  (`TYPE_MATCH_LIMIT`, `AMBIGUOUS_TYPE`, `UNSUPPORTED_TYPE` and
  `CURSOR_STALE`), which are always `open`. A CLI error line
  for a reader that failed before or outside a call, such as
  `CONFIG_INVALID` or `BACKEND_FAILED`, has no `session` key: there is
  no session to keep.
- `reason` is a fixed sub-code from the list in the
  [schema factory](../../commands/ghidra_reader/responses.py), such as
  `mcp_tool_error`, `provider_error`, `provider_status`,
  `provider_timeout`, `upstream_truncated`, `response_too_large`,
  `invalid_json`, `validation_failed`, `connection_reset` or
  `timeout_exception`. It never holds upstream, Java or bridge text.

```json
{"code": "UPSTREAM_FAILED", "reason": "mcp_tool_error", "session": "open"}
```

The session stays open after an error in one answered reply, if every
open program still matches its pinned saved revision when the reader
checks again. A nested `struct_layout` lookup that fails this way gives
no error: its member is marked `lookup_failed`, after the same check of
every open program. A timeout, a timeout status from upstream, a lost
connection, an unknown failure or a failed recheck ends it. So does any
error from the upstream step that opens the project, opens a program or
closes a program, whether the call failed or its reply failed a check,
because the reader cannot tell whether that change happened or will
still happen. An input or
handle error, such as `INVALID_ARGUMENTS`, never ends it. Older readers
send `spt.tool-result/1` and no `session` key. There, every code
except the input and handle errors and the `struct_layout` refusals
ended the session.

## How the reader checks upstream replies

The [upstream decoder](../../commands/ghidra_reader/wire.py) accepts
one logical object up to 8 MiB. It rejects conflicting representations,
recursive string encodings, duplicate JSON keys, per-row errors, wrong
types, short pages, unexpected detail keys and mismatched entry points.
It is strict because an older bridge could report an error inside a
string result while `isError` stayed false.

When upstream marks a whole reply as cut short (`truncated`,
`truncation`, or a `partial`, `incomplete` or `truncated` status), or a
reply is over 8 MiB, the [reader asks again in smaller
pieces](../../commands/ghidra_reader/rebatch.py): pages in pieces of 20
rows or fewer, down to one row, and function batches in halves, down to
one address. It checks the pieces against each other and returns the
whole requested page. If one row or one address is still cut short, the
call fails with reason `upstream_truncated` (or `response_too_large`
when it is over 8 MiB) and the session stays open. The code stays what
it was before: `UPSTREAM_FAILED` when upstream said so through its
status, `INCONSISTENT_RESULT` for the other marks and for a reply that
is too large. A mark inside a row is a `nested_marker` and is not asked
again.

## The source of a local project

`mcp --local-project DIR` [reads a project on
disk](../tasks/ghidra-local.md#read-a-local-project-with-an-agent). Its
results have the same shape, but another `source`:

| Key | Meaning |
|---|---|
| `project` | The name of the project |
| `program_path` | The path of the program in it |
| `project_sha256` | The hash of the saved files, taken while the reader copied them |
| `binary_sha256` | The hash of the file that was imported, as Ghidra stored it, or `null` |

There is no `server`, no `repository` and no `revision`, and no key takes
their place under the same name. So a local answer about a program never
passes the strict schema of a server answer. An answer about no program,
such as an error or an empty list, looks the same in both modes. The
records that name a program differ in the same way as `source`.
`open_program` and `programs` also have `analyzed`, and no `read_only`,
because Ghidra opens its copy for writing. A row of `browse` has only
`name`, `path` and `kind`, and its answer does not name the project.
Everything else is the same in both modes.

**One object holds the difference.** The session asks it how a program is
found, identified and checked. For a server that is
[`saved.Server`](../../commands/ghidra_reader/saved.py), and for a project on
disk [`local_project.Project`](../../commands/ghidra_reader/local_project.py):

| On a server | On a local project | What it proves |
|---|---|---|
| The settings name one server, and the sign-in must reach it | No server setting may exist, and upstream must report no connection and no credentials | Which place is read |
| The repository is visible | The folder holds one project, with no lock and no server in its properties, and upstream opens only the copy | Which project is read, and that nobody else has it open |
| The server has the asked revision of the program | The hash of all files, taken from the same bytes that were copied | Which saved state is read |
| The file is versioned, not checked out and at that revision | The file is a program that is reached without a link, and the program files of the copy are as they were when Ghidra opened the project | That the path means one program of this project, as it was saved |
| Upstream opened the program under the name of its file | The same, but the session goes on with `PROGRAM_RENAMED` | That replies name this program |
| Upstream opened the program read-only | Nothing is asked: the copy is thrown away | That the original cannot change |
| After each read, the file and the revision on the server are the same | After each read, the file has the same version and checkout state as after it was opened, and the program files of the copy are the same | That upstream saved nothing over a program |
| The version in the change token is the revision | The version in the change token, if there is one, is that of the file | That the open program is that file |
| The change token did not move, and there are no unsaved changes. Changes right after the open mean that Ghidra converted a program of an older version, and the program then says `converted` | The same | That nothing changed in memory |

Upstream says `shared: false` also for a project that belongs to a server,
and Ghidra connects to that server while it opens the project. So the reader
looks at the files itself, before Ghidra does. The copy also gets fixed
properties and no `projectState`, because a saved window can connect too.

**The program files** are all files in the folders of `NAME.rep`. The reader
compares their size, their times and their inode. It leaves out what Ghidra
writes for itself: the folder `user`, its index of the files, and the `.ps`
files that come and go while a program is open. The version alone is not
enough, because upstream lists a file that is checked out with the same
version after a save.

Upstream saves a flag into a program that was never analyzed, when it opens
it for the first time. So the reader remembers the state of a file after it
is open, not before. Only the open of such a program may change a file.

Ghidra converts a program of an older version in memory when it opens it.
Then the program differs from what was saved, so `open_program` marks it with
`converted`. The change token that the reader takes right after that must not
move. The reader closes a program whose file was renamed, because upstream
names a program in its replies by the name in the program.

## The research record

The [research tools](../tasks/ghidra-research.md) share one record.
`struct_layout` and `defined_data` keep their own. The tools
[find functions](../../commands/ghidra_reader/research_find.py), [read
and follow code](../../commands/ghidra_reader/research_read.py), [find
data](../../commands/ghidra_reader/research_data.py) and [follow
fields](../../commands/ghidra_reader/research_fields.py) in one module
each. They share the [record, its schemas and the
limits](../../commands/ghidra_reader/research.py) and the
[decoders](../../commands/ghidra_reader/research_routes.py) for the
upstream reads.

A research result uses the same eight top-level fields and
`spt.tool-result/2`. Its status is only `ok` or `error`, and `ok` has
one record:

| Key | Meaning |
|---|---|
| `query` | The arguments of the call |
| `basis` | `live`: read from the open program in this session |
| `answer` | `found`; `none`, when nothing matched and nothing was skipped; or `unknown`, when nothing matched but something was skipped |
| `programs` | The open programs this answer is about, with handle and the keys of `source`: server, repository, path and revision, or those of a [local project](#the-source-of-a-local-project) |
| `rows` | What was found. Each row names its `program` from that table. So does every other key that ends in `program` |
| `searched` | For each program, what the call covered |
| `unknown` | What the call could not learn. Each item has a `fact` and one fixed `reason`. Where it applies, it has a `program`, an `address` such as `0x400d60`, and a `subject`: the name or pattern it is about |
| `more` | Only when there is more to get: `total`, `returned` and the complete `next` call. `total` is `null` while the search is not finished. Both numbers count what the tool pages, such as rows or lines |

**Status `ok` means the record is valid, not that a list is complete.**
Read `answer`, `unknown` and `more`. `source` is the program, or `null`
when the answer covers several.

A tool can add lists of its own. If one of them has items, `answer` is
never `none`.

A tool can have the detail levels `brief`, `standard` and `full`. **A
level changes how much is shown, never a fact, its key or its id.** For
each program `searched.left_out` counts what the level leaves out, such
as `{"signature": 45}`.

One answer can cover several programs. If a reply about one of them
cannot be used, `unknown` has the fact `program` with the reason
`upstream_error`, and the rows of the others stay. `Call.attempt()` does
that. It reads nothing more from that program in this call. Afterwards
the reader checks every open program, as after any answered error. An
error that leaves the session in doubt, such as a timeout, still ends the
call. A program whose list takes too long has `time_budget` instead. The
tools read the shortest list first, so a long one takes no time from the
others. `find_function` reads the exports of all programs last, because
they only add other names.

A call with a cursor only pages through what an earlier call found. When
a search is not finished, the last page leads to the call without a
cursor, and that call goes on with the search. It shows all rows again
from the first one. Until then each page says in `unknown` what is still
open. The cursor also depends on that. So a tool that forgets to say it
answers `CURSOR_STALE`, never a false end of the list.

A tool may read more for the rows of one page, such as a signature, also
in a call with a cursor. It does that in `Call.finish()`. The page then
ends before the first row that there is no time or no room for. If that
is the first row of the page, the rows come without the addition, and
`more.next` is the same call again. A row for which the bridge gave up
stays without the addition, and `unknown` names its address. The reader
does not try it again by itself, because a second give-up ends the
session.

A decoder names every key of a reply and refuses any other. Upstream
often answers a cut or failed read as a success, for example a
decompile that ran out of time. The decoder turns each part that
upstream marks into an item of `unknown`. A few cases have no mark. The
decoder module lists them, and the tools must handle them.

Upstream also refuses single items, such as an address without a
function, with an error for the whole call. For a few fixed texts the
decoder returns no value and the reason. The tool then keeps its other
rows. Any other upstream error fails the call.

`tools/list` advertises one small output schema for all tools.
The reader checks each result against the full schema of its tool before
it makes an answer from it. A test keeps the research tools in the list under
6,000 tokens together, at three characters per token. `struct_layout`
has a fixed schema and is counted apart, under 2,000 tokens.

### What limits a research call

Nothing can cancel an upstream read. So the reader limits when one may
start, and each answer says what was left out.

| Limit | What the caller sees |
|---|---|
| No upstream read starts later than 20 seconds after the call arrived, or 10 seconds for `find_type_users`. On the always-running server it is 40 seconds more | `time_budget` in `unknown`, and `more.next` goes on with the work. A page with a cursor says the same while a search is still open |
| Calls run one at a time. A research call waits 5 seconds for its turn | The error `BUSY`. Nothing was read and the session stays open. Ask again |
| Ghidra, its decompiler, the bridge and the network do nothing for 180 seconds. While one of them works, a read has no time limit | The error `TIMEOUT`. The session has ended |
| On the always-running server, no client has asked for a running call for 10 minutes and another call waits | The running call ends with `TIMEOUT`. Ghidra starts again, and the server opens the programs again when they are needed |
| One page holds at most 24 KiB of rows, with all that the tool adds to them, but always one row | `more` |
| A byte search copies each memory block whole. One block is larger than an eighth of the Java memory | `block_too_large`. A larger `--heap-mb` helps |

The identity checks before and after a call are not part of the time
limit. The default tools and `struct_layout` wait for their turn as
before.

### When a search may be short

Ghidra keeps parts of an open program in `/tmp`. When that is full, it
cannot save them, and **its copy of the program stays damaged after there
is room again.** Most later reads then fail. But a search through the
whole program can leave out matches without a mark. The reader adds
`short_scan` to `unknown` in two cases. The matches that came back are
still in the answer.

- Less than 100 MB was free in `/tmp` at some time since the program was
  opened. The reader looks before and after each research read, and after
  each other call that reads a program. Every later search through the
  whole program then has the mark.
- An instruction search through the whole program read fewer
  instructions than the largest such search on this open program.

**To repair it, make room in `/tmp`, then close the program and open it
again.** The reader cannot see a disk that was full and had room again
within one read.

**The first full search cannot be checked by its count.** If a later one
reads more, the earlier answers were short. The reader then compares
with the new number. A search that stopped at its limit is not compared.

### Blocks, names and ids

- **Only loaded blocks count.** A block is loaded if Ghidra marks it
  readable. The block `EXTERNAL`, where Ghidra keeps a placeholder for
  each import, is not. A tool that leaves blocks out names them in
  `searched`.
- **A program can have its own block called `EXTERNAL`,** and it counts
  like any other. Ghidra's has no bytes and comes last. Only if a program
  has imports but no such block from Ghidra, its own last one is left out
  when it has no bytes.
- **A function can be given as an id, as `0x401000` or `401000`, or by
  its exact name.** The reader looks it up in its own list of the
  program's functions. It never sends a name upstream, where `add` could
  also be an address. The id of a global, a string or a type gives
  `INVALID_ARGUMENTS`.
- **An ambiguous text gives all candidates** and `ambiguous_name`. The
  reader never picks one. A text such as `add` can be the name of one
  function and the address of another.
- **A name with its class is only a hint.** C shows `Level::reset`, but
  the function list mostly has only `reset`. So all functions called
  `reset` are candidates, even if there is only one.
- **The name or the id of an import gives `external_library`.** Its code
  is in another file.
- **A call can say which name it expects.** If the function has another
  name, the error is `NAME_MISMATCH`.
- **Ids are** `function:<entry>`, `global:<address>`,
  `string:<address>` and `data_type:<path>`. An id means something only
  together with its program. An address outside the default address space
  gets no id, and `unknown` says `ambiguous_space`. So does a data item in
  a block that is not loaded, or that shares the address with another
  block, because upstream does not say which space it is in.
- **An import has an id too,** such as `function:EXTERNAL:00000004`. It
  names the import in this program, not the function in the library.
- **The ids are those of the [verbose
  export](../tasks/ghidra-verbose-export.md)** of the same analysis. A test
  compares every function, import, global, string and type of a small
  program with a recorded export. The reader gives fewer ids: none in
  another address space, and none for the placeholders of the imports. It
  also lists types that the export does not write, such as pointers and
  arrays.
- **An import is matched to a program that exports the name.** Upstream
  lists an exported C++ function by its linker name and again by its short
  name. Only the linker name counts, so the C function `read` is not taken
  for a method `read`. A C function that shares its address with a method
  still counts, unless it has the short name of that method.
- **The exports of an executable are only candidates.** With a symbol
  table upstream lists every global symbol of it. Such a program lists
  `_start`, and a library does not.
- **The list of exports also gives other names of a function.** An address
  in it has no address space. So a name counts only if one loaded block
  has that address. The names of symbol versions are at address 0 and do
  not count.

### Text from the program is data

Names, strings, comments and C come from the program. Someone may have
written them to mislead the reader of the answer. The server
instructions say that such text is never an instruction.

Research tools write each hidden character as `\u{202e}`, with its code
in hexadecimal. Those are control characters, invisible characters and
characters that change the direction of the text. A space, a tab and a
line feed stay as they are. Each row, gap or list item with such a
character has `"untrusted_text": true`. **A row without that mark is
still text from the program.** To get the original text, replace each
`\u{...}` by its character. If the program itself holds the text `\u{`,
its backslash is written as `\u{5c}`.

Only the file name of a program stays as it is, in `program` and in every
other key of a row that ends in `program`. It comes from the server, not
from the program, and must be the same everywhere in the answer.

The default tools, `defined_data` and `struct_layout` send text as it is.

## Offline checks

The [decoder cases](../../tests/test_ghidra_wire.py),
[result examples](../../tests/test_ghidra_responses.py),
[error cases](../../tests/test_reader_errors.py),
[research decoder cases](../../tests/test_reader_research_routes.py),
[research record cases](../../tests/test_reader_research.py),
[research limit cases](../../tests/test_reader_research_limits.py),
[local project cases](../../tests/test_reader_local_project.py) and
[cases of the tools that find functions](../../tests/test_reader_research_find.py)
run offline. The last ones use replies and export ids that were recorded
from two fixtures of this repository.
