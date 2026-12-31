# Research programs with an agent

`mcp` is the one server for agents. It gives them read-only tools to find
functions, data and types in saved programs, over stdio. Start with
[the server guide](ghidra-server.md) for the settings and the launch
command, or read [a local project](ghidra-local.md#read-a-local-project-with-an-agent)
without a server. To have it running all the time for all your agents, see
[the always-running servers](mcp-servers.md#add-your-ghidra-server). The research tools are experimental: their names and arguments
can still change. Their replies keep [the promise for every answer](answers.md#what-stays-the-same).

## Which tool answers what

| Question | Tool |
|---|---|
| Which function is this? Where did it crash? | [`find_function`, `at_address`](#find-functions) |
| What does it do? | [`read_function`](#read_function) |
| Who calls it, and how does the program get there? | [`calls`](#calls) |
| Which code printed this log line? | [`find_string`](#find_string) |
| Who uses this global, table or address? | [`references`](#references) |
| Who reads or writes this field of a global structure? | [`field_accesses`](ghidra-globals.md#who-uses-a-field-field_accesses) |
| What is in this global or table? Which globals are there? | [`read_data`, `find_global`, `find_field`](ghidra-globals.md) |
| What does this number mean, and where is it used? | [`find_type`, `find_number`](ghidra-globals.md#types-and-numbers) |

**When a question needs every function at once**, such as a count or a rule
of your own, use the [full export](ghidra-verbose-export.md) and search its
files. The tools answer one question at a time.

**The first call can take longer, or need a second one.** Ghidra lists all
strings or data of a program once, for the first question that needs them.
In a test with 52,863 functions and 606,000 pieces of data, the first text
search took 26 seconds and the first `references` 62. Later calls use what
was read. One call starts no new work after 20 seconds, or 60 on the
always-running server. The answer then has the gap `TIME_BUDGET`, also if it
has no rows yet, and `next` goes on.

## What the server needs

- **Four programs can be open.** Their file names must differ, because
  answers name a program by its file name. A second program of the same
  name gives `DUPLICATE_NAME`.
- **Java gets 2048 MB of memory.** Set another size from 512 to 32768 with
  `--heap-mb`. If you limit the container's memory, allow at least 5 GB. In
  a test, four large programs with 102,060 functions in all needed 3.8 GB.
  That includes 0.5 GB for `/tmp`.
- **Give `/tmp` 1 GB.** When it is full, Ghidra can leave out matches
  without a word, also after there is room again. If an answer says
  `SHORT_SCAN`, make room, then close the program and open it again.
- **Startup is strict.** The bridge must offer the 19 upstream reads that
  the reader pins for these tools. Each must be marked read-only and not
  destructive, and have the exact input schema this reader was written for.
  Otherwise the session stops with `BRIDGE_INCOMPATIBLE`.
- **Each open program is watched.** Ghidra gives every open program a
  change token. The reader compares it after each call that reads the
  program. If it moved, or if the program has unsaved changes, the session
  ends with `UNSAFE_WORKING_COPY`.

`defined_data` and `struct_layout` [compare data](ghidra-data.md) in two
programs.

## Find functions

Open the programs first with `open_program`, and use the handles that it
returns.

| You want to | Tool | Smallest arguments |
|---|---|---|
| Know where a program is loaded, its processor, and which open library an import comes from | `program_info` | `{"program_id":"HANDLE"}` |
| Find a function when you know its name or a part of it | `find_function` | `{"program_ids":["HANDLE"],"query":"vault_o"}` |
| Turn a crash or stack trace into functions | `at_address` | `{"frames":[{"module":"libvault.so","offset":"0x11e0"}],"modules":[{"name":"libvault.so","program_id":"HANDLE"}]}` |

Every answer has [the same seven keys](answers.md) as those of the other servers.
What was found is in `data.rows`, and `data.programs` names the programs:

- `status` is `empty` only when nothing matched and nothing was skipped.
  `gaps` says what was skipped, and why. `unknown` means that nothing
  matched, but something was skipped.
- The gap `TIME_BUDGET` means that work is left. Call the tool with `next`
  before you conclude anything, above all if there are no rows.
  While `data.unfinished` is there, a `next` without a `cursor` gives all rows
  again from the first one, so they replace those that you have.
- The gap `NOT_FOUND` names what you asked for by name and none of the
  programs has. So no rows then do not mean that nobody uses it.
- A gap names 20 places at most, and `count` says how many there are. `data.unknown`
  has the first 100 of each gap. If there are more, `data.unknown_total` counts them all.
- The gap `LIST_SHORTENED` means that a list in a row stops before its end. It
  names the list with its numbers, such as `ingest_one: 10 of 25`, and `message`
  says how to get the rest.
- `detail` is `brief`, `standard` or `full`. It changes how much you see,
  not the facts or the ids. `data.searched` has `left_out`, which counts what is left out.
  For `at_address`, `full` is the same as `standard`.
- When there is more, `next` has all arguments of the next call of the same
  tool. Send them as they are.
- An `id` such as `function:001013e0` works only with its program. Keep
  the two together.
- When one of several programs fails or takes too long, `gaps` names
  it, and you still get the rows of the others.

### program_info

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

- **`NEWER_REVISION`** in `gaps` comes only from the always-running
  server. It names a program that you have open and that was left out,
  because a newer revision was saved or the program was moved. Open it
  again without `revision` to get the newest.
- **`LIBRARY_NOT_OPEN`** in `gaps` means that no open library defines
  some imports. `full` lists them, without `to_program`. Open their
  library too. With `NOT_READ`, an open program could not be read, and it
  may be the one.
- **`is_candidate`** marks a program that is an executable. For it Ghidra
  lists every global function, also those that no library can use. So this
  import does not count as found.
- **`AMBIGUOUS_NAME`** means that two open libraries define the name, and
  you get both. Or one library has two versions of it, and then
  `to_address` is missing.
- **`linker_name`** is there for C++. It has the class and the types.
- **Imported data, such as `stderr`, is not in the list.**

The counts differ on purpose. `listed_function_count` is what
`find_function` can search: the functions and the imports.
`function_count` also has Ghidra's placeholders for the imports.

### find_function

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
`_ZN5Arena3runEv` finds only exported and imported functions, and
`gaps` then says so. A function in an overlay has an
`address` instead of an `id`, with `AMBIGUOUS_SPACE` in `gaps`.

A signature is Ghidra's guess unless the file has debug data.
`undefined f(void)` does not mean that the function takes no arguments.

### at_address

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
frame gets `NEEDS_LOAD_BASE`.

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
- The call check works for x86 programs. For others `gaps` says
  `NOT_SEARCHED`.

A frame that cannot be placed is in `gaps` with its number, and the
other frames stay:

| Gap | What to do |
|---|---|
| `NEEDS_LOAD_BASE` | Give `load_base` for that module, or an `offset`. If you gave them, check them: the base is not at the start of a page, or the offset and the address do not fit together. For a large program with a fixed address give the `address` |
| `LIBRARY_NOT_OPEN` | The module is not in `modules`. Open it if you need it |
| `OUTSIDE_PROGRAM` | The address is not in the program. Check the load base and that it is the same build |
| `NO_FUNCTION_AT_ADDRESS` | The address is in the program, but Ghidra has no function there |
| `AMBIGUOUS_NAME` | Two of the programs have this address, or the frame has only an `offset` and there are several modules. Give `module` |
| `AMBIGUOUS_SPACE` | Two overlays share this address |
| `NOT_SEARCHED` | The frame has no `offset` and no `address`, or its text is not a hexadecimal number, such as `(nil)`. `gaps` shows the text |
| `NOT_READ`, `UPSTREAM_ERROR` | The program could not be read. `gaps` also has a gap for the program |

**The open program must be the file that crashed.** Another build has
other addresses, and the answer can then be wrong without a word. Compare
the build ID or the checksum.

## Read and follow code

A function is an `id`, an address such as `0x401000` or an exact name. An
address inside a function means that function. If a name fits several,
nothing is read and `candidates` lists them. Ask again with an `id`.

| You want to | Tool | Smallest arguments |
|---|---|---|
| Read up to eight functions | `read_function` | `{"program_id":"HANDLE","functions":["vault_put"]}` |
| Walk from a function to its callers or callees | `calls` | `{"program_id":"HANDLE","function":"vault_put","direction":"callers"}` |
| See what uses a global, a table, a string or a function | `references` | `{"program_id":"HANDLE","target":"scenarios"}` |
| Find the code behind a message | `find_string` | `{"program_ids":["HANDLE"],"query":"record rejected"}` |

### read_function

You get the C, the callers and the callees. `sections` picks other parts:
`disassembly`, `comments` and `variables`. The answer names the first 10 callers
and callees, and with `detail` `full` all of them.

- **For a long function give `match`.** You get only the lines with that
  text and `context` lines around them. `c_matches` counts them.
- **`around` gives the instructions at one address**, for example at a
  crash.
- **C is Ghidra's reconstruction.** Names such as `uVar1` are made up, and
  a wrong type changes a line. Check a surprising line in the disassembly.
- **In C++ with debug data, parameters can be shifted by one**, so that `this` can really be the result.
  [How to recognise it](ghidra-verbose-export.md#parameters-that-are-shifted-by-one). No gap says so.
- `full` adds `body_sha256`, the hash of the code. Two builds with the
  same hash have the same bytes there.

### calls

One row is one caller and one callee. `depth` counts from your function.
Without `max_depth`, `callers` goes 5 steps and `callees` 1 step. With
`reach` both go 8 steps.

```json
{"program": "relayd", "depth": 2, "kind": "call", "caller": "ingest_one", "caller_id": "function:00401760",
 "callee": "frame_decode", "callee_id": "function:00101290", "callee_program": "libframe.so", "via": "import",
 "sites": ["00401789"]}
```

`sites` has the first 5 places of the call, or 100 with `detail` `full`.
`site_count` counts them.

The walk goes through linker stubs and into the other open programs, so
open the libraries too. **To see how one function reaches another, give
`reach`.** Only the ways to that function stay. It can also be an import,
such as `recv`, or a function of another open program. If the name does
not exist, `searched` has it in `not_found`. If the walk stopped before it
saw everything, `gaps` has `NOT_SEARCHED` and tells you the number of
steps. No row then does not mean that there is no way.

| `kind` | Meaning |
|---|---|
| `call`, `tail_call` | A direct call. A tail call is a jump to the function |
| `split_part` | The compiler moved a part of the function, and this is the jump to it |
| `address_taken` | A table or code holds the address, so the function can be called through a pointer. `block` or `caller` says where |
| `indirect` | The target is chosen at run time. If there is a `callee`, it is one of the possible ones |

**A walk up ends where a function is called only through a pointer.**
`gaps` then has `INDIRECT_TARGET`. If a table holds the function, ask
`references` who uses the table, and go on from there. Or walk down from
`main` with `reach`.

One call follows at most 200 functions. In a large program a walk down
from `main` reaches that limit early, and can then have no rows. Start from the
other end: walk up from the function that you want to reach.

### references

It covers the whole data item, so a question about a table also finds code
that uses its third entry. `offset` says where in the item. With `length`
you choose the bytes yourself. `kind` is `read`, `write`, `rmw` for both,
`address` if code or data only holds the address, `call` or `jump`.

**Code that reaches the item through a pointer is not listed.** For a field
of a structure use
[`field_accesses`](ghidra-globals.md#who-uses-a-field-field_accesses),
which follows pointers.

Of an item larger than 1 MiB only the first 1 MiB is searched. If the
address that you gave lies after that, the 8,000 bytes around it are
searched too. `gaps` then has
`MATCH_LIMIT` with the address where the first part ends. Go on from there
with that address and `length`.

### find_string

`mode` is `contains` (the default), `exact` or `line`. Upper and lower case
count, unless you set `ignore_case`.

**With `line` you give the whole line of a log**, with its numbers and
names. You get the format string behind it:

```json
{"program": "relayd", "id": "string:004032d0", "text": "relayd: record rejected (code %d): %s", "user_total": 1,
 "users": [{"id": "function:004016d0", "name": "report_reject"}]}
```

If no format fits, you get strings that share a long word with the line,
and the row has `method` `words`. Those are only hints.

`users` are the functions that use the string: the first 5, or 100 with
`detail` `full`. `data_references` are
places in data, such as a table of messages. Ask `references` about such a
place. A string inside a structure is not in Ghidra's list. The tool also
searches the bytes for it, and the row has `method` `raw_bytes`. That
needs at least 6 characters and does not work with `ignore_case` or
`line`. `gaps` says if it was not done.

**With `exact`, your text must be the whole string**, with the line break at
its end. If only longer strings have it, `gaps` counts them as
`longer_strings`: look at them with `contains`. A place where a longer text
ends with yours is counted too, because compilers share such ends.

Give line breaks, tabs and quotes as they are, not as C source has them. In
the JSON of a call, `\n` is a line break and `\\n` is a backslash with an
`n`. If your text only fits when it is read as C source, `gaps` has
`escapes`.

## Questions about every function

These tools look for one thing at a time. A question about the whole
program, such as a ranking, needs all functions at once. Make a
[full export](ghidra-verbose-export.md) and search its JSON. From the
export's folder:

```bash
# The five most complex functions
jq -r '[.cyclomatic_complexity // 0, .entry, .name] | @tsv' records/function-*.jsonl | sort -rn | head -5
# Functions that call themselves
jq -r 'select(.entry as $e | any(.callees[]?; .target == $e)) | "\(.entry) \(.name)"' records/function-*.jsonl
# Every call of one function, with the caller
jq -r '. as $f | .callees[]? | select(.name == "memcpy") | "\(.call_site) \($f.name)"' records/function-*.jsonl
# Every write of 4 bytes at offset 4 of a parameter or of new memory, whatever its type
jq -r '. as $f | .memory.accesses[]? | select(.kind == "write" and (.base.kind | IN("parameter", "result"))
  and .steps == [] and .offset == 4 and .width == 4) | "\(.instruction) \($f.name)"' records/function-*.jsonl
```
