# Find data and follow a field of a global

These tools find globals, structure fields, types and numbers in a saved
program, read saved values, and show which function reads or writes one
field. They belong to the [research tools](ghidra-research.md), which
explain `status`, `gaps` and `next`. Open the program first with
`open_program`.

| You want to | Tool | Smallest arguments |
|---|---|---|
| See the largest globals and tables, or find one by name or type | `find_global` | `{"program_ids":["HANDLE"]}` |
| Know which globals have a field, and its whole path | `find_field` | `{"program_ids":["HANDLE"],"query":"timeout_ms"}` |
| Know who reads and writes that field | `field_accesses` | `{"program_id":"HANDLE","field":"settings.backup.timeout_ms"}` |
| Read the saved value of a global, a field or a table | `read_data` | `{"program_id":"HANDLE","target":"settings.backup"}` |
| Name the enum member behind a number, or look up a type | `find_type` | `{"program_ids":["HANDLE"],"value":"7421"}` |
| Find where the code or the data has a number | `find_number` | `{"program_id":"HANDLE","value":"-5"}` |

**Fields need types.** Without debug data, or types that somebody applied
in Ghidra, there are no field names. `field_accesses` and `read_data` then
take an address. For memory behind a pointer that a global holds, such as
`g_state` of a program without types, see
[below](#a-field-behind-a-pointer-without-types).

## Try them on the sample

[`settings.c`](../../examples/ghidra-reader/settings.c) has one global
structure and five ways to reach one of its fields. CI compiles it, asks
these tools about it and compares each answer with the source. Compile it
with `cc -g`, [import it](ghidra-local.md#read-a-local-project-with-an-agent)
and ask the questions of the table above.

## Who uses a field: field_accesses

First ask `find_field` for the path. A name such as `timeout_ms` can be in
several places, and each one is another field:

```json
{"program": "settings", "path": "settings.backup.timeout_ms", "offset": 16, "size": 4, "type": "uint32_t",
 "struct": "endpoint", "struct_offset": 4, "address": "00104030"}
```

Then ask who uses it. For the sample the answer has five rows, in short:

| `function` | `kind` | `method` | In the source |
|---|---|---|---|
| `read_backup` | `read` | `direct` | `settings.backup.timeout_ms` |
| `raise_backup` | `rmw` | `join` | `all->backup.timeout_ms += 5`. Its caller passed `&settings` |
| `clear_backup` | `write` | `global-alias` | `active->backup.timeout_ms = 0`, with a pointer in another global |
| `store` | `write` | `join` | `*place = value`. Its caller passed the address |
| `main` | `addr` | `direct` | `store(&settings.backup.timeout_ms, ...)`, with `passed_to` |

`kind` says what the function does with the field:

- `read`, `write`, and `rmw` for both.
- `addr`: it passes the address to a function. `passed_to` names it.
- `escape`: it saves or returns the address. What happens later is not
  followed.
- `unknown`: Ghidra's C of this function names the field, but the tool can't
  tell what the function does with it. `sites` is empty, and the row is always
  `possible`. Read the function with `read_function`. This is so for new memory
  from `malloc`, for a structure in the function's own frame, and when you ask
  about a type and the function uses a global. In the sample,
  `job.owner` gives such a row for `new_job`. These rows also come if you ask
  only for `read` or `write`.

A function that has a row can also use the field in a way that no row shows,
such as a copy function that reads one structure and fills a new one. So ask
without `kind` if you need every function that can write the field.

`method` says how the tool knows that it is this field. Besides those in
the table there is `type`, a pointer to the right type from an unknown
place, and `alias`, a pointer that is saved in a field.

**A row with `possible` needs a look at the code.** The pointer has the
right type, but it can also point to another place. `could_be` lists the
places of that type in the globals, and `could_be_total` counts them. Even
if there is only one, the structure can also be on the heap or the stack.
In the sample this is the row of `clear_backup`, because the pointer in
`active` can change at run time. These rows are `possible`
too:

- A copy of the whole structure around the field, or a library function
  that gets its address. `path` then names that structure.
- A loop that starts before the field and can reach it, such as one that
  clears the whole structure. `starts_at` has the address where it starts.
- An access through a pointer to one element, when you ask about
  `peers[2]` and the index is not known.
- An access behind the end of the structure. The pointer is then probably
  in an array.

Other marks:

- **`wide`**: the instruction covers more bytes than the field, for example
  a copy of 16 bytes at once.
- **`shares_bytes`**: the field is a bit field. The instruction works on
  the whole byte, so it can be about its neighbour.
- **`held_in`** in `searched` lists globals whose saved value is the
  address of the field.

For a table give an element, as `settings.peers[2].port`, or all of them,
as `settings.peers[].port`. A type works in place of a global:
`endpoint.port`. For a field without a type give its address, and `length`
if it does not have 4 bytes. The tool then also follows code that takes an
address up to 4,096 bytes below it and adds an offset.

To turn the question around, give `function` in place of `field`. You get
the fields that this function touches. If the tool does not know which
global a pointer points to, the path starts with the type. An address
where Ghidra has no data item is the path itself, such as `0x5800`. What
the called functions do is not in this list. If the function passes
addresses on, `gaps` has `HELPER_ACCESSES_NOT_INCLUDED`. Ask about the
function in `passed_to` next.

**The list is not a proof that nobody else uses the field.** Each answer
says so with `POINTER_ACCESSES_NOT_COMPLETE`. These accesses are missing:

- through a pointer that Ghidra gives no type, or that is computed;
- in a function that the compiler put into its caller. The access is then
  in the row of the caller;
- the initial value in the file. Use `read_data` for it;
- in a function that GhidraMCP doesn't find. Its search for the functions that
  use a type stops after 20 seconds, and this limit can't be changed. `gaps`
  then has `TIMED_OUT`, and any function without a row can use the field too.
  To find those whose C names the field,
  [make an export](ghidra-verbose-export.md) and search its C for that name;
- for a bit field, in a function where only its C names it. `gaps` counts the
  functions without a row;
- in another program that gets the address;
- in a global larger than 1 MiB, code that takes an address far from its
  start and far from the field. `gaps` then has `MATCH_LIMIT`;
- in code that is in no function. If such code uses the address, `gaps`
  has `NO_FUNCTION_AT_ADDRESS`. It names the first 20 places, counts the rest
  and gives the question for `references` that lists them.

**To know who writes a field, trust an export more.** Ghidra's form of the
code sometimes shows a write that is only an old copy coming back. For its
[`global_access`](ghidra-verbose-export.md) rows, the export then looks at the
instructions. These rows are for globals. For a structure that comes in as a
parameter, or that is in new memory, the export has only the C and the
instructions of the functions. The live tool gives such a row `possible`, and also one for a
store that Ghidra left out of its C. A read that Ghidra left out gets a normal
row. If you ask with `function`, neither has a row. Without `possible`, one write in the
exports of two C servers was wrong, and three in the live tool's reading of
the same code. The exports missed no store to a fixed address. An export made
before 1.0.0-rc.1 has many wrong writes, so make it again.

`BASE_TYPE_UNCLEAR` counts the accesses of one function through pointers
without a structure type. If it is large, give the parameters their types
in Ghidra, save and open the new revision. The tool reads x86-64 programs
only, at most 400 functions for one question, and follows at most 32
different addresses into one function. `gaps` has `MATCH_LIMIT` if it
reached one of these limits.

### A field behind a pointer without types

A stripped program often keeps its state in memory from `malloc`, with one
global that points to it. Ask for an offset behind that global. A name or
an address both work, and `length` is the size of the field in bytes:

```json
{"program_id": "HANDLE", "field": "g_state->0x390", "length": 4}
{"program_id": "HANDLE", "field": "0x161c48->0x10->0x8"}
```

The offset counts bytes. Ghidra's C often shows another number, because it
counts elements: `*(int *)(g_state + 0x390)` and `piVar1[0xe4]` are the
same place if `piVar1` is an `int *`.

If you do not know the offset, ask for the accesses of the pointer. Those
behind it have a path such as `g_state->0x18`.

- `possible` means that the pointer or the offset is not certain on every
  way through the function.
- Memory that a function fills before it saves the pointer counts too, and
  so do an argument that it saves there and a struct in its own frame,
  such as the settings in `main`. Those rows are `possible`: the function
  does not always save the pointer, and nothing says where a struct in a
  frame ends.
- A loop over memory, or a library function such as `memset`, can start
  before the field and reach it. Such a row is `possible`, because nobody
  knows how far the loop goes. `starts_at` says where it starts, for
  example `+0x8` for 8 bytes behind the pointer. A loop whose steps go past
  the field, as over another field of an array of structures, has no row.
  If a part of the step is not known, `gaps` counts the loop with
  `NOT_READ` and names the first functions with one.
- A loop that starts in an array and is no wider than one element counts as a
  loop over that array. So one that clears a structure has no row if the
  structure starts with such an array.
- `gaps` counts the calls outside the program that get an address before
  the field, with `HELPER_ACCESSES_NOT_INCLUDED`.
- At most three pointers in a row are followed, and no list in which the
  same offset leads on. For an array of pointers, ask for one element:
  `g_table[2]->0x8`.
- A helper that gets the address of a later field, such as a list node,
  and goes back from it to an earlier field of the same struct has no row.
- A very long function can be too much for the decompiler. `gaps` then
  has its address. Read its instructions with `read_function` and
  `"sections":["disassembly"]`.

If a use seems to be missing and the program is
[exported and indexed](program-search.md), search for the text that Ghidra's
C has for it, with the quotes: `"DAT_004655b0 + 0x94"`. That finds functions
that write the place in just this way, so it is a second look and not a full
list.

## Find globals and fields

**`find_global`** sorts by size, the largest first, because large tables and
configuration are often what you look for. `query` is a part of the name.
`type` is the exact type, also of the elements of an array. `typed` is
`false` if Ghidra only knows that the bytes are used. The list has data
that Ghidra defined, and `gaps` reminds you that an address that nobody
defined is not in it.

**`find_field`** first looks for the exact name or the end of a path. Only
if there is none, it looks for a part of the name, and the row has
`method` `contains`. `elements` is the number of array elements that the
path stands for. `struct_offset` counts from the start of `struct`, and
`offset` from the start of the global. A field of a type that no global
has gets a path that starts with the type. So does a query that itself
starts with a type, as `endpoint.port`.

What Ghidra's bridge does not report:

- **Members of a union.** `gaps` then says so. Read the C of
  a function that uses it.
- **The target of a typedef.** The tool takes a structure of the same size
  and nearly the same name, such as `_config_t` for `config_t`. Otherwise
  `gaps` has `TARGET_NOT_REPORTED`, and fields inside it are missing.
  Look for the field under the name of the structure, and for the global
  with `find_global`. Its value is shown without a sign or as raw bytes.
- **The place of a bit field.** The tool computes it for fields that
  follow each other. An unnamed gap, or a field that the bridge leaves
  out, makes it wrong. If the structure has bits left over, `gaps` names
  `bit_offset`. Check the value in the C or the disassembly.
- **The length of an open array**, as `char body[]` at the end of a
  structure. Its field has the size 0. Give an element, as
  `packet.body[3]`. `gaps` has `LAYOUT_INCOMPLETE` if you ask for the
  whole.
- **Which of two structures with one name is meant.** The bridge ignores
  upper and lower case and folders. `gaps` then has `AMBIGUOUS_NAME`,
  and the fields can be those of the other structure.

## Read saved values: read_data

The target is a path from `find_field`, such as `settings.peers[3]`, an id
or an address. You get one row for each value:

```json
{"program": "settings", "path": "settings.mode", "offset": 0, "type": "mode", "value": "7421 (MODE_BUSY)"}
```

A pointer has `to`, with the function, the global or the text that it
points to. So a table of commands shows names and handlers together.
`settings.peers[].port` reads that field of every element. With `length`
you get raw bytes from an address.

**These are the values in the file, not those at run time.** For data
without a saved value, such as `.bss`, `gaps` has `UNINITIALIZED`. One
question reads at most 5,000 values. Ask for a part of a larger table.

## Types and numbers

**`find_type`** finds a type or an enum member by name. The case does not
matter. If no type has exactly this name, you get types and members that
have it in their name. With `value` it lists the enum members that have
this value. Two
enums can have the same number, so that alone is only a candidate. With
`query` and `value` together it names the value in that enum, also as a
combination of flags.

**`find_number`** finds a number in instructions and in saved data. It also
tries the number in network byte order and, in instructions, the negated
number. `encoding` says which one matched. An instruction that holds the
number twice has one row, with the constant before the offset. `kind` is `immediate` for a constant,
`displacement` for an offset from a pointer, `address` or `data`.

- **Give `function` for a small number.** `0` or `8` is everywhere.
- **Saved values of 2 bytes need `"scope":"data"`.** Values of 1 byte are
  not searched. `gaps` says both.
- **A packed structure can have a number at any address.** Small numbers
  are there too often by chance, so they are only counted in `gaps`.
  Read such a structure with `read_data`.
- A number that the compiler computes in steps is not found.
