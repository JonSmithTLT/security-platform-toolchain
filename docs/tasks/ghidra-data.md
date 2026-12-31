# Compare data in two saved programs

Start with [the server guide](ghidra-server.md). You need the verified
reader image, the `reader` command array from that guide and permission
to read both saved programs. Use the following launch in your stdio MCP
client. The server also has tools that [find functions](ghidra-research.md).

```bash
"${reader[@]}" -i "$image" mcp
```

## Follow a data label to its saved layout

1. Use `repositories` and `browse` to choose two programs with different
   file names in one repository. Record their exact paths and current
   Ghidra revisions. Start with a structure you can independently check.
2. Call `open_program` twice in the **same client session** with the
   selected repository, program path and revision. Copy each returned
   `program_id`. Assign the handles to A and B in your notes.
3. Call `defined_data` on A. Look for a known label and compare its
   block, address, type and byte size with the saved listing. Use the
   continuation rule below. A generated label such as `DAT_00101000`
   can describe a header, string or table. The presence of a label alone
   does not prove that the original source declared a global variable.
4. Call `struct_layout` with A's handle and the exact C structure or
   union name. Repeat on B. Compare the returned type paths, sizes and
   fields.
   Two files may define `Reading` differently. A valid result can have
   two 2-byte fields in A and two 8-byte fields in B. Never reuse a
   layout on the strength of the short name or byte size alone.
5. Recheck A with the first handle. Close A, then call `programs` and
   confirm B remains available. Read B's functions or data before closing
   it. Neither program needs a new analysis for these reads.

## Requests and evidence

Both tools give [the same seven keys](answers.md)
as every other. Read `structuredContent`. The single text block
encodes the same object for text-only clients. The rows are in `data.rows`. Replace `HANDLE_A` with
the returned ID. Supply only the arguments shown for each operation.
`struct_layout` also takes the optional `cursor` and `nested` described
below.

### `defined_data`

```json
{"program_id":"HANDLE_A","offset":0,"limit":20}
```

A successful `defined_data` result reports the saved listing in provider
order. Each row has `block`, `address` (hex string), `label`, `type` and
`size` in bytes. Cite the entire `data.source` (server ID, repository, program
path and revision), block and address together. Different blocks can
share the same numeric address. Source plus numeric address alone can
lose rows. The session handle expires on close.

Use `limit` from 1 to 20. Start at offset zero and go on with the arguments in
`next` until it is null, even after a full page. For a complete
scan, keep one chain of requests per handle. Check the expected source,
the same `data.total`, and that the offset in `next` is the last one plus
the number of rows. Stop if any check fails. Verify
the final row count against the total, including an empty first page.

A `label`, `type` or `block` of more than 1,024 characters, as long C++
names can be, is cut there. The row then has `shortened` with the full
`length` in characters and the `sha256` of each cut text in UTF-8, so you can
still tell whether two of them are equal. `gaps` has `TEXT_SHORTENED` with the
first 20 addresses and the `count` of all, and `status` is `partial`. No row is
missing for that reason. `struct_layout` does the same for the `type` of a
field, and `gaps` names the fields. A cut type of a bitfield has lost its
`:<bits>`, so take the width from `bit_size`.

The reader checks repeated or decreasing numeric addresses separately
for each block across consecutive pages. Changing the offset out of
sequence starts a new ordering check. The reader keeps one address
cursor per block, keyed by a fixed-size digest of the block name, so a
chain can cross any number of blocks. It rejects malformed rows, missing
labels, nonpositive sizes and programs reported with multiple address
spaces.

### `struct_layout`

```json
{"program_id":"HANDLE_A","name":"Reading"}
```

Use a plain case-sensitive C identifier of up to 128 characters. The
reader searches the whole type inventory first, page by page. A
successful `structure` result has one row with `name`, `type_path`,
`size`, `alignment`, a `fields` array, `field_total` and
`fields_complete`. Cite the full source plus type path and field byte
offset. Each field has `name`, `type`, `offset` and `size`. Gaps are
allowed.

`field_total` is the number of fields in the whole layout, counted after
the reader names unnamed members. `fields_complete` is `true` only when
this row's `fields` holds all of them. Check `fields_complete` before you
treat `fields` as the whole structure.

The output describes the provider's saved byte layout. It cannot
establish source-level packing rules, function-pointer targets or a
runtime dispatch path. An empty result means no matching name was
returned by this lookup.

A structure with at most 256 fields and only named, separate members,
none of them a bitfield, gives the reply of earlier readers plus
`field_total` and `fields_complete: true`. Other shapes add keys only
where they apply:

| Shape | What the field or record adds |
|---|---|
| Unnamed member | `name` is `field_0x<offset>` in lowercase hex, with `_1`, `_2` and so on when that name is taken. `unnamed` is `true`. The name is stable for the same saved layout. |
| Members that start together or share bytes, such as bitfields or an overlay | Each has `view` with the `offset`, `size` and number of `members` of the shared byte range. The members of one view are listed next to each other. Each also has `bit_offset` and `bit_size`. |
| Bitfield | Ghidra labels a bitfield's type `<base>:<bits>`, such as `uint:3`. `bit_size` is that width when it fits in the member's bytes, otherwise `null`. A bitfield that shares no byte with another member also has these keys, without `view`. `bit_offset` is always `null`: the bridge reports bytes, not bit positions. Other members of a view have `bit_size: null`. |
| Zero-size member, such as `char data[]` | `size` is 0. |
| Structure with no defined members | `fields` is empty, `field_total` is 0 and `fields_complete` is `true`. |
| Union | `type_kind` is `"union"`, `alignment` is `null` and `fields` is empty. The answer is `partial`. The gap `NOT_REPORTED_BY_BRIDGE` is about the members: the bridge lays out structures only. `NOT_READ` is about the alignment: the bridge can report it, but this reader does not ask. The member count is unknown too, so `field_total` is `null` and `fields_complete` is `false`. |

#### More than 256 fields

The reply then has the first 256 fields, their number in `data.total`, and the arguments of the next page:

```json
{"program_id":"HANDLE_A","name":"Big","cursor":"256.5f0c2d81a9e4b730"}
```

The status is still `ok`. Each page's row has `field_total` 3301 and
`fields_complete: false`, the last page included, because no one page
holds every field. Earlier readers refused such a structure with
`UNSUPPORTED_LAYOUT`.

Call again with `next`. Stop when it is null. Join the `fields` arrays in
order, and check that the joined count equals `field_total`. A page can
end inside a view, so its members can span two pages.
The cursor is bound to the layout it came from. A cursor from another
type gives the error `CURSOR_STALE`: start again without a cursor. A
handle reads one saved revision, so its layout does not change between
pages. A cursor past the end is `INVALID_ARGUMENTS`. Each page reads the
whole layout again from the provider.

#### Nested structures

By default the reader does not open member types. Add `"nested": true`
to give each member whose type is a structure or union, or an array of
one, a `nested` object:

```json
{"kind":"struct","type_path":"/cfg/Inner","children":2,
 "next":{"tool":"struct_layout","arguments":{"program_id":"HANDLE_A","name":"Inner"}}}
```

`children` is the nested structure's field count. Make the `next` call
to read it. A union has `children: null`. Only `struct` and `union`
have a `next` call. The other kinds have `next: null`:

| `kind` | Meaning |
|---|---|
| `ambiguous` | More than one type has that name. |
| `typedef` | The type is a typedef, so it may name a structure. `reason` is `target_not_reported`: the bridge does not report what a typedef names, so the reader does not follow it. `type_path` is `null` if more than one typedef has that name. |
| `unknown` | The reader did not finish the lookup. `reason` says why. `lookup_budget`: this reply used its lookups; repeat the same call to continue. `match_limit`: one of its searches matched over 6,400 type names or paths. `lookup_failed`: the provider refused the lookup, or its reply was malformed or cut short. The session stays open, and every open program was checked again. This result is kept for the handle. Call `struct_layout` on that type name to read it directly or to see the error. |

Members whose type is a pointer, a bitfield, an enum or a built-in type
get no `nested` object. So does a member type whose typedef search
matches over 6,400 typedef names or paths, because the reader cannot
then tell it from a built-in type.

The reader looks up each member type once per handle and keeps the
result. It searches structures, unions and then typedefs by kind first.
Only an exact structure or union name gets the search of every kind and
a layout read. One reply spends at most 64 provider calls on these
lookups. The members it did not reach are `unknown` with
`lookup_budget`. Repeat the same call until none are left; the results
already found are kept, so each repeat gets further. The answer also has these in `gaps`. Because of this
budget, a nested reply that was cut short is not asked again in smaller
pieces. A direct call on the type name does ask its type search again,
so it can succeed while the member stays `lookup_failed`. The type
search for the requested name is also kept per handle, so later pages
repeat only the layout read. An upstream error that leaves
`error.session` `open` drops all kept lookups, so the next call asks the
provider again.

## When to stop

| Result | What to do |
|---|---|
| `AMBIGUOUS_TYPE` | More than one candidate has the same case-folded name. Inspect the categories in Ghidra. The upstream layout call cannot select a category. |
| `TYPE_MATCH_LIMIT` | More than 10,000 type names or paths contain the requested name. Earlier readers stopped at 100. Do not select a partial match. |
| `UNSUPPORTED_TYPE` | Check the exact case. Only a structure or a union can be read. A typedef, enum or other type is refused. |
| `UNSUPPORTED_LAYOUT` | Earlier readers only, for an empty structure or one over 256 fields. This reader pages instead. |
| `CURSOR_STALE` | The cursor belongs to another type or another layout. Start again without a cursor. The session stays open. |
| `partial` or `INCONSISTENT_RESULT` | Discard the incomplete page or layout. If `error.session` is `open`, ask for the same offset or `cursor` again, or start again from the first page. Otherwise check the original listing and reopen the saved revision in a fresh session. |
| `DATA_BLOCK_LIMIT` | Only older readers send it. They kept at most 4,096 block positions per scan. This reader has no such limit. |
| Other errors | Follow the [server recovery steps](ghidra-server.md). Never publish a partial result or substitute a different revision. |

The [function export](ghidra-export.md) still contains functions only.
These additional reads stay separate. They do not populate a search
index, link a structure to a definition by name alone, or infer a call
between the two files.
