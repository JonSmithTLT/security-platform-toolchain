# Compare data in two saved programs

Start with [the server guide](ghidra-server.md). You need the verified
reader image, the `reader` command array from that guide and permission
to read both saved programs. Use the following launch in your stdio MCP
client. It advertises eight tools. The default `mcp` launch retains six.

```bash
"${reader[@]}" -i "$image" mcp --with-data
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

Both operations use the [same typed result](ghidra-server.md#keep-a-session-open-for-an-agent)
as the default tools. Read `structuredContent`. The single text block
encodes the same object for text-only clients. Replace `HANDLE_A` with
the returned ID. Supply only the arguments shown for each operation.
`struct_layout` also takes the optional `cursor` and `nested` described
below.

### `defined_data`

```json
{"program_id":"HANDLE_A","offset":0,"limit":20}
```

A successful `defined_data` result reports the saved listing in provider
order. Each row has `block`, `address` (hex string), `label`, `type` and
`size` in bytes. Cite the entire `source` (server ID, repository, program
path and revision), block and address together. Different blocks can
share the same numeric address. Source plus numeric address alone can
lose rows. The session handle expires on close.

Use `limit` from 1 to 20. A request with offset 20 and limit 20 for a
23-row listing yields the following page metadata.

```json
{"offset":20,"limit":20,"returned":3,"total":23,"next_offset":null}
```

Start at zero and follow **only** `next_offset`. Stop on JSON null, even
after a full page. Never advance by the echoed `offset`. For a complete
scan, keep one chain of requests per handle. Check the expected source,
the same total, `page.returned == len(records)` and an advancing next
position equal to `offset + returned`. Bound the number of requests by
the first total and chosen page size. Stop if any check fails. Verify
the final row count against the total, including an empty first page.

The reader checks repeated or decreasing numeric addresses separately
for each block across consecutive pages. Changing the offset out of
sequence starts a new ordering check. The reader retains at most 4,096
block positions per chain. It rejects malformed rows, missing labels,
nonpositive sizes and programs reported with multiple address spaces.

### `struct_layout`

```json
{"program_id":"HANDLE_A","name":"Reading"}
```

Use a plain case-sensitive C identifier of up to 128 characters. The
reader searches the whole type inventory first, page by page. A
successful `structure` result has one row with `name`, `type_path`,
`size`, `alignment` and a `fields` array. Cite the full source plus type
path and field byte offset. Each field has `name`, `type`, `offset` and
`size`. Gaps are allowed. The output describes the provider's saved
byte layout. It cannot establish source-level packing rules,
function-pointer targets or a runtime dispatch path. An empty result
means no matching name was returned by this lookup.

A structure with at most 256 fields and only named, separate members
gives the same reply as earlier readers. Other shapes add keys only
where they apply:

| Shape | What the field or record adds |
|---|---|
| Unnamed member | `name` is `field_0x<offset>` in lowercase hex, with `_1`, `_2` and so on when that name is taken. `unnamed` is `true`. The name is stable for the same saved layout. |
| Members that start together or share bytes, such as bitfields or an overlay | Each has `view` with the `offset`, `size` and number of `members` of the shared byte range. `bit_offset` and `bit_size` are `null`: the bridge reports bytes, not bit positions. |
| Zero-size member, such as `char data[]` | `size` is 0. |
| Structure with no defined members | `fields` is empty. |
| Union | `type_kind` is `"union"`, `alignment` is `null` and `fields` is empty. `unknown` lists `members` and `alignment` with the reason `not_reported_by_bridge`. The bridge lays out structures only. |

A single bitfield that shares no byte with another member looks like an
ordinary member. Ghidra's type label for it usually ends in `:width`, but
the reader does not read bit positions from labels.

#### More than 256 fields

The reply then has a `page` object and the first 256 fields:

```json
{"offset":0,"returned":256,"total":3301,"next_cursor":"256.5f0c2d81a9e4b730"}
```

Call again with the same handle and name, plus `"cursor"` set to
`page.next_cursor`. Stop when it is null. Join the `fields` arrays in
order. The cursor is bound to the layout it came from. If that layout
reads differently on the next call, the reply is the error
`CURSOR_STALE`: start again without a cursor. A cursor past the end is
`INVALID_ARGUMENT`. Each page reads the whole layout again from the
provider.

#### Nested structures

By default the reader does not open member types. Add `"nested": true`
to give each member whose type is a structure or union, or an array of
one, a `nested` object:

```json
{"kind":"struct","type_path":"/cfg/Inner","children":2,
 "next":{"tool":"struct_layout","arguments":{"program_id":"HANDLE_A","name":"Inner"}}}
```

`children` is the nested structure's field count. Make the `next` call
to read it. A union has `children: null`. `kind` is `"ambiguous"` when
more than one type has that name, and `"unknown"` when its name search
is over the limit below. Both have `next: null`. Members whose type is
a pointer, a bitfield, a typedef, an enum or a built-in type get no
`nested` object. A typedef of a structure is not followed, because the
bridge does not report its target. The reader looks up each member type
once per handle, which adds calls to the first page that uses it. It
searches only structures and unions first, so a built-in or typedef name
costs two short searches. The type search for the requested name is
also kept per handle, so later pages repeat only the layout read.

## When to stop

| Result | What to do |
|---|---|
| `AMBIGUOUS_TYPE` | More than one candidate has the same case-folded name. Inspect the categories in Ghidra. The upstream layout call cannot select a category. |
| `TYPE_MATCH_LIMIT` | More than 10,000 type names or paths contain the requested name. Earlier readers stopped at 100. Do not select a partial match. |
| `UNSUPPORTED_TYPE` | Check the exact case. Only a structure or a union can be read. A typedef, enum or other type is refused. |
| `UNSUPPORTED_LAYOUT` | Earlier readers only, for an empty structure or one over 256 fields. This reader pages instead. |
| `CURSOR_STALE` | The layout changed since the cursor was issued, or the cursor belongs to another type. Start again without a cursor. The session stays open. |
| `DATA_BLOCK_LIMIT`, `partial` or `INCONSISTENT_RESULT` | Discard the incomplete scan. Check the original listing and reopen the saved revision in a fresh session. |
| Other errors | Follow the [server recovery steps](ghidra-server.md). Never publish a partial result or substitute a different revision. |

The [function export](ghidra-export.md) still contains functions only.
These additional reads stay separate. They do not populate a search
index, link a structure to a definition by name alone, or infer a call
between the two files.
