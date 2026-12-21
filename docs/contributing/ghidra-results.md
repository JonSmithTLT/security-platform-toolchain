# Structured results for the saved-program reader

This contract covers six default reader operations and two additional
read-only operations enabled by [`mcp --with-data`](../tasks/ghidra-data.md).
Local image diagnostics use a [separate command interface](../tasks/ghidra-reader.md).

## Consume one object

Use the MCP `structuredContent` object. A text-only client can decode
the matching JSON text block **once**. If both representations exist,
they must agree. An MCP tool error or an inconsistent response invalidates
the result. Do not attempt to extract rows from diagnostic text.

```json
{
  "schema": "spt.tool-result/1",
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
| `defined_data` (opt-in) | `defined_data` | Block, hexadecimal address, label, type and size in bytes |
| `struct_layout` (opt-in) | `structure` | Name, type path, size, alignment, fields with names, byte offsets, sizes and types, the whole layout's field count (`field_total`) and whether this row holds every field (`fields_complete`). Shared bytes, unnamed members, unions and nested members are marked as the [data guide](../tasks/ghidra-data.md#struct_layout) describes. |

The [schema factory](../../commands/ghidra_reader/responses.py) defines
the exact keys and types per operation. Successful `open_program`,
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

## Decide whether the data can be used

| Status | Consumer action |
|---|---|
| `ok` | Accept the validated rows. Follow `next_offset` on either paged route, and `next_cursor` on a paged `struct_layout`. |
| `empty` | Accept a complete zero-row result. An offset past the end says nothing about earlier pages. |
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

Function addresses must increase numerically across pages. For defined
data, check increasing numeric addresses **within each block** across the
page chain. Different blocks may reuse an address. Cite the source, block
and address together. The [saved function export](../tasks/ghidra-export.md)
does not include the two optional data routes.

The [upstream decoder](../../commands/ghidra_reader/wire.py) accepts
one logical object up to 8 MiB. It rejects conflicting representations,
recursive string encodings, duplicate JSON keys, per-row errors, wrong
types, short pages, unexpected detail keys and mismatched entry points.
It is strict because an older bridge could report an error inside a
string result while `isError` stayed false.
The [decoder cases](../../tests/test_ghidra_wire.py) and
[result examples](../../tests/test_ghidra_responses.py) run offline.
