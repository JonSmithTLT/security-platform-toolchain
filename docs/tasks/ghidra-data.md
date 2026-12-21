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
4. Call `struct_layout` with A's handle and the exact C structure name.
   Repeat on B. Compare the returned type paths, sizes and named fields.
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
reader checks the type inventory first. A successful `structure` result
has one row with `name`, `type_path`, `size`, `alignment` and a `fields`
array. Cite the full source plus type path and field byte offset. Each
named field has `name`, `type`, `offset` and `size`. Gaps are allowed.
The output describes the provider's saved byte layout. It cannot
establish source-level packing rules, bit widths, function-pointer
targets or a runtime dispatch path. It does not expand nested types.
An empty result means no matching name was returned by this lookup.

## When to stop

| Result | What to do |
|---|---|
| `AMBIGUOUS_TYPE` | More than one candidate has the same case-folded name. Inspect the categories in Ghidra. The upstream layout call cannot select a category. |
| `TYPE_MATCH_LIMIT` | The name lookup returned more than 100 candidates. Do not select a partial match. |
| `UNSUPPORTED_TYPE` or `UNSUPPORTED_LAYOUT` | Check exact case, structure kind and field count. The supported shape has 1–256 named, nonoverlapping fields. |
| `partial` or `INCONSISTENT_RESULT` | Discard the incomplete page. If `error.session` is `open`, ask for the same offset again or restart the scan at zero. Otherwise check the original listing and reopen the saved revision in a fresh session. |
| `DATA_BLOCK_LIMIT` | Only older readers send it. They kept at most 4,096 block positions per scan. This reader has no such limit. |
| Other errors | Follow the [server recovery steps](ghidra-server.md). Never publish a partial result or substitute a different revision. |

The [function export](ghidra-export.md) still contains functions only.
These additional reads stay separate. They do not populate a search
index, link a structure to a definition by name alone, or infer a call
between the two files.
