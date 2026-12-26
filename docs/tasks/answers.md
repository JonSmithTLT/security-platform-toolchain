# Read the answers of SPT in a program

A site, a script or an agent that reads what SPT answers needs one reader.
Every answer in this form has the same seven keys, whatever you asked.

These answer in this form now:

| What | Where |
|---|---|
| `spt-search` | Its tools, its [HTTP paths](program-search.md#use-it-from-a-dashboard) and `program_search` on the command line |
| [`spt find-fix --json`](find-fix.md) | Which commit fixed a crash, and which releases have it |
| The health of every server | `/v1/health`, the tool `server_status` and [`spt servers --json`](server-status.md) |
| A request that a server refuses | Every address, such as one without the right token |

The other tools of `spt-source` and `spt-ghidra` and the jobs, such as exports, fuzzing and
scans, still have forms of their own. Their guides show them.

## The seven keys

```json
{
  "schema": "spt.answer/1",
  "data_schema": "spt.search/1",
  "status": "partial",
  "gaps": [{"code": "NOT_INDEXED_YET", "message": "Exports, repositories or documents that still wait ...", "count": 2}],
  "next": {"query": "sensor", "limit": 1, "cursor": "2-all-1-60798d9d03f8"},
  "data": {"matched": "all_words", "hits": []},
  "error": null
}
```

| Key | What it has |
|---|---|
| `schema` | `spt.answer/1`, the form itself |
| `data_schema` | What `data` holds. Null if the request was refused before that was known |
| `status` | One of the six words below |
| `gaps` | What the answer lacks. Each has a `code` and a `message`, and where they are known `count`, `percent` and `at`, which names the first 20 places. Without `count`, there can be more than `at` names |
| `next` | All arguments of the call that reads the next page, or null. Send them as they are. For a command they are its options, beside those that name a file, such as `--index` |
| `data` | The answer |
| `error` | Null, or a `code`, a `message` and `retry` |

| `status` | Meaning | `gaps` |
|---|---|---|
| `ok` | An answer, and SPT knows of nothing that it lacks | Empty |
| `partial` | An answer that lacks something | At least one |
| `empty` | There is nothing, and SPT knows of nothing in the way that it could not look at | Empty |
| `unknown` | Nothing was found, but not everything could be looked at. Do not read it as "there is none" | At least one |
| `running` | Work that goes on. `data.progress` has the step, `done`, `total` and `percent`. Ask again | Empty |
| `error` | No answer. `data` can still have what was done before | Any |

`ok` is about the answer, not about the thing that you asked for. The health of a
server that is failing is an `ok` answer, and `data.state` says `failing`.
`ok` can also have a `next`: this page is whole, and there are more.

| `error.retry` | What helps |
|---|---|
| `same` | The same question again, a little later |
| `restart` | The question from its start: without the cursor, or a new search |
| `no` | Change the question, or do what `message` says |

## A reader

This Python is enough for every answer:

```python
def read(answer):
    if answer["error"]:
        return f"failed: {answer['error']['code']}, {answer['error']['message']}"
    text = answer["status"]
    if answer["gaps"]:
        text += ", but: " + " ".join(gap["message"] for gap in answer["gaps"])
    return text + (" There is another page." if answer["next"] else "")
```

- Decide by `status`, by the codes and by `retry`, never by the text of a `message`.
- Accept codes and fields that you do not know.
- The HTTP status says whether the server could answer the question. Asking for an
  import that failed gives 200, and the `error` of that import.
- Only `/healthz` has no such answer. It needs no token and is for Docker. What the
  MCP library itself refuses, such as a message that is no MCP, has the form of MCP.

## The forms of `data`

[`schemas/answers`](../../schemas/answers/) has a JSON Schema for each
`data_schema`, such as `spt.search.1.json` for `spt.search/1`, and `spt.answer.1.json` for
the seven keys. The tests check the real answers against them.

| `data_schema` | From |
|---|---|
| `spt.search/1` | `search`, `/v1/search`, `program_search search` |
| `spt.evidence/1` | `get_evidence`, `/v1/evidence`, `program_search evidence` |
| `spt.collections/1` | `collection_status`, `/v1/status`, `program_search status` |
| `spt.import-job/1` | `/v1/import`, `/v1/job` |
| `spt.index-change/1` | `program_search import`, `import-files` and `remove` |
| `spt.server-health/2` | `/v1/health`, `server_status` |
| `spt.servers/1` | `spt servers --json` |
| `spt.find-fix/1` | `spt find-fix --json`, and its `result.json` |

## What stays the same

This promise starts with version 1.0.0. Release candidates can still change the forms,
and [the migration guide](../../MIGRATING-1.0.md) says how.

| Change | When it can happen |
|---|---|
| A new field in `data`, a new code | Any time |
| The words of a `message` | Any time |
| A field of `data` goes away, gets another name or another meaning | Only with a new number in its `data_schema`, and a line in the migration guide |
| The seven keys, the six words of `status`, the three of `retry` | Only with SPT 2 |
