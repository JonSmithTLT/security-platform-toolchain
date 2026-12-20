"""Join a directed GitNexus context pair to independent, one-based Git citations."""

import io
import re
import time
from collections import Counter

from commands import source_git, source_search
from scripts import gitnexus_mcp as mcp


def _symbol(data, selection):
    mcp.require(mcp.complete(data, status="found") and mcp.complete(data.get("symbol")), "SYMBOL_UNAVAILABLE")
    row = data["symbol"]
    start, end = row["startLine"], row["endLine"]
    mcp.require(row["name"] == selection["query"] and row["filePath"] == selection["path"]
                and isinstance(row["uid"], str) and 0 < len(row["uid"]) <= 2048
                and type(start) is int and type(end) is int and 0 <= start <= end < source_git.MAX_BLOB,
                "WRONG_SYMBOL")
    return {key: row[key] for key in ("name", "filePath", "uid", "startLine", "endLine")}


def _links(data, direction, endpoint):
    if not isinstance(data.get(direction), dict):
        return False
    wanted = {key: endpoint[key] for key in ("name", "filePath", "uid")}
    # Allow unrelated calls. A repeated or conflicting identity is inconclusive.
    rows = [row for row in mcp.calls(data, direction)
            if row["uid"] == wanted["uid"] or
            (row["name"], row["filePath"]) == (wanted["name"], wanted["filePath"])]
    return rows == [wanted]


def _supports_tests(schema):
    if not isinstance(schema, dict) or schema.get("type") != "object":
        return False
    params = schema.get("properties")
    required = schema.get("required", [])
    expected = dict(repo="string", direction="string", target="string", maxDepth="number", includeTests="boolean")
    if (not isinstance(params, dict) or not isinstance(required, list)
            or any(not isinstance(key, str) or key not in expected for key in required)
            or any(not isinstance(params.get(k), dict) or params[k].get("type") != v for k, v in expected.items())):
        return False
    depth = params["maxDepth"]
    lower, upper = depth.get("minimum", 1), depth.get("maximum", 32)
    directions = params["direction"].get("enum", ["upstream"])
    return (type(lower) in (int, float) and type(upper) in (int, float) and lower <= 2 <= upper
            and isinstance(directions, list) and "upstream" in directions)


def _same(row, endpoint):
    # Context calls the identifier uid. Impact calls the same field id.
    return (mcp.complete(row) and row.get("id") == endpoint["uid"]
            and row.get("name") == endpoint["name"] and row.get("filePath") == endpoint["filePath"])


async def _test_files(tool, schema, repository, tests, caller, callee):
    """Intersect two-hop impact with caller mentions on this Git test page."""
    if not _supports_tests(schema):
        return dict(status="unsupported", code="TEST_INCLUSION_UNAVAILABLE", paths=[])
    impact = await tool("impact", repo=repository, target=callee["name"],
                        direction="upstream", maxDepth=2, includeTests=True)
    uncertain = dict(status="inconclusive", code="IMPACT_NOT_CORROBORATED", paths=[])
    if (not mcp.complete(impact) or impact.get("direction") != "upstream"
            or not _same(impact.get("target"), callee) or not isinstance(impact.get("byDepth"), dict)
            or not impact["byDepth"].keys() <= {"1", "2"}):
        return uncertain
    direct, second = (impact["byDepth"].get(key, []) for key in ("1", "2"))
    seen = {callee["uid"]}
    for depth, rows in ((1, direct), (2, second)):
        if not isinstance(rows, list):
            return uncertain
        for row in rows:
            if (not mcp.complete(row) or type(row.get("depth")) is not int or row["depth"] != depth
                    or not all(isinstance(row.get(k), str) and row[k] for k in ("id", "name", "filePath", "relationType"))
                    or row["id"] in seen):
                return uncertain
            seen.add(row["id"])
    if (type(impact.get("impactedCount")) is not int or impact["impactedCount"] != len(direct) + len(second)
            or not any(_same(row, caller) and row["relationType"] == "CALLS" for row in direct)):
        return uncertain
    # A depth bucket cannot tell us which of several direct callers led here.
    token = _token(caller["name"])
    files = {record["path"] for record in tests["records"] if token.search(record["text"].encode())}
    matches = sorted({row["filePath"] for row in second if row["filePath"] in files and row["relationType"] == "CALLS"})
    if matches:
        return dict(status="candidates", code=None, paths=matches)
    return dict(status="inconclusive", code="NO_TEST_OVERLAP", paths=[])


async def read(call, expected):
    """Inspect exact paths in one pinned session without full-text search."""
    state, literals = expected
    impact = await mcp.discover(call)

    async def tool(route, **args):
        reply = await call("tools/call", {"name": route, "arguments": args})
        return mcp.payload(reply, code="SYMBOL_UNAVAILABLE" if route == "context" else "TOOL_ERROR")

    await mcp.registry(call, state["repository"], state)

    async def context(selection):
        result = await tool("context", repo=state["repository"], name=selection["query"],
                            file_path=selection["path"])
        return result, _symbol(result, selection)

    outgoing, caller = await context(literals["caller"])
    incoming, callee = await context(literals["callee"])
    mcp.require(caller["uid"] != callee["uid"] and _links(outgoing, "outgoing", callee)
                and _links(incoming, "incoming", caller), "EDGE_NOT_CORROBORATED")
    tests = None
    if literals["tests"] is not None:
        tests = await _test_files(tool, impact, state["repository"], literals["tests"], caller, callee)
    return caller, callee, tests


def _token(name):
    return re.compile(rb"(?<![A-Za-z0-9_])" + name.encode("ascii") + rb"(?![A-Za-z0-9_])")


def _anchor(repo, selection, symbol, target=None):
    """Tie the parser span to Git. A mention alone cannot identify a call site."""
    record = selection["records"][0]
    coverage = {"bytes": 0, "skipped": Counter()}
    deadline = time.monotonic() + source_git.SECONDS
    (path, blob, raw), = source_git.blobs(repo, record["commit"], record["path"].encode(), coverage, deadline)
    mcp.require(path == record["path"] and blob == record["blob"], "BLOB_CHANGED")
    # The pinned 1.6.3 context route counts from zero. Git starts at one.
    start, end = symbol["startLine"] + 1, symbol["endLine"] + 1
    name = _token(symbol["name"])
    mention = _token(target) if target else None
    first = reference = None
    for number, line in enumerate(io.BytesIO(raw), 1):
        if number < start:
            continue
        if line.endswith(b"\n"):
            line = line[:-1].removesuffix(b"\r")
        if number == start:
            mcp.require(name.search(line) and len(line) <= source_search.MAX_LINE, "UNANCHORED_SYMBOL")
            first = {**record, "line": number, "text": line.decode(), "name": symbol["name"],
                     "end_line": end, "uid": symbol["uid"]}
        if mention and reference is None and mention.search(line):
            mcp.require(len(line) <= source_search.MAX_LINE, "SEARCH_LIMIT")
            reference = {**record, "line": number, "text": line.decode()}
        if number == end:
            source_git.remaining(deadline)
            mcp.require(not mention or reference, "NO_CALLEE_MENTION_IN_SPAN")
            return first, reference
    raise mcp.Failed("UNANCHORED_SYMBOL")


def cite(repo, state, literals, evidence):
    caller, callee, tests = evidence
    left, mention = _anchor(repo, literals["caller"], caller, callee["name"])
    right, _ = _anchor(repo, literals["callee"], callee)
    return dict(kind="static_call", provider="gitnexus", version=mcp.VERSION,
                generation_sha256=state["generation_sha256"], caller=left, callee=right,
                first_callee_mention=mention, test_files=tests)
