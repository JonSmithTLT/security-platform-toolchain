"""Check Git, a selected call and two known queries on an offline GitNexus receiver."""

import argparse
import asyncio
import os
import re
import tempfile
from pathlib import Path

from commands import source_calls, source_git, source_search
from scripts import gitnexus_mcp as mcp, qualify_gitnexus as receiver


QUERY_ARGS = {"limit": 5, "max_symbols": 10, "include_content": False}
MAX_DEFINITIONS = 20  # Separate cap in the GitNexus 1.6.3 query implementation.


def _schema(schema):
    def require(valid):
        mcp.require(valid, "QUERY_UNSUPPORTED")

    expected = dict(repo="string", query="string", limit="number", max_symbols="number", include_content="boolean")
    require(isinstance(schema, dict) and schema.get("type") == "object")
    properties, required = schema.get("properties"), schema.get("required", [])
    require(isinstance(properties, dict) and isinstance(required, list)
            and all(isinstance(k, str) and k in expected for k in required))
    for name, kind in expected.items():
        field = properties.get(name)
        require(isinstance(field, dict) and field.get("type") == kind)
        if kind == "number":
            low, high = field.get("minimum", 1), field.get("maximum", 200)
            require(type(low) in (int, float) and type(high) in (int, float) and low <= QUERY_ARGS[name] <= high)


def _warning(row):
    """Classify a provider diagnostic without including its text in the answer."""
    mcp.require(isinstance(row["warning"], str) and row["warning"].strip(), "QUERY_SHAPE")
    return "FTS_UNAVAILABLE" if row["warning"].startswith("FTS extension unavailable") else "PROVIDER_WARNING"


def _complete(row):
    if isinstance(row, dict) and "warning" in row:
        raise mcp.Failed(_warning(row))
    return mcp.complete(row)


def _control(data, target, symbol):
    """Use positions in the symbol lists. Process titles and snippets are insufficient."""
    def require(valid):
        mcp.require(valid, "QUERY_SHAPE")

    warning = None
    if isinstance(data, dict) and "warning" in data:
        # The pinned query route can send a diagnostic alongside usable counts.
        # Keep the counts, but never accept a match from a warned response.
        warning = _warning(data)
        data = {k: v for k, v in data.items() if k != "warning"}
    require(_complete(data))
    processes = data.get("processes")
    require(isinstance(processes, list) and len(processes) <= QUERY_ARGS["limit"])
    counts = {}
    for item in processes:
        require(_complete(item) and isinstance(item.get("id"), str)
                and item["id"] and item["id"] not in counts)
        counts[item["id"]] = 0
    control = dict(target=target, warning=warning, processes=len(processes), match=None)
    signature = []
    # Only returned processes can contribute symbols to the deduplicated list.
    bounds = {"process_symbols": len(processes) * QUERY_ARGS["max_symbols"], "definitions": MAX_DEFINITIONS}
    seen = set()
    for group, maximum in bounds.items():
        rows = data.get(group)
        require(isinstance(rows, list) and len(rows) <= maximum)
        control[group] = len(rows)
        for rank, row in enumerate(rows, 1):
            require(_complete(row) and all(
                isinstance(row.get(k), str) and row[k] for k in ("name", "filePath", "id")))
            uid = row["id"]
            require(uid not in seen)
            seen.add(uid)
            if group == "process_symbols":
                pid = row.get("process_id")
                require(isinstance(pid, str) and pid in counts and counts[pid] < QUERY_ARGS["max_symbols"])
                counts[pid] += 1
            signature.append((group, uid))
            if uid == symbol["uid"]:
                require(row["name"] == symbol["name"] and row["filePath"] == symbol["path"]
                        and type(row.get("startLine")) is int and row["startLine"] + 1 == symbol["line"]
                        and type(row.get("endLine")) is int and row["endLine"] + 1 == symbol["end_line"])
                if not warning:
                    control["match"] = dict(group=group, position=rank)
    return control, signature


async def _read(call, expected):
    state, graph = expected
    schema = await mcp.discover(call, optional="query")

    await mcp.registry(call, state["repository"], state)
    _schema(schema)
    controls, signatures = [], []
    for target in ("caller", "callee"):
        symbol = graph[target]
        args = dict(repo=state["repository"], query=symbol["name"], **QUERY_ARGS)
        reply = await call("tools/call", {"name": "query", "arguments": args})
        data = mcp.payload(reply, validate=_complete, code="QUERY_SHAPE")
        control, signature = _control(data, target, symbol)
        controls.append(control)
        signatures.append(signature)
    for warning in ("FTS_UNAVAILABLE", "PROVIDER_WARNING"):
        if any(c["warning"] == warning for c in controls):
            return controls, warning
    if not all(c["match"] for c in controls):
        return controls, "QUERY_CONTROL_MISSED"
    if signatures[0] == signatures[1]:
        return controls, "QUERY_IDENTICAL_RESULTS"
    return controls, None


def _queries(folder, state, graph):
    """Run in a separate container so a query failure cannot discard an observed edge."""
    try:
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="spt-query-") as scratch:
            with receiver.invocation(folder, state["profile"], "query", without_source=True,
                                     scratch=Path(scratch)) as (cmd, log):
                return asyncio.run(mcp.inspect_graph(cmd, (state, graph), log, reader=_read))
    except source_calls._FAILURES as exc:
        code = source_calls._error(exc)["error"]["code"]
        if code in ("STALE_REGISTRY", "WRONG_REGISTRY", "MCP_VERSION"):
            raise
        return [], code


def check(*, repo, repository, commit, caller, caller_path, callee, callee_path,
          engine=None, image=None, generation=None):
    """Return inspected Git pages even when optional capabilities are unavailable."""
    selected = any(v is not None for v in (engine, image, generation))
    if selected and not (engine in ("docker", "podman") and isinstance(image, str)
                         and re.fullmatch("(sha256:)?[a-f0-9]{64}", image)
                         and isinstance(generation, str) and re.fullmatch("[a-f0-9]{64}", generation)):
        return source_calls._error(source_git.SourceError("INVALID_REQUEST"))
    reply = source_calls.inspect_pair(repo=repo, repository=repository, commit=commit, caller=caller,
                                      caller_path=caller_path, callee=callee, callee_path=callee_path)
    if reply["error"]:
        return reply
    result = {**reply["result"], "query": {"status": "not_checked", "controls": []}}
    try:
        mcp.require(selected, "GRAPH_NOT_CONFIGURED")
        folder, state = source_calls._approved(repo, repository, commit, engine, image, generation)
        graph = source_calls._edge(folder, state, reply["result"])
        controls, code = _queries(folder, state, graph)
        mcp.require(state == source_calls._snapshot(folder, repository, commit, state["profile"]), "STATE_CHANGED")
        query = dict(status="inconclusive" if code else "passed", controls=controls)
        full = {**result, "graph": graph, "query": query}
        source_git.check(len(source_search._json(full)) < source_search.MAX_RESPONSE - 256, "SEARCH_LIMIT")
        if code:
            return source_calls._error(mcp.Failed(code), full)
        return {"status": "ok", "result": full, "error": None}
    except source_calls._FAILURES as exc:
        return source_calls._error(exc, result)


def main(argv=None):
    parser = source_search.Parser(description=__doc__, allow_abbrev=False, argument_default=argparse.SUPPRESS)
    for name in ("repo", "repository", "commit", "caller", "caller-path", "callee", "callee-path"):
        parser.add_argument("--" + name, required=True, action=source_search.Once)
    for name, help_text in (("engine", "docker or podman"), ("image", "full local GitNexus 1.6.3 image ID"),
                            ("generation", "approved generation_sha256 from source_calls identify")):
        parser.add_argument("--" + name, action=source_search.Once, help=help_text)
    try:
        reply = check(**vars(parser.parse_args(argv)))
    except source_git.SourceError as exc:
        reply = source_calls._error(exc)
    print(source_search._json(reply))
    return {"ok": 0, "partial": 2, "error": 1}[reply["status"]]


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
