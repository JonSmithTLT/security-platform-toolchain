"""Bounded, read-only stdio client for GitNexus 1.6.3."""

import asyncio
import json


PROTOCOL = "2025-06-18"
VERSION = "1.6.3"
REPOSITORY = "spt-meter"
TARGET = "/workspace"
CALLER = "meter_report"
SOURCE = "src/meter.c"
DECOY = "src/decoy.c"
MISSING = "meter_absent"
ROUTES = {"list_repos": set(), "context": {"name", "repo", "file_path"}}


class Failed(Exception):
    """Stop qualification with an operator-facing reason."""


def require(condition, reason):
    if not condition:
        raise Failed(reason)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "DUPLICATE_KEY")
    return obj


def complete(row, *, status=None):
    """Only context has an expected status. Missing flags and literal false are equivalent."""
    return (isinstance(row, dict) and not {"error", "warning", "warnings"}.intersection(row)
            and row.get("partial", False) is False and row.get("isError", False) is False
            and ("status" not in row if status is None else row.get("status") == status))


def payload(result, *, validate=complete, code="TOOL_ERROR"):
    """The pinned provider appends a display hint after its JSON text."""
    require(validate(result) and "structuredContent" not in result, code)
    content = result["content"]
    require(isinstance(content, list) and len(content) == 1, "BAD_CONTENT")
    require(validate(content[0]), code)
    require(content[0]["type"] == "text", "BAD_CONTENT")
    text = content[0]["text"]
    data, end = json.JSONDecoder(object_pairs_hook=unique).raw_decode(text)
    prefix = "\n\n---\n**Next:** "
    hint = text[end:]
    require(hint.startswith(prefix) and len(hint[len(prefix):].splitlines()) == 1, "BAD_HINT")
    return data


async def discover(call, *, optional="impact"):
    """Verify required graph routes and return one optional route's schema."""
    cursor = None
    selected = None
    seen, names = set(), set()
    for _ in range(16):
        response = await call("tools/list", {} if cursor is None else {"cursor": cursor})
        require(complete(response), "TOOL_SCHEMA")
        for tool in response["tools"]:
            require(complete(tool), "TOOL_SCHEMA")
            name = tool["name"]
            require(name and name not in names, "DUPLICATE_TOOL")
            names.add(name)
            if name == optional:
                selected = tool.get("inputSchema")
            if name in ROUTES:
                keys = ROUTES[name]
                schema = tool["inputSchema"]
                require(schema["type"] == "object" and set(schema.get("required", [])) <= keys
                        and all(schema["properties"][k]["type"] == "string" for k in keys), "TOOL_SCHEMA")
        if "nextCursor" not in response:
            require(ROUTES.keys() <= names, "MISSING_TOOL")
            return selected
        cursor = response["nextCursor"]
        require(isinstance(cursor, str) and cursor and cursor not in seen, "BAD_CURSOR")
        seen.add(cursor)
    raise Failed("DISCOVERY_LIMIT")


def check_symbol(data, citation):
    require(complete(data, status="found") and complete(data.get("symbol")), "SYMBOL_UNAVAILABLE")
    symbol = data["symbol"]
    # GitNexus 1.6.3 exposes zero-based parser rows. Git citations start at one.
    require(symbol["name"] == citation["name"] and symbol["filePath"] == citation["path"]
            and type(symbol["startLine"]) is int and type(symbol["endLine"]) is int
            and symbol["startLine"] + 1 == citation["first_line"]
            and symbol["endLine"] + 1 == citation["last_line"]
            and isinstance(symbol["uid"], str) and symbol["uid"], "WRONG_SYMBOL")
    return {key: symbol[key] for key in ("name", "filePath", "uid")}


def calls(data, direction):
    require(complete(data.get(direction)), "CALLS_UNAVAILABLE")
    rows = data[direction].get("calls", [])
    require(isinstance(rows, list) and all(complete(row) for row in rows), "CALLS_UNAVAILABLE")
    return [{key: row[key] for key in ("name", "filePath", "uid")} for row in rows]


def check_registry(repos, repository, expected):
    require(isinstance(repos, list) and len(repos) == 1, "WRONG_REGISTRY")
    repo = repos[0]
    require(complete(repo), "WRONG_REGISTRY")
    require(repo.get("name") == repository and repo.get("path") == TARGET and "staleness" not in repo
            and repo.get("lastCommit") == expected["commit"] and repo.get("indexedAt") == expected["indexed_at"],
            "STALE_REGISTRY")


async def registry(call, repository, expected):
    """A failed registry check invalidates the graph even in a later keyword session."""
    try:
        rows = payload(await call("tools/call", {"name": "list_repos", "arguments": {}}))
    except (Failed, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError,
            OSError) as exc:
        raise Failed("WRONG_REGISTRY") from exc
    check_registry(rows, repository, expected)


async def probe(call, expected):
    """Require a directed relationship with independent controls at both ends."""
    await discover(call)

    async def context(name, path=SOURCE):
        args = {"repo": REPOSITORY, "name": name}
        if path is not None:
            args["file_path"] = path
        return payload(await call("tools/call", {"name": "context", "arguments": args}))

    await registry(call, REPOSITORY, expected)
    unqualified = await context(CALLER, None)
    caller = await context(CALLER)
    callee = await context(expected["callee"]["name"])
    decoy = await context(CALLER, DECOY)
    left = check_symbol(caller, expected["caller"])
    right = check_symbol(callee, expected["callee"])
    other = check_symbol(decoy, expected["decoy"])
    require(complete(unqualified, status="ambiguous"), "AMBIGUITY_LOST")
    candidates = unqualified["candidates"]
    require(isinstance(candidates, list) and len(candidates) == 2 and all(complete(row) for row in candidates)
            and {(row["uid"], row["filePath"], row["name"]) for row in candidates}
            == {(left["uid"], SOURCE, CALLER), (other["uid"], DECOY, CALLER)}, "WRONG_CANDIDATES")
    require(len({left["uid"], right["uid"], other["uid"]}) == 3
            and calls(caller, "outgoing") == [right] and calls(callee, "incoming") == [left]
            and not calls(decoy, "outgoing"), "WRONG_EDGE")
    require(await context(MISSING) == {"error": f"Symbol '{MISSING}' not found"}, "MISSING_SYMBOL_CONTROL")
    return {"from": left, "to": right}


async def inspect_graph(command, expected, log, *, reader=probe):
    """Each visit starts and closes a complete JSON-RPC session."""
    process = await asyncio.create_subprocess_exec(
        *command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=log, limit=1024 * 1024,
    )
    request_id = 0

    async def call(method, params, *, notification=False):
        nonlocal request_id
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            request_id += 1
            message["id"] = request_id
        process.stdin.write(json.dumps(message).encode() + b"\n")
        await process.stdin.drain()
        if notification:
            return
        line = await process.stdout.readline()
        require(line.endswith(b"\n"), "MCP_CLOSED")
        response = json.loads(line, object_pairs_hook=unique)
        require(complete(response) and response.get("jsonrpc") == "2.0" and type(response.get("id")) is int
                and response["id"] == request_id
                and isinstance(response.get("result"), dict), "BAD_RPC_REPLY")
        return response["result"]

    try:
        async with asyncio.timeout(90):
            init = await call("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                             "clientInfo": {"name": "spt-graph-check", "version": "1"}})
            require(complete(init) and init["protocolVersion"] == PROTOCOL and "tools" in init["capabilities"]
                    and complete(init["serverInfo"]) and init["serverInfo"]["name"] == "gitnexus"
                    and init["serverInfo"]["version"] == VERSION,
                    "MCP_VERSION")
            await call("notifications/initialized", {}, notification=True)
            edge = await reader(call, expected)
            process.stdin.close()
            require(await process.wait() == 0, "MCP_EXIT")
            return edge
    finally:
        if process.returncode is None:
            process.stdin.close()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except TimeoutError:
                process.kill()
                await process.wait()
