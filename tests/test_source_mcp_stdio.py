"""Run the source server as a subprocess and talk to it with the real MCP SDK client."""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

from commands import source_mcp, source_search
from scripts import source_sample as sample

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:
    # CI installs the SDK from .github/ci/requirements.txt. A skip there would hide a lost test.
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise
    pytest.skip("The mcp SDK is not installed. Install .github/ci/requirements.txt to run the stdio test.",
                allow_module_level=True)


ROOT = Path(__file__).resolve().parents[1]


async def exchange(server, errlog):
    async with stdio_client(server, errlog=errlog) as (rx, tx), ClientSession(rx, tx) as client:
        await client.initialize()
        tools = (await client.list_tools()).tools
        # The client checks structuredContent against the listed outputSchema on success.
        hit = await client.call_tool("search_source", {"query": "return scale_reading(x);", "path": "src/meter.c"})
        bad = await client.call_tool("search_source", {"query": "meter_report", "limit": 21})
        guesses = await client.call_tool("search_source", {"query": ["meterReport", "meter_report", r"[a-z]+_reading"],
                                                           "mode": "regex", "word": True, "path": "src/meter.c"})
        pattern = await client.call_tool("search_source", {"query": "(", "mode": "regex"})
        trace = await client.call_tool("trace_source", {"at": "src/meter.c:11"})
        return tools, hit, bad, guesses, pattern, trace


def answer(reply):
    text, = reply.content
    assert text.type == "text" and json.loads(text.text) == reply.structuredContent
    assert reply.isError is (reply.structuredContent["status"] == "error")
    return reply.structuredContent


def test_stdio_round_trip_lists_the_tool_and_cites_a_committed_line(tmp_path):
    first, _ = sample.history(tmp_path)
    repo = tmp_path / "original"
    args = ["-E", "-B", "-m", "commands.source_mcp", "--repo", str(repo), "--repository", "spt-meter",
            "--commit", first]
    server = StdioServerParameters(command=sys.executable, args=args, cwd=ROOT)
    with open(tmp_path / "server.err", "w", encoding="utf-8") as errlog:
        tools, hit, bad, guesses, pattern, trace = asyncio.run(asyncio.wait_for(exchange(server, errlog), 30))
    # A passing exchange must not hide a traceback or warning from the server.
    assert (tmp_path / "server.err").read_text(encoding="utf-8") == ""

    tool, tracer = tools
    assert tool.name == "search_source" and tool.description == source_mcp.DESCRIPTION
    assert tool.annotations.readOnlyHint and not tool.annotations.destructiveHint
    assert tool.inputSchema == source_mcp.INPUT
    assert tool.outputSchema == source_mcp.output_schema("spt-meter", first)

    assert tracer.name == "trace_source" and tracer.description == source_mcp.TRACE_DESCRIPTION
    assert tracer.annotations.readOnlyHint and tracer.outputSchema == source_mcp.TRACE_OUTPUT

    body = answer(hit)
    assert body["status"] == "ok" and body["error"] is None
    result = body["result"]
    assert result["source"] == {"repository": "spt-meter", "commit": first}
    assert result["coverage"]["complete"] and result["page"]["next_cursor"] is None
    row, = result["records"]
    blob = sample.git(repo, "rev-parse", f"{first}:src/meter.c")
    assert row == dict(repository="spt-meter", commit=first, path="src/meter.c", blob=blob, line=11,
                       text="    return scale_reading(x);")
    assert sample.git(repo, "cat-file", "blob", blob).splitlines()[row["line"] - 1] == row["text"]

    assert answer(bad) == source_search._error("INVALID_REQUEST")

    listed = answer(guesses)["result"]
    assert listed["mode"] == "regex" and listed["word"] is True
    assert [(r["line"], r["matched"]) for r in listed["records"]] == [
        (2, [r"[a-z]+_reading"]), (6, [r"[a-z]+_reading"]), (10, ["meter_report"]), (11, [r"[a-z]+_reading"])]
    assert answer(pattern) == source_search._error("INVALID_PATTERN")

    point, = answer(trace)["result"]["points"]
    assert (point["kind"], point["function"], point["arguments"]) == ("call", "scale_reading", ["x"])
