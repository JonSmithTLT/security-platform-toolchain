"""Run the source server as a subprocess and talk to it with the real MCP SDK client."""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

from commands import answer as formats, source_mcp, source_search
from containers import source_sample as sample
from containers.every_tool import lines
from tests import answers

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
        bad = await client.call_tool("search_source", {"query": "meter_report", "limit": 201})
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

    tool, tracer, history = tools
    assert history.name == "source_history"
    assert tool.name == "search_source" and tool.description == source_mcp.DESCRIPTION
    assert tool.annotations.readOnlyHint and not tool.annotations.destructiveHint
    assert tool.inputSchema == source_mcp.INPUT
    assert tool.outputSchema is None

    assert tracer.name == "trace_source" and tracer.description == source_mcp.TRACE_DESCRIPTION
    assert tracer.annotations.readOnlyHint and tracer.outputSchema == formats.OUTPUT

    rows, note = lines(hit)
    assert rows == [("src/meter.c", 11, "    return scale_reading(x);")] and note == f"spt-meter at {first}. 1 line."
    blob = sample.git(repo, "rev-parse", f"{first}:src/meter.c")
    assert sample.git(repo, "cat-file", "blob", blob).splitlines()[10] == rows[0][2]
    assert [row[1] for row in lines(guesses)[0]] == [2, 6, 10, 11]
    for reply, code in ((bad, "INVALID_ARGUMENTS"), (pattern, "INVALID_PATTERN")):
        assert reply.isError and reply.content[0].text == f"{code}: {source_search.PLAIN_MESSAGES[code]}"

    point, = answers.check(answer(trace))["data"]["points"]
    assert (point["kind"], point["function"], point["arguments"]) == ("call", "scale_reading", ["x"])
