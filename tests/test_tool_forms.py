"""Whether agents can use the forms of the arguments that SPT's servers give for their tools."""

import asyncio
from types import SimpleNamespace

import pytest
from jsonschema import SchemaError
from mcp import types

from commands import search_http, server_state, source_http, source_mcp
from commands.ghidra_reader import service
from commands.ghidra_reader.session import Reader
from tests import answers


def _pinned():
    listed = []
    server = SimpleNamespace(list_tools=lambda: listed.append, call_tool=lambda **_: lambda call: call)
    source_mcp.register(server, types, None)
    return asyncio.run(listed[0]())


def _tools(server):
    return [types.Tool(name=name, description=server.DESCRIPTIONS[name], inputSchema=form) for name, form in server.INPUTS.items()]


def _reader(**options):
    return [types.Tool(name=tool["name"], description=tool["description"], inputSchema=tool["inputSchema"]) for tool in service.listing(Reader(None, "example", **options))]


SERVERS = {"spt-source": lambda: _tools(source_http), "spt-source of one commit": _pinned,
           "spt-search": lambda: _tools(search_http), "ghidra-reader": lambda: _reader(research=True),
           "ghidra-reader of a file": lambda: _reader(research=True, project=SimpleNamespace(local=True)),
           "every server": lambda: [server_state.tool(types)]}


@pytest.mark.parametrize("server", SERVERS)
def test_claude_takes_the_form_of_every_tool(server):
    answers.check_forms(SERVERS[server]())


@pytest.mark.parametrize("form", [
    {"type": "object", "properties": {}, "oneOf": [{"required": ["a"]}]}, {"type": "object", "anyOf": []}, {"type": "object", "allOf": []},
    {"type": "object", "properties": {"a": {"type": "strng"}}}, {"properties": {}}, {"type": ["object", "null"]}, {"type": "object", "properties": {"two words": {}}}, {"type": "object", "properties": {"a" * 65: {}}}])
def test_a_form_that_claude_refuses_is_found(form):
    with pytest.raises((AssertionError, SchemaError)):
        answers.check_forms([types.Tool(name="work", inputSchema=form)])
