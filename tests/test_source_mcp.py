"""Exercise the stdio handlers locally without installing the optional MCP SDK."""

import asyncio
import json
import logging
import threading
from types import SimpleNamespace

import pytest
from jsonschema import Draft7Validator

from commands import source_git, source_mcp, source_search, source_trace
from scripts import source_sample as sample


class Registry:
    def list_tools(self):
        return lambda fn: setattr(self, "tools", fn)

    def call_tool(self, *, validate_input):
        assert validate_input is False
        return lambda fn: setattr(self, "call", fn)


@pytest.fixture
def session(tmp_path):
    first, second = sample.history(tmp_path)
    argv = ["--repo", str(tmp_path / "original"), "--repository", "spt-meter", "--commit", first]
    target = source_mcp.selection(argv)
    server = Registry()
    types = SimpleNamespace(Tool=SimpleNamespace, ToolAnnotations=SimpleNamespace,
                            CallToolResult=SimpleNamespace, TextContent=SimpleNamespace)
    source_mcp.register(server, types, target)
    return server, target, second, argv


def call(server, arguments, name="search_source"):
    reply = asyncio.run(server.call(name, arguments))
    body = reply.structuredContent
    assert reply.isError is (body["status"] == "error")
    text, = reply.content
    assert text.type == "text" and text.text == json.dumps(body, separators=(",", ":"), allow_nan=False)
    return body


def test_discovery_and_paged_citations(session):
    server, target, second, _ = session
    tool, trace = asyncio.run(server.tools())
    assert (tool.name, trace.name) == ("search_source", "trace_source")
    for listed in (tool, trace):
        assert listed.annotations.readOnlyHint and not listed.annotations.destructiveHint
        assert not listed.annotations.openWorldHint
        for schema in (listed.inputSchema, listed.outputSchema):
            Draft7Validator.check_schema(schema)
    query = dict(query="meter_report", limit=1)
    assert Draft7Validator(tool.inputSchema).is_valid(query)
    output = Draft7Validator(tool.outputSchema)
    first = call(server, query)
    assert first == source_search.search_source(target.repo, target.commit, repository=target.repository, **query)
    cursor = first["result"]["page"]["next_cursor"]
    last = call(server, dict(query, cursor=cursor))
    assert [part["result"]["records"][0]["path"] for part in (first, last)] == ["src/decoy.c", "src/meter.c"]
    assert last["result"]["page"] == dict(offset=1, returned=1, total=2, limit=1, next_offset=None, next_cursor=None)
    selected = call(server, dict(query="return scale_reading(x);", path="src/meter.c"))
    assert selected["result"]["records"][0]["line"] == 11
    empty = call(server, dict(query="return offset_reading(x);", path="src/meter.c"))
    assert empty["status"] == "empty" and empty["result"]["coverage"]["complete"]
    failure = call(server, dict(query, cursor=cursor, path="src"))
    assert failure["error"]["code"] == "INVALID_CURSOR"
    for reply in (first, last, selected, empty, failure):
        output.validate(reply)
    assert not output.is_valid(dict(first, status="empty"))
    assert not output.is_valid(dict(failure, result=last["result"]))
    last["result"]["page"]["next_cursor"] = cursor
    assert not output.is_valid(last)
    first["result"]["records"][0]["commit"] = second
    assert not output.is_valid(first)


def test_modes_and_query_lists_through_the_handler(session):
    server, target, _, _ = session
    tool, _ = asyncio.run(server.tools())
    inputs, output = Draft7Validator(tool.inputSchema), Draft7Validator(tool.outputSchema)
    guesses = ["meter_report", "meterReport", r"scale_[a-z]+\(x\)"]
    for request in (dict(query=guesses, mode="regex", limit=2), dict(query="METER_REPORT", ignore_case=True),
                    dict(query="meter", word=True, mode="literal"), dict(query=guesses, mode="regex", word=True)):
        assert inputs.is_valid(request)
        reply = call(server, request)
        output.validate(reply)
        assert reply == source_search.search_source(target.repo, target.commit, repository=target.repository,
                                                    **request)
        assert reply["status"] == "ok"
    listed = call(server, dict(query=guesses, mode="regex"))["result"]
    assert [(r["line"], r["matched"]) for r in listed["records"]] == [
        (2, ["meter_report"]), (10, ["meter_report"]), (11, [r"scale_[a-z]+\(x\)"])]
    # A pattern can match an empty line. Its empty text is still a valid answer.
    blank = call(server, dict(query="^$", mode="regex", path="src/meter.c"))
    output.validate(blank)
    assert [(r["line"], r["text"]) for r in blank["result"]["records"]] == [(5, ""), (9, "")]
    bad = call(server, dict(query=["meter_report", "("], mode="regex"))
    output.validate(bad)
    assert bad == source_search._error("INVALID_PATTERN")


def test_trace_through_the_handler(session):
    server, target, second, _ = session
    _, tool = asyncio.run(server.tools())
    inputs, output = Draft7Validator(tool.inputSchema), Draft7Validator(tool.outputSchema)
    for request in (dict(function="meter_report@src/meter.c"), dict(at="src/meter.c:11"), dict(name="nothing"),
                    dict(function="meter_report")):
        assert inputs.is_valid(request)
        reply = call(server, request, "trace_source")
        output.validate(reply)
        assert reply == source_trace.trace_source(target.repo, target.commit, repository=target.repository, **request)
    assert reply["status"] == "ambiguous"
    called, = call(server, dict(function="meter_report@src/meter.c"), "trace_source")["result"]["calls"]
    assert called["function"] == "scale_reading" and called["line"] == 11
    for bad in ({}, None, [], dict(name="a", at="b.c:1"), dict(name="a", kinds="none"), dict(name="a", limit=21),
                dict(name="a", cursor=None), dict(name="a", commit=second), dict(name="a", repo="/tmp"),
                dict(name="a", compile_commands="/etc/passwd"), dict(at="a.c"), dict(name="a", path="../b")):
        assert not inputs.is_valid(bad)
        assert call(server, bad, "trace_source") == source_trace._error("INVALID_REQUEST")
    assert not output.is_valid(dict(reply, status="error"))


def test_pinned_fields_and_bad_arguments_cannot_read_git(session, monkeypatch):
    server, target, second, _ = session
    monkeypatch.setattr(source_git, "blobs", lambda *args: pytest.fail("unexpected read"))
    monkeypatch.setattr(source_git, "grep", lambda *args, **kw: pytest.fail("unexpected read"))
    tool, _ = asyncio.run(server.tools())
    inputs = Draft7Validator(tool.inputSchema)
    for overrides in (dict(repo=str(target.repo)), dict(repository="other"), dict(commit=second),
                      dict(offset=1), dict(limit=True), dict(limit=21), dict(query=""),
                      dict(query="a\nb"), dict(path=None), dict(path="src/../src"),
                      dict(path="/tmp"), dict(path="src/"), dict(cursor=None),
                      dict(query=[]), dict(query=["a", "a"]), dict(query=["a", ""]), dict(query=list("abcdefghi")),
                      dict(query=["a", 1]), dict(mode="glob"), dict(mode=None), dict(word="yes"),
                      dict(ignore_case=1), dict(ignore_case=None), dict(mode="regex", word=0)):
        args = dict({"query": "meter_report"}, **overrides)
        assert not inputs.is_valid(args)
        assert call(server, args) == source_search._error("INVALID_REQUEST")
    for args in ({}, None, [], {"query": "β" * 129}, {"query": "x", "limit": 1.0}):
        assert call(server, args) == source_search._error("INVALID_REQUEST")
    assert call(server, {"query": "x"}, "other") == source_search._error("INVALID_REQUEST")
    assert call(server, {"query": "x", "cursor": "bad"}) == source_search._error("INVALID_CURSOR")
    assert inputs.is_valid({"query": "\t-β", "path": "src/:\t\n*"})


def test_startup_rejects_ambiguous_or_missing_selection(session, capsys):
    _, _, other, argv = session
    logging_level = logging.root.manager.disable
    try:
        for bad in (argv[:-2], argv + ["--commit", other], argv[:-1] + ["HEAD"],
                    argv + ["--query", "x"], ["--repo", ""] + argv[2:]):
            assert source_mcp.main(bad) == 1
            captured = capsys.readouterr()
            assert captured.out == ""
            assert json.loads(captured.err) == {"status": "error", "error": {"code": "INVALID_REQUEST"}}
    finally:
        logging.disable(logging_level)


def test_unexpected_reader_failures_withhold_private_data(session, monkeypatch):
    server, target, _, _ = session

    def fail(*args):
        raise RuntimeError(str(target.repo))

    for worker in (fail, lambda *args: {"status": "ok", "result": str(target.repo), "error": None}):
        monkeypatch.setattr(source_mcp, "dispatch", worker)
        assert call(server, {"query": "x"}) == source_search._error("SOURCE_READ_FAILED")


def test_cancelled_call_still_owns_worker_slot(session, monkeypatch):
    server, _, _, _ = session
    started, release = threading.Event(), threading.Event()

    def delayed(*args):
        started.set()
        assert release.wait(5)
        return source_search._error("SEARCH_TIMEOUT")

    monkeypatch.setattr(source_mcp, "dispatch", delayed)

    async def exercise():
        pending = asyncio.create_task(server.call("search_source", {"query": "x"}))
        try:
            assert await asyncio.to_thread(started.wait, 5)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            busy = await server.call("search_source", {"query": "x"})
            assert busy.isError and busy.structuredContent["error"]["code"] == "SEARCH_BUSY"
        finally:
            release.set()

    asyncio.run(exercise())


def test_submodule_rows_and_worktrees_fit_the_schema(tmp_path):
    sample.history(tmp_path)
    app = tmp_path / "app"
    app.mkdir()
    sample.git(app, "init", "-q", "-b", "main")
    sample.git(app, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(tmp_path / "original"), "lib/meter")
    sample.git(app, "commit", "-qm", "pin")
    linked = tmp_path / "linked"
    sample.git(app, "worktree", "add", "-q", "--detach", str(linked))
    commit = sample.git(app, "rev-parse", "HEAD")
    types = SimpleNamespace(Tool=SimpleNamespace, ToolAnnotations=SimpleNamespace,
                            CallToolResult=SimpleNamespace, TextContent=SimpleNamespace)
    for root in (app, linked):
        target = source_mcp.selection(["--repo", str(root), "--repository", "app", "--commit", commit])
        assert target.repo == root
        server = Registry()
        source_mcp.register(server, types, target)
        reply = call(server, dict(query="meter_report", path="lib/meter/src/meter.c"))
        row, = reply["result"]["records"]
        assert row["submodule"]["path"] == "lib/meter" and reply["result"]["coverage"]["submodules"][0]["searched"]
