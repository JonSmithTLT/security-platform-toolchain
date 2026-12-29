"""Exercise the stdio handlers locally without installing the optional MCP SDK."""

import asyncio
import json
import logging
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from jsonschema import Draft7Validator

from commands import source_answer, source_git, source_history, source_mcp, source_search, source_trace
from containers import source_sample as sample
from tests import answers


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


def search(server, arguments, name="search_source"):
    """The text of a search, and whether it is an error."""
    reply = asyncio.run(server.call(name, arguments))
    text, = reply.content
    assert text.type == "text" and not hasattr(reply, "structuredContent")
    return reply.isError, text.text


def problem(code):
    return True, f"{code}: {source_search.PLAIN_MESSAGES[code]}"


def call(server, arguments, name):
    reply = asyncio.run(server.call(name, arguments))
    body = reply.structuredContent
    assert reply.isError is (body["status"] == "error")
    text, = reply.content
    assert text.type == "text" and text.text == json.dumps(body, separators=(",", ":"), allow_nan=False)
    return body


def test_discovery_and_paged_citations(session):
    server, target, second, _ = session
    tool, trace, history = asyncio.run(server.tools())
    assert (tool.name, trace.name, history.name) == ("search_source", "trace_source", "source_history")
    for listed in (tool, trace, history):
        assert listed.annotations.readOnlyHint and not listed.annotations.destructiveHint
        assert not listed.annotations.openWorldHint
        Draft7Validator.check_schema(listed.inputSchema)
    Draft7Validator.check_schema(trace.outputSchema)
    at = f"spt-meter at {target.commit}."
    both = ["src/decoy.c:2:int meter_report(int x) {", "src/meter.c:10:int meter_report(int x) {"]
    whole = search(server, dict(query="meter_report"))
    assert whole == (False, "\n".join([*both, f"[{at} 2 lines.]"]))
    query = dict(query="meter_report", limit=1)
    assert Draft7Validator(tool.inputSchema).is_valid(query)
    assert search(server, query) == (False, f"{both[0]}\n[{at} Lines 1 to 1 of 2. Narrow it with path or a longer query, "
                                            "or go on with offset 1.]")
    assert search(server, dict(query, offset=1)) == (False, f"{both[1]}\n[{at} 2 lines.]")
    assert search(server, dict(query, offset=2)) == (False, f"[{at} Only 2 lines match.]")
    assert search(server, dict(query="return offset_reading(x);", path="src/meter.c")) == (False, f"[{at} No line matches.]")


def test_modes_and_query_lists_through_the_handler(session):
    server, _, _, _ = session
    tool, *_ = asyncio.run(server.tools())
    inputs = Draft7Validator(tool.inputSchema)

    def places(**request):
        assert inputs.is_valid(request)
        failed, text = search(server, request)
        assert not failed
        return [row.split(":")[1] for row in text.split("\n")[:-1]]

    guesses = ["meter_report", "meterReport", r"scale_[a-z]+\(x\)"]
    assert places(query=guesses, mode="regex") == ["2", "10", "11"]
    assert places(query="METER_REPORT", ignore_case=True) == ["2", "10"] and places(query="METER_REPORT") == []
    assert places(query="report", word=True) == []
    assert places(query="^$", mode="regex", path="src/meter.c") == ["5", "9"]
    assert search(server, dict(query=["meter_report", "("], mode="regex")) == problem("INVALID_PATTERN")
    # Many agents write a pattern without a word about the mode.
    assert "Use mode regex" in search(server, dict(query="meter_report|scale"))[1]
    assert "Use mode regex" not in search(server, dict(query="scale(y)"))[1]


def test_long_lines_and_long_answers_are_cut_and_say_so(tmp_path):
    from tests.test_source_trace import project

    where = project(tmp_path / "wide", {"a.txt": f"hit {'x' * 5000}\n" + f"hit {'y' * 280}\n" * 1500, "b.bin": b"hit\0"})
    fine, text = source_search.plain_search(*where, "hit", repository="wide", limit=200)
    first, *rows, note = text.split("\n")
    assert fine and first.endswith("x [cut, 5,004 characters]") and len(first) < 350 and len(text) < 25_000
    assert f"Lines 1 to {len(rows) + 1} of 1,501." in note and f"offset {len(rows) + 1}." in note and "1 binary" in note
    reply = source_search.search_source(*where, "hit", repository="wide")["result"]
    assert reply["page"]["total"] == 1501 and reply["records"][0]["cut"] is True and reply["records"][0]["bytes"] == 5004
    assert " of 1,501." in source_search.plain_search(*where, "^hit", repository="wide", mode="regex")[1]


def test_a_repository_cannot_forge_a_line_or_hide_a_file(tmp_path):
    repo = tmp_path / "odd"
    repo.mkdir()
    (repo / "a\nb.c:7:x\n[odd at 0. 1 line.]").write_text("hit\n")
    (repo / "z.c").write_text("\x1b[2Jhit\r\u202etih\tend é\n")
    (repo / "link.c").symlink_to("z.c")
    (repo / "raw.bin").write_bytes(b"hit\0")
    sample.git(repo, "init", "-q")
    sample.git(repo, "add", "--all")
    sample.git(repo, "commit", "-qm", "odd")
    commit = sample.git(repo, "rev-parse", "HEAD").strip()
    fine, text = source_mcp.dispatch(SimpleNamespace(repo=repo, repository="odd", commit=commit), "search_source", {"query": "hit"})
    assert fine and text.split("\n") == [
        "a\\nb.c:7:x\\n[odd at 0. 1 line.]:1:hit", "z.c:1:\\u001b[2Jhit\\r\\u202etih\tend é",
        f"[odd at {commit}. 2 lines. Files not searched: 1 binary, 1 symbolic link(s).]"]


def test_trace_through_the_handler(session):
    server, target, second, _ = session
    _, tool, _ = asyncio.run(server.tools())
    inputs, output = Draft7Validator(tool.inputSchema), Draft7Validator(tool.outputSchema)
    for request in (dict(function="meter_report@src/meter.c"), dict(at="src/meter.c:11"), dict(name="nothing"),
                    dict(function="meter_report")):
        assert inputs.is_valid(request)
        reply = call(server, request, "trace_source")
        output.validate(reply)
        assert answers.check(reply) == source_answer.traced(
            source_trace.trace_source(target.repo, target.commit, repository=target.repository, **request), request)
    assert reply["error"]["code"] == "NAME_AMBIGUOUS"
    called, = call(server, dict(function="meter_report@src/meter.c"), "trace_source")["data"]["calls"]
    assert called["function"] == "scale_reading" and called["line"] == 11
    for bad in ({}, None, [], dict(name="a", at="b.c:1"), dict(name="a", kinds="none"), dict(name="a", limit=21),
                dict(name="a", cursor=None), dict(name="a", commit=second), dict(name="a", repo="/tmp"),
                dict(name="a", compile_commands="/etc/passwd"), dict(at="a.c"), dict(name="a", path="../b")):
        # Whether it is exactly one of three, only the server checks.
        assert inputs.is_valid(bad) is (bad in ({}, dict(name="a", at="b.c:1")))
        assert call(server, bad, "trace_source") == source_answer.traced(source_trace._error("INVALID_ARGUMENTS"), {})
    assert not output.is_valid(dict(reply, status="ambiguous"))


def test_history_through_the_handler(session):
    server, target, second, _ = session
    *_, tool = asyncio.run(server.tools())
    inputs = Draft7Validator(tool.inputSchema)
    for request in (dict(at="src/meter.c:11"), dict(change=target.commit[:8]), dict(text="scale_reading(x)", path="src", limit=1)):
        assert inputs.is_valid(request)
        reply = answers.check(call(server, request, "source_history"))
        assert [change["commit"] for change in reply["data"]["changes"]] == [target.commit], reply
    for bad in ({}, None, [], dict(at="a.c:1", text="x"), dict(at="a.c"), dict(change="HEAD"), dict(text="x", limit=21), dict(text="x", path=None),
                dict(text="x", commit=second), dict(text="x", repo="/tmp")):
        assert inputs.is_valid(bad) is (bad in ({}, dict(at="a.c:1", text="x")))
        assert call(server, bad, "source_history") == source_answer.history(source_history._error("INVALID_ARGUMENTS"), {})


def test_pinned_fields_and_bad_arguments_cannot_read_git(session, monkeypatch):
    server, target, second, _ = session
    for name in ("blobs", "listing"):
        monkeypatch.setattr(source_git, name, lambda *args: pytest.fail("unexpected read"))
    monkeypatch.setattr(source_git, "grep", lambda *args, **kw: pytest.fail("unexpected read"))
    tool, *_ = asyncio.run(server.tools())
    inputs = Draft7Validator(tool.inputSchema)
    for overrides in (dict(repo=str(target.repo)), dict(repository="other"), dict(commit=second),
                      dict(offset=-1), dict(offset=True), dict(cursor="1.a"), dict(limit=True), dict(limit=201), dict(query=""),
                      dict(query="a\nb"), dict(path=None), dict(path="src/../src"),
                      dict(path="/tmp"), dict(path="src/"), dict(cursor=None),
                      dict(query=[]), dict(query=["a", "a"]), dict(query=["a", ""]), dict(query=list("abcdefghi")),
                      dict(query=["a", 1]), dict(mode="glob"), dict(mode=None), dict(word="yes"),
                      dict(ignore_case=1), dict(ignore_case=None), dict(mode="regex", word=0)):
        args = dict({"query": "meter_report"}, **overrides)
        assert not inputs.is_valid(args)
        assert search(server, args) == problem("INVALID_ARGUMENTS")
    for args in ({}, None, [], {"query": "β" * 129}, {"query": "x", "limit": 1.0}):
        assert search(server, args) == problem("INVALID_ARGUMENTS")
    assert search(server, {"query": "x"}, "other") == problem("INVALID_ARGUMENTS")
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
            assert json.loads(captured.err) == {"status": "error", "error": {"code": "INVALID_ARGUMENTS"}}
    finally:
        logging.disable(logging_level)


def test_unexpected_reader_failures_withhold_private_data(session, monkeypatch):
    server, target, _, _ = session

    def fail(*args):
        raise RuntimeError(str(target.repo))

    for worker in (fail, lambda *args: {"status": "ok", "result": str(target.repo), "error": None}):
        monkeypatch.setattr(source_mcp, "dispatch", worker)
        assert call(server, {"name": "x"}, "trace_source") == source_answer.traced(source_trace._error("SOURCE_READ_FAILED"), {})
    monkeypatch.setattr(source_mcp, "dispatch", fail)
    assert search(server, {"query": "x"}) == problem("SOURCE_READ_FAILED")


def test_cancelled_call_still_owns_worker_slot(session, monkeypatch):
    server, _, _, _ = session
    started, release = threading.Event(), threading.Event()

    def delayed(*args):
        started.set()
        assert release.wait(5)
        return problem("SEARCH_TIMEOUT")

    monkeypatch.setattr(source_mcp, "dispatch", delayed)

    async def exercise():
        pending = asyncio.create_task(server.call("search_source", {"query": "x"}))
        try:
            assert await asyncio.to_thread(started.wait, 5)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            busy = await server.call("search_source", {"query": "x"})
            assert busy.isError and busy.content[0].text.startswith("SEARCH_BUSY: ")
        finally:
            release.set()

    asyncio.run(exercise())


def test_submodules_and_worktrees_are_searched(tmp_path):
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
        failed, text = search(server, dict(query="meter_report", path="lib/meter/src/meter.c"))
        assert not failed and text.startswith("lib/meter/src/meter.c:10:") and text.endswith("1 line.]")


def test_without_the_sdk_the_server_names_what_is_missing(tmp_path):
    first, _ = sample.history(tmp_path)
    # -S leaves out the installed packages, and so the SDK.
    server = subprocess.run(
        [sys.executable, "-B", "-E", "-s", "-S", "-m", "commands.source_mcp", "--repo", tmp_path / "original",
         "--repository", "spt-meter", "--commit", first],
        cwd=Path(__file__).resolve().parents[1], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    assert server.returncode == 1 and not server.stdout
    assert json.loads(server.stderr) == {"status": "error", "error": {"code": "MISSING_MCP_DEPENDENCIES"}}
