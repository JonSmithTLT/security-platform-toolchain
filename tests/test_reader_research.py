"""The opt-in research mode: its flag, its record and the change token around every read.

This version has no research tool, so a small sample tool stands in for one.
"""

import argparse
import asyncio
import hashlib
import json
from posixpath import basename
from types import SimpleNamespace

import pytest
from jsonschema import Draft7Validator

from commands.ghidra_reader import config, research, research_routes, responses, routes, service
from commands.ghidra_reader.config import ReaderError
from commands.ghidra_reader.session import Reader
from test_reader_session import FIRST, SECOND, Station, open_saved, page, selector


# The six default tools as advertised before research mode existed.
DEFAULT = "4d60a869bdef80c28f5c798270712cf75f639331a9775e8305899e10958f15e8"
TEXT = {"type": "string"}


def block(value):
    return SimpleNamespace(isError=False, structuredContent=None,
                           content=[SimpleNamespace(type="text", text=json.dumps(value))])


class Lab(Station):
    """The saved programs again, with the research routes that the sample tool reads."""

    def __init__(self):
        super().__init__()
        self.events = []
        self.tokens = {}
        self.unsaved = False
        self.version = {}
        self.strings = ["north", "south", "north"]
        self.short = False

    async def call(self, tool, /, **kw):
        self.events.append(tool)
        return await super().call(tool, **kw)

    async def read(self, route, /, **kw):
        assert research_routes.allowed(route, kw) and kw["program"] in self.opened
        self.events.append((route, kw["program"]))
        return research_routes.decode(route, kw, block(getattr(self, "answer_" + route)(**kw)))

    def answer_get_change_token(self, program):
        epoch = self.tokens.get(program, "a1")
        return {"program": basename(program), "token": f"17:{epoch}:3", "epoch": epoch, "modification_number": 3,
                "saved_time": 17, "unsaved_changes": self.unsaved, **self.version}

    def answer_search_strings(self, program, offset, limit, **_):
        rows = [{"address": f"{0x2000 + i:06x}", "value": text, "encoding": "ascii"}
                for i, text in enumerate(self.strings)]
        return {"program": basename(program), "matches": rows[offset:offset + limit], "total": len(rows),
                "offset": offset, "limit": limit}

    def answer_read_memory(self, program, address, length):
        data = [0] * (length - self.short)
        return {"program": basename(program), "address": address[2:], "length": len(data), "data": data,
                "hex": bytes(data).hex()}


async def find(call, *, program_ids, text, cursor=None):
    rows, searched = [], []
    for handle in program_ids:
        label = await call.program(handle)
        found = await call.read(handle, "search_strings", search_term=".*", min_length=1, offset=0, limit=100)
        rows += [{"program": label, "address": row["address"], "text": row["value"]}
                 for row in found.value["rows"] if row["value"] == text]
        await call.read(handle, "read_memory", address="0x2000", length=4)
        searched.append({"program": label, "strings": found.value["total"]})
    query = {"program_ids": program_ids, "text": text, **({} if cursor is None else {"cursor": cursor})}
    shown, more = research.page("find_sample", query, rows, 2)
    return {"rows": shown, "searched": searched, "more": more}


SAMPLE = research.Tool(
    "Find one exact text.", "sample",
    {"program_ids": {"type": "array", "items": routes.HANDLE, "minItems": 1, "maxItems": 2}, "text": TEXT,
     "cursor": research.CURSOR}, ("cursor",),
    research.row(["address", "text"], address=TEXT, text=TEXT),
    research.row(["strings"], strings={"type": "integer"}), {}, find)


@pytest.fixture
def sample(monkeypatch):
    def use(tool=SAMPLE):
        monkeypatch.setitem(research.TOOLS, "find_sample", tool)
    use()
    return use


def running(work, lab=None, **options):
    """Run one session with research mode on, and always close it."""
    async def run():
        reader = Reader(lab or Lab(), "example", research=True, **options)
        try:
            return await work(reader, reader.upstream)
        finally:
            if not reader.stopped:
                await reader.__aexit__()
    return asyncio.run(run())


async def ask(reader, handles, text="north", **more):
    result = await reader.dispatch("find_sample", {"program_ids": handles, "text": text, **more})
    research.validate_result("find_sample", result)
    # Every strict reply also satisfies the one small schema that tools/list shows.
    assert responses._Validator(research.output_schema()).is_valid(result)
    return result


# The flag.

def test_the_default_tools_and_instructions_are_the_same_bytes_as_before():
    reader = Reader(None, "example")
    text = json.dumps([service.instructions(reader), service.listing(reader)], sort_keys=True)
    assert hashlib.sha256(text.encode()).hexdigest() == DEFAULT
    assert [tool["name"] for tool in service.listing(reader)] == list(routes.TOOLS)


@pytest.mark.parametrize("with_data", [False, True])
def test_research_mode_says_that_it_has_no_tools_and_lists_none(with_data):
    assert research.TOOLS == {}
    plain, reader = (Reader(None, "example", with_data=with_data, research=on) for on in (False, True))
    assert service.listing(reader) == service.listing(plain)
    assert service.instructions(reader).startswith(service.instructions(plain) + " ")
    assert "has no research tools yet" in service.instructions(reader)


def test_the_flag_is_off_by_default_and_reaches_the_connection_and_the_session(monkeypatch, tmp_path):
    parser = argparse.ArgumentParser()
    service.arguments(parser.add_subparsers(dest="task"))
    asked = []

    class Stop(Exception):
        pass

    def connected(settings, home, **options):
        asked.append(options)
        raise Stop

    monkeypatch.setattr(config, "load", lambda: SimpleNamespace(id="example"))
    monkeypatch.setattr(service.transport, "connected", connected)
    for request in (["mcp"], ["mcp", "--research"], ["mcp", "--with-data", "--research"], ["repositories"]):
        with pytest.raises(Stop):
            asyncio.run(service.run(tmp_path, parser.parse_args(request)))
    assert asked == [{}, {"research": True}, {"with_data": True, "research": True}, {}]


def test_a_research_tool_is_unknown_without_the_flag(sample):
    async def run():
        reader = Reader(Lab(), "example")
        assert "find_sample" not in reader.tools
        with pytest.raises(ReaderError, match="UNKNOWN_TOOL"):
            await reader.dispatch("find_sample", {})
    asyncio.run(run())


# The change token.

def test_without_the_flag_no_research_route_is_read():
    async def run():
        lab = Lab()
        async with Reader(lab, "example") as reader:
            handle = await open_saved(reader, FIRST)
            assert (await reader.dispatch("functions", page(handle)))["status"] == "ok"
            await reader.dispatch("programs", {})
        assert not [event for event in lab.events if type(event) is tuple]
        # With it, the other upstream calls stay the same and in the same order.
        watched = Lab()
        async with Reader(watched, "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            await reader.dispatch("functions", page(handle))
            await reader.dispatch("programs", {})
        assert [event for event in watched.events if type(event) is str] == lab.events
        # After opening twice, then after the page and after the program list. Never after the close.
        assert [event for event in watched.events if type(event) is tuple] == [("get_change_token", FIRST)] * 4
        assert watched.events[-1] == "close_project"
    asyncio.run(run())


@pytest.mark.parametrize("tool", ["functions", "programs", "defined_data", "find_sample"])
def test_a_moved_token_ends_the_session(tool, sample):
    async def work(reader, lab):
        first, second = await open_saved(reader, FIRST), await open_saved(reader, SECOND)
        # Something changed the program in memory, or closed it and opened it again.
        lab.tokens[FIRST] = "b2"
        arguments = {"functions": page(first), "programs": {}, "find_sample": {"program_ids": [first], "text": "x"},
                     "defined_data": page(first)}[tool]
        lab.list_program_items = data_items
        result = await reader.dispatch(tool, arguments)
        assert result["records"] == [] and result["error"]["code"] == "UNSAFE_WORKING_COPY"
        assert result["error"]["session"] == "ended" and reader.stopped
        assert (await reader.dispatch("functions", page(second)))["error"]["code"] == "SESSION_ENDED"
    running(work, with_data=True)


def data_items(program, kind, offset, limit):
    row = {"block": ".data", "address": "002000", "label": "level", "type": "int", "size": 4}
    return {"program": basename(program), "kind": kind, "items": [row], "count": 1, "total": 1, "offset": offset,
            "limit": limit}


def test_a_read_is_checked_before_and_after(sample):
    async def work(reader, lab):
        handle = await open_saved(reader, FIRST)
        lab.events.clear()
        assert (await ask(reader, [handle]))["status"] == "ok"
        reads = [event[0] for event in lab.events if type(event) is tuple]
        assert reads == ["get_change_token", "search_strings", "read_memory", "get_change_token"]
        # A move in the middle of the call is seen after it, and no row is returned.
        original = lab.answer_search_strings

        def moving(**kw):
            lab.tokens[FIRST] = "c3"
            return original(**kw)

        lab.answer_search_strings = moving
        result = await ask(reader, [handle])
        assert result["records"] == [] and result["error"] == {"code": "UNSAFE_WORKING_COPY", "session": "ended"}
    running(work)


@pytest.mark.parametrize("change,code", [
    (dict(unsaved=True), "UNSAFE_WORKING_COPY"), (dict(version={"file_version": 5}), "REVISION_MISMATCH"),
])
def test_open_refuses_unsaved_changes_and_another_version(change, code):
    async def work(reader, lab):
        vars(lab).update(change)
        result = await reader.dispatch("open_program", selector())
        assert result["error"] == {"code": code, "session": "ended"} and reader.stopped
    running(work)


def test_the_version_of_the_open_file_may_be_reported():
    async def work(reader, lab):
        lab.version = {"file_version": 4}
        handle = await open_saved(reader, FIRST)
        assert (await reader.dispatch("functions", page(handle)))["status"] == "ok"
        assert reader.tokens == {handle: "17:a1:3"}
        assert (await reader.dispatch("close_program", {"program_id": handle}))["status"] == "ok"
        assert reader.tokens == {}
    running(work)


# The record.

def test_one_program_is_the_source_and_several_are_listed(sample):
    async def work(reader, lab):
        first, second = await open_saved(reader, FIRST), await open_saved(reader, SECOND)
        result = await ask(reader, [first])
        record, = result["records"]
        assert list(record) == ["query", "basis", "answer", "programs", "rows", "searched", "unknown"]
        assert result["source"] == {"server": "example", **selector(FIRST)} and result["page"] is None
        assert record["programs"] == [{"program": "compass", "program_id": first, **result["source"]}]
        assert record["query"] == {"program_ids": [first], "text": "north"} and record["basis"] == "live"
        assert record["answer"] == "found" and [row["address"] for row in record["rows"]] == ["002000", "002002"]
        both = await ask(reader, [second, first], "south")
        assert both["source"] is None and both["status"] == "ok"
        record, = both["records"]
        assert [row["program_id"] for row in record["programs"]] == [second, first]
        assert [row["program"] for row in record["rows"]] == ["gauge", "compass"]
        assert record["searched"] == [{"program": "gauge", "strings": 3}, {"program": "compass", "strings": 3}]
    running(work)


def test_none_means_that_nothing_was_skipped(sample):
    async def work(reader, lab):
        handle = await open_saved(reader, FIRST)
        record, = (await ask(reader, [handle], "west"))["records"]
        assert (record["answer"], record["rows"], record["unknown"]) == ("none", [], [])
        lab.short = True
        result = await ask(reader, [handle], "west")
        record, = result["records"]
        # Still ok, with the gap named. The status empty would leave no place for it.
        assert result["status"] == "ok" and record["answer"] == "unknown"
        assert record["unknown"] == [{"fact": "data", "reason": "not_read", "address": "0x2003", "program": "compass"}]
        record, = (await ask(reader, [handle]))["records"]
        assert record["answer"] == "found" and len(record["unknown"]) == 1
    running(work)


def test_more_is_a_call_that_works_until_the_rows_change(sample):
    async def work(reader, lab):
        handle = await open_saved(reader, FIRST)
        lab.strings = ["north"] * 5
        record, = (await ask(reader, [handle]))["records"]
        seen, pages = list(record["rows"]), 1
        while "more" in record:
            more = record["more"]
            assert more["total"] == 5 and more["returned"] == len(record["rows"]) == 2
            result = await reader.dispatch(more["next"]["tool"], more["next"]["arguments"])
            last = more["next"]["arguments"]
            record, = result["records"]
            seen, pages = seen + record["rows"], pages + 1
        assert pages == 3 and [row["address"] for row in seen] == [f"{0x2000 + i:06x}" for i in range(5)]
        # The cursor belongs to this query and to these rows.
        for arguments in ({**last, "text": "south"}, {**last, "cursor": "9." + last["cursor"][2:]},
                          {**last, "cursor": "0." + last["cursor"][2:]}):
            assert (await ask(reader, [handle], **{k: v for k, v in arguments.items() if k != "program_ids"}))[
                "error"] == {"code": "CURSOR_STALE", "session": "open"}
        lab.strings.append("north")
        assert (await reader.dispatch("find_sample", last))["error"]["code"] == "CURSOR_STALE"
        assert (await ask(reader, [handle]))["status"] == "ok"
    running(work)


def test_bad_input_and_unknown_handles_keep_the_session(sample):
    async def work(reader, lab):
        assert (await ask(reader, ["gone"]))["error"] == {"code": "UNKNOWN_PROGRAM", "session": "open"}
        handle = await open_saved(reader, FIRST)
        assert (await ask(reader, [handle, "gone"]))["error"]["code"] == "UNKNOWN_PROGRAM"
        for arguments in ({}, {"program_ids": [handle]}, {"program_ids": [handle], "text": 1},
                          {"program_ids": [handle], "text": "x", "cursor": "1"},
                          {"program_ids": [handle], "text": "x", "limit": 1}):
            result = await reader.dispatch("find_sample", arguments)
            assert result["error"] == {"code": "INVALID_ARGUMENT", "session": "open"}
        assert (await ask(reader, [handle]))["status"] == "ok"
    running(work)


@pytest.mark.parametrize("fault", [
    lambda found: found["rows"][0].pop("text"),
    lambda found: found["rows"][0].update(extra=1),
    lambda found: found["rows"][0].update(program="gauge"),
    lambda found: found["searched"].clear(),
    lambda found: found["searched"].append(found["searched"][0]),
    lambda found: found.update(unknown=[]),
    lambda found: found.update(possible=[]),
    lambda found: found.update(more={"total": 2, "returned": 2, "next": {
        "tool": "find_sample", "arguments": {"program_ids": ["x"], "text": "x"}}}),
    lambda found: found.update(more={"total": None, "returned": 2, "next": {
        "tool": "find_sample", "arguments": {"program_ids": ["x"], "text": "x"}}}),
    lambda found: found.update(more={"total": 9, "returned": 2, "next": {"tool": "functions", "arguments": {}}}),
])
def test_a_record_that_breaks_a_rule_is_withheld(fault, sample):
    async def broken(call, **arguments):
        found = await find(call, **arguments)
        fault(found)
        return found

    async def work(reader, lab):
        handle = await open_saved(reader, FIRST)
        sample(SAMPLE._replace(run=broken))
        result = await ask(reader, [handle])
        assert result["records"] == [] and result["error"] == {
            "code": "INCONSISTENT_RESULT", "reason": "validation_failed", "session": "open"}
        sample()
        assert (await ask(reader, [handle]))["status"] == "ok"
    running(work)


def test_unfinished_work_needs_a_reason_and_can_have_no_total(sample):
    async def unfinished(call, **arguments):
        found = await find(call, **arguments)
        call.miss("strings", "time_budget", program=found["rows"][0]["program"])
        more = {"total": None, "returned": 2, "next": {"tool": "find_sample", "arguments": arguments}}
        return {**found, "more": more}

    async def work(reader, lab):
        handle = await open_saved(reader, FIRST)
        sample(SAMPLE._replace(run=unfinished))
        record, = (await ask(reader, [handle]))["records"]
        assert record["more"]["total"] is None
        assert record["unknown"] == [{"fact": "strings", "reason": "time_budget", "program": "compass"}]
    running(work)


def test_a_tool_has_its_own_lists_and_a_gap_it_filled_is_removed(sample):
    async def guess(call, *, program_ids, text):
        label = await call.program(program_ids[0])
        reply = await call.read(program_ids[0], "read_memory", address="0x2000", length=4)
        call.unknown.remove(reply.unknown[0])
        for _ in range(2):
            call.miss("target", "indirect_target", program=label, address="0x2000")
        return {"rows": [], "searched": [{"program": label, "strings": 0}], "possible": [{"program": label}]}

    async def work(reader, lab):
        handle = await open_saved(reader, FIRST)
        lab.short = True
        sample(SAMPLE._replace(run=guess, lists={"possible": research.row([])}))
        record, = (await ask(reader, [handle]))["records"]
        assert record["possible"] == [{"program": "compass"}] and record["answer"] == "unknown"
        # The same gap twice is one gap.
        assert [gap["reason"] for gap in record["unknown"]] == ["indirect_target"]
        # A tool must return each list that it declares.
        sample(SAMPLE._replace(lists={"possible": research.row([])}))
        assert (await ask(reader, [handle]))["error"]["code"] == "INCONSISTENT_RESULT"
    running(work)


def test_a_refused_reply_keeps_the_session_and_a_wrong_program_ends_it(sample):
    async def work(reader, lab):
        handle = await open_saved(reader, FIRST)
        original = lab.answer_read_memory
        lab.answer_read_memory = lambda **kw: {**original(**kw), "warning": "new"}
        assert (await ask(reader, [handle]))["error"] == {
            "code": "INCONSISTENT_RESULT", "reason": "invalid_response", "session": "open"}
        lab.answer_read_memory = lambda **kw: {**original(**kw), "program": "gauge"}
        assert (await ask(reader, [handle]))["error"] == {"code": "PROGRAM_MISMATCH", "session": "ended"}
    running(work)


def test_the_schemas_are_strict_draft_7_and_the_advertised_one_is_small(sample):
    Draft7Validator.check_schema(research.output_schema())
    Draft7Validator.check_schema(research.strict_schema("find_sample"))
    Draft7Validator.check_schema(research.input_schema("find_sample"))
    assert len(json.dumps(research.output_schema())) < 2500
    assert len(set(research.REASONS)) == len(research.REASONS)
    # The fixed reasons of the default tools are part of their schemas and stay as they are.
    assert not set(research.REASONS) & set(responses.REASONS) - {"response_too_large"}

    async def listed(reader, lab):
        tool = service.listing(reader)[-1]
        assert tool["name"] == "find_sample" and tool["outputSchema"] == research.output_schema()
        assert tool["inputSchema"]["required"] == ["program_ids", "text"]
        assert service.instructions(reader) == service.INSTRUCTIONS
    running(listed)
