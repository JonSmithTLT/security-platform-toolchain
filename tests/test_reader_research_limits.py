"""What keeps a research call short, complete and safe to read: time, load, names, blocks and hidden text.

Small sample tools stand in for the real ones, so that each limit is easy to reach.
"""

import argparse
import asyncio
import json
import re
import sys
import unicodedata
from contextlib import asynccontextmanager
from posixpath import basename
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from commands.ghidra_reader import config, research, research_routes, responses, routes, service, session, transport
from commands.ghidra_reader.config import ReaderError
from commands.ghidra_reader.session import Reader
from test_reader_layout import Catalog, request
from test_reader_research import SAMPLE, TEXT, WITHHELD, Lab, ask, refused, running, sample  # noqa: F401
from test_reader_session import ALIAS, FIRST, SECOND, page, selector
from test_reader_transport import settings


MB = 2 ** 20
FLEET = [f"/v2/{name}" for name in ("compass", "gauge", "sonar", "radar", "lidar")]


def block(name, start, size, readable=True, initialized=True):
    return {"name": name, "start": f"{start:08x}", "end": f"{start + size - 1:08x}", "size": size, "readable": readable,
            "writable": False, "executable": False, "initialized": initialized}


def function(name, address, **extra):
    return {"name": name, "address": f"{address:08x}", "xref_count": 0, "is_external": False, "is_thunk": False,
            "tags": [], **extra}


def elsewhere(space, address):
    """The keys that upstream adds for an address outside the default space."""
    return {"address_full": f"{space}::{address:08x}", "address_space": space}


class Bench(Lab):
    """More saved programs, with the routes for blocks, functions and searches. Each read can take time."""

    def __init__(self):
        super().__init__()
        self.now = 0.0
        self.takes = {}
        self.sent = []
        self.blocks = [block(".text", 0x1000, 0x1000), block(".data", 0x3000, 0x100), block(".bss", 0x3100, 64 * MB,
                       initialized=False), block("EXTERNAL", 0x7000000, 0x100, initialized=False),
                       block(".debug_str", 0, 0x5000, readable=False)]
        self.rows = [function("main", 0x1000), function("add", 0x1010), function("read", 0x1020),
                     function("read", 0x7000008)]
        self.scans = []
        self.matches = 1

    def list_program_items(self, **kw):
        # The count of imports, which open_program reads.
        return {**super().list_program_items(**kw), "items": [{"name": "read", "address": "EXTERNAL:00000001"}],
                "count": 1, "total": 1}

    def clock(self):
        return self.now

    async def read(self, route, /, **kw):
        self.sent.append((route, kw))
        try:
            return await super().read(route, **kw)
        finally:
            self.now += self.takes.get(route, 0)

    def server_repository_file(self, repo, path):
        assert repo == "Weather" and path in (*FLEET, ALIAS)
        return {"name": basename(path), "path": path, "type": "Program", "version": 4}

    def server_repository_files(self, repo, path):
        files = [self.server_repository_file(repo, p) for p in FLEET] if path == "/v2" else []
        folders = ["v2"] if path == "/" else []
        return {"repository": repo, "path": path, "folders": folders, "files": files,
                "total_count": len(files) + len(folders)}

    def list_project_files(self, folder):
        return {"project_name": "Weather", "current_folder": folder, "files": [
            {"path": path, "content_type": "Program", "is_versioned": True, "is_checked_out": False,
             "is_checked_out_exclusive": False, "version": 4, "latest_version": 4} for path in FLEET]}

    def paged(self, key, rows, program, offset, limit, **extra):
        shown = rows[offset:offset + limit]
        return {"program": basename(program), key: shown, "count": len(shown), "total": len(rows), "offset": offset,
                "limit": limit, **extra}

    def answer_find_functions(self, program, offset, limit, sort_by):
        return self.paged("functions", self.rows, program, offset, limit)

    def answer_list_program_items(self, program, kind, offset, limit):
        assert kind == "segments"
        return self.paged("items", self.blocks, program, offset, limit, kind=kind)

    def answer_search_instructions(self, program, operand_pattern, limit, function=None):
        rows = [{"address": {"address": f"{0x1000 + 4 * i:08x}"}, "mnemonic": "MOV", "operands": "EAX, 0x2e", "length": 1,
                 "bytes": "90"} for i in range(min(self.matches, limit))]
        entry = {} if function is None else {"resolved_function": {"name": "main", "address": function[2:]}}
        return {"program": basename(program), "matches": rows, "match_count": len(rows),
                "instructions_scanned": self.scans.pop(0), "truncated": len(rows) == limit, "mnemonic_filter": "",
                "operand_filter": operand_pattern, "scope": "function:main" if entry else "program", **entry}

    def answer_search_byte_patterns(self, program, pattern):
        return [{"address": "00001000"}]

    def answer_find_type_users(self, program, type_name, timeout_seconds):
        return {"program": basename(program), "type_name": type_name, "type_path": "/" + type_name, "functions": [],
                "count": 0, "total_functions": 0, "total_refs": 0, "truncated": False, "timed_out": False,
                "timeout_seconds": timeout_seconds, "elapsed_ms": 1}


@pytest.fixture(autouse=True)
def no_endless_call(monkeypatch):
    """A lock that never gets free fails the test. Without this limit a default tool would wait for ever."""
    dispatch = Reader.dispatch

    async def limited(self, tool, arguments):
        async with asyncio.timeout(15):
            return await dispatch(self, tool, arguments)
    monkeypatch.setattr(Reader, "dispatch", limited)


@pytest.fixture
def bench(monkeypatch):
    """A Bench whose own clock replaces the reader's."""
    lab = Bench()
    monkeypatch.setattr(research, "clock", lab.clock)
    return lab


async def opened(reader, lab, path=FIRST):
    # The default tools see as many functions as the research route lists.
    lab.addresses = [row["address"] for row in lab.rows]
    result = await reader.dispatch("open_program", selector(path))
    assert result["status"] == "ok", result
    return result["records"][0]["program_id"]


def using(sample, run, **changes):  # noqa: F811
    """Install a sample tool that runs `run(call, handle, text)`, which returns rows without their program."""
    async def tool(call, *, program_ids, text, cursor=None):
        handle, = program_ids
        label = await call.program(handle)
        rows = [{"program": label, **row} for row in await run(call, handle, text)]
        query = {"program_ids": program_ids, "text": text, **({} if cursor is None else {"cursor": cursor})}
        shown, more = research.page("find_sample", query, rows, 100, call.unfinished)
        return {"rows": shown, "searched": [{"program": label, "strings": 0}], "more": more}

    sample(SAMPLE._replace(run=tool, **changes))


def reads(lab):
    return [route for route, _ in lab.sent if route != "get_change_token"]


def reasons(result):
    return [(gap["fact"], gap["reason"]) for gap in result["records"][0]["unknown"]]


# The time rule.

def test_work_stops_when_the_time_is_up_and_the_next_call_goes_on(bench, sample):  # noqa: F811
    bench.takes["disassemble_function"] = 7

    async def slow(call, handle, text):
        rows = call.cache(handle).setdefault("rows", [])
        while len(rows) < 5 and call.may_start("disassemble_function", program="compass"):
            place = f"0x{0x3000 + len(rows):x}"
            await call.read(handle, "disassemble_function", address=place)
            rows.append({"address": place, "text": text})
        return rows

    async def work(reader, lab):
        handle = await opened(reader, lab)
        using(sample, slow)
        lab.sent.clear()
        first = await ask(reader, [handle])
        record, = first["records"]
        # Started after 0, 7 and 14 seconds. After 21 nothing starts.
        assert reads(lab) == ["disassemble_function"] * 3 and len(record["rows"]) == 3
        assert record["unknown"] == [{"fact": "instructions", "reason": "time_budget", "program": "compass"}]
        assert record["more"] == {"total": None, "returned": 3, "next": {
            "tool": "find_sample", "arguments": {"program_ids": [handle], "text": "north"}}}
        assert record["unfinished"] is True
        record, = (await reader.dispatch("find_sample", record["more"]["next"]["arguments"]))["records"]
        assert len(record["rows"]) == 5 and record["unknown"] == [] and not {"more", "unfinished"} & record.keys()
        assert reads(lab) == ["disassemble_function"] * 5
    running(work, bench)


@pytest.mark.parametrize("route,arguments,limit", [
    ("disassemble_function", {"address": "0x3000"}, 20), ("get_metadata", {}, 20),
    ("search_instructions", {"operand_pattern": "0x2e", "limit": 9}, 20),
    ("find_type_users", {"type_name": "reading", "timeout_seconds": 20}, 10)])
def test_no_route_starts_later_than_its_limit(route, arguments, limit, bench, sample):  # noqa: F811
    async def late(call, handle, text):
        lab.now = call.started + float(text)
        reply = await call.read(handle, route, **arguments)
        assert (reply.value is None) is (float(text) >= limit)
        # The answer is the same for a tool that asks first.
        assert call.may_start(route) is (float(text) < limit)
        return []

    lab = bench
    lab.answer_get_metadata = lambda program: {
        "program_name": "compass", "architecture": "x86", "compiler": "gcc", "language": "x86:LE:64", "endian": "little",
        "base_address": "00001000", "address_size_bits": 64, "memory_blocks": 5, "total_memory_size": 9,
        "function_count": 4, "symbol_count": 9}

    async def work(reader, lab):
        handle = await opened(reader, lab)
        using(sample, late)
        lab.sent.clear()
        lab.scans = [4]
        result = await ask(reader, [handle], str(limit - 0.5))
        assert reads(lab) == [route] and result["records"][0]["answer"] == "none"
        lab.sent.clear()
        result = await ask(reader, [handle], str(limit))
        fact = research_routes.ROUTES[route].fact
        assert reads(lab) == [] and result["records"][0]["answer"] == "unknown"
        assert set(reasons(result)) == {(fact, "time_budget")}
        assert result["records"][0]["more"]["total"] is None
    running(work, bench)


def test_the_time_starts_when_the_call_arrives_and_not_when_its_turn_comes(bench, sample):  # noqa: F811
    async def one(call, handle, text):
        await call.read(handle, "disassemble_function", address="0x3000")
        return []

    async def work(reader, lab):
        handle = await opened(reader, lab)
        using(sample, one)
        for waited, answer in ((19, "none"), (20, "unknown")):
            await reader.lock.acquire()
            waiting = asyncio.create_task(ask(reader, [handle]))
            await asyncio.sleep(0)
            lab.now += waited
            reader.lock.release()
            assert (await asyncio.wait_for(waiting, 5))["records"][0]["answer"] == answer
    running(work, bench)


def test_a_tool_that_runs_out_of_time_must_give_the_next_call(bench, sample):  # noqa: F811
    async def silent(call, *, program_ids, text):
        label = await call.program(program_ids[0])
        bench.now += 20
        assert not call.may_start("search_strings", program=label)
        more = None if text == "nothing" else {"total": 9, "returned": 1, "next": {
            "tool": "find_sample", "arguments": {"program_ids": program_ids, "text": text}}}
        return {"rows": [], "searched": [{"program": label, "strings": 0}], "more": more}

    async def work(reader, lab):
        handle = await opened(reader, lab)
        sample(SAMPLE._replace(run=silent))
        # A total would say that the rest is only a matter of paging.
        assert await ask(reader, [handle], "nothing") == WITHHELD == await ask(reader, [handle], "total")
    running(work, bench)


# Several calls for one answer.

FORMS = ("0x2e", "0x2", "eax")


async def numbers(call, handle, label):
    """Search for three forms of a number. What an earlier call found is kept."""
    kept = call.cache(handle)
    for form in FORMS:
        if form not in kept:
            if not call.may_start("search_instructions", program=label, subject=form):
                break
            found = await call.read(handle, "search_instructions", operand_pattern=form, limit=1000)
            if found.value is not None:
                kept[form] = [{"program": label, "address": row["address"], "text": form}
                              for row in found.value["matches"]]
    return [row for form in FORMS for row in kept.get(form, [])]


async def functions(call, handle, label):
    return [{"program": label, "address": row["address"], "text": row["name"]}
            for row in getattr(await call.functions(handle), "rows", [])]


def following(sample, find, add=None):  # noqa: F811
    """Install a tool that pages what `find` gives. `add` adds more to each row of the page."""
    async def tool(call, *, program_ids, text, cursor=None):
        rows, searched = [], []
        for handle in program_ids:
            label = await call.program(handle)
            rows += await find(call, handle, label)
            searched.append({"program": label, "strings": 0})
        query = {"program_ids": program_ids, "text": text, **({} if cursor is None else {"cursor": cursor})}
        if add is None:
            shown, more = research.page("find_sample", query, rows, 100, call.unfinished)
        else:
            shown, more = await call.finish("find_sample", query, rows, 100, lambda row: add(call, handle, row))
        return {"rows": shown, "searched": searched, "more": more}
    sample(SAMPLE._replace(run=tool, rows=research.row(["address", "text"], address=TEXT, text=TEXT, name=TEXT)))


async def follow(reader, handles, before=lambda number: None):
    """Follow `next` to the end. Return for each call if it had a cursor, its rows, its total and its reasons."""
    arguments, calls, rows = {"program_ids": handles, "text": "north"}, [], []
    while arguments is not None:
        before(len(calls))
        result = await reader.dispatch("find_sample", arguments)
        assert result["status"] == "ok" and len(calls) < 12, (result, calls)
        record, = result["records"]
        more = record.get("more", {"total": "end", "next": {"arguments": None}})
        calls.append(("cursor" in arguments, len(record["rows"]), more["total"],
                      [gap["reason"] for gap in record["unknown"]]))
        rows.append(record["rows"])
        arguments = more["next"]["arguments"]
    return calls, rows


@pytest.mark.parametrize("find,route,seconds,programs,expected", [
    (numbers, "search_instructions", 12, 1, [
        (False, 100, None, ["time_budget"]), (True, 40, None, ["time_budget"]),
        (False, 100, 210, []), (True, 100, 210, []), (True, 10, "end", [])]),
    # The second program is not read at all before the third call.
    (functions, "find_functions", 21, 2, [
        (False, 100, None, ["time_budget"]), (True, 50, None, ["time_budget"]),
        (False, 100, 300, []), (True, 100, 300, []), (True, 100, "end", [])])])
def test_unfinished_work_of_more_than_one_page_is_reached_by_next(find, route, seconds, programs, expected, bench,
                                                                  sample):  # noqa: F811
    bench.takes[route], bench.matches, bench.scans = seconds, 70, [500] * 3
    bench.rows = [function(f"f{number}", 0x1000 + 4 * number) for number in range(150)]

    async def work(reader, lab):
        handles = [await opened(reader, lab, path) for path in FLEET[:programs]]
        following(sample, find)
        lab.sent.clear()
        calls, rows = await follow(reader, handles)
        assert calls == expected
        # The last three pages hold every row once. Nothing was read twice.
        whole = [(row["program"], row["address"], row["text"]) for page in rows[2:] for row in page]
        assert len(whole) == len(set(whole)) == expected[2][2]
        assert reads(lab).count(route) == {numbers: 3, functions: 2}[find]
    running(work, bench)


def test_a_route_that_rests_leaves_work_for_a_later_call(bench, sample):  # noqa: F811
    bench.matches, bench.scans, original = 150, [500] * 3, bench.answer_search_instructions
    bench.answer_search_instructions = lambda operand_pattern, **kw: (
        GAVE_UP if operand_pattern == "0x2" and bench.now < 60 else original(operand_pattern=operand_pattern, **kw))

    def before(number):
        # The third call comes after the rest.
        bench.now = 61 if number > 1 else 1

    async def work(reader, lab):
        handle = await opened(reader, lab)
        following(sample, numbers)
        calls, rows = await follow(reader, [handle], before)
        assert calls == [(False, 100, None, ["bridge_gave_up", "backend_busy"]), (True, 50, None, ["backend_busy"]),
                         (False, 100, 450, [])] + [(True, 100, 450, [])] * 3 + [(True, 50, "end", [])]
    running(work, bench)


@pytest.mark.parametrize("reason", research.REASONS)
def test_some_reasons_mean_that_a_later_call_goes_on(reason):
    call = one_program([])
    call.miss("matches", reason)
    assert call.unfinished is (reason in ("time_budget", "lookup_budget", "bridge_gave_up", "backend_busy"))


def test_a_loop_over_a_route_that_rests_stops_at_once(bench, sample):  # noqa: F811
    async def loop(call, handle, text):
        for number in range(200):
            if not call.may_start("disassemble_function"):
                break
            await call.read(handle, "disassemble_function", address=f"0x{0x3000 + number:x}")
        return []

    async def work(reader, lab):
        handle = await opened(reader, lab)
        using(sample, loop)
        lab.answer_disassemble_function = lambda **kw: GAVE_UP
        result = await ask(reader, [handle])
        assert reasons(result) == [("instructions", "bridge_gave_up"), ("instructions", "backend_busy")]
        assert result["records"][0]["more"]["total"] is None
    running(work, bench)


def test_a_tool_that_forgets_open_work_gets_no_end(bench, sample):  # noqa: F811
    bench.takes["search_instructions"], bench.matches, bench.scans = 12, 70, [500] * 3

    async def forgetful(call, handle, label):
        if not call.paging:
            return await numbers(call, handle, label)
        return [row for form in FORMS for row in call.cache(handle).get(form, [])]

    async def work(reader, lab):
        handle = await opened(reader, lab)
        following(sample, forgetful)
        record, = (await ask(reader, [handle]))["records"]
        # Without this, the 40 rows left would look like the end, although one form was never searched.
        result = await reader.dispatch("find_sample", record["more"]["next"]["arguments"])
        assert result["error"] == {"code": "CURSOR_STALE", "session": "open"} and "eax" not in reader.kept[handle]
    running(work, bench)


async def named(call, handle, row):
    code = await call.read(handle, "disassemble_function", address=research.place(row["address"]))
    # finish() decides if a row without it is shown.
    return row if code.value is None else {**row, "name": code.value["name"]}


@pytest.mark.parametrize("fault,expected", [
    # The searches take all the time. The next call names seven rows in 20 seconds, and `more` has the others.
    ("slow", [(False, 8, None, ["time_budget"] * 2), (False, 3, 12, []), (True, 7, 12, []), (True, 2, "end", [])]),
    # The same on a page with a cursor, while a search is still open.
    ("busy", [(False, 7, None, ["bridge_gave_up", "backend_busy"]), (True, 5, None, ["backend_busy"]),
              (False, 7, 36, [])] + [(True, 7, 36, [])] * 4 + [(True, 1, "end", [])])])
def test_a_page_ends_with_the_last_row_that_there_was_time_for(fault, expected, bench, sample):  # noqa: F811
    bench.takes["disassemble_function"], bench.scans, original = 3, [500] * 3, bench.answer_search_instructions
    if fault == "slow":
        bench.takes["search_instructions"], bench.matches = 12, 4
    else:
        bench.matches = 12
        bench.answer_search_instructions = lambda operand_pattern, **kw: (
            GAVE_UP if operand_pattern == "0x2" and bench.now < 60 else original(operand_pattern=operand_pattern, **kw))

    def before(number):
        if fault == "busy" and number == 2:
            bench.now = 100

    async def work(reader, lab):
        handle = await opened(reader, lab)
        following(sample, numbers, named)
        calls, rows = await follow(reader, [handle], before)
        assert calls == expected
        last = max(number for number, call in enumerate(calls) if not call[0])
        whole = [(row["address"], row["text"], row["name"]) for page in rows[last:] for row in page]
        assert len(whole) == len(set(whole)) == expected[last][2]
        assert fault == "busy" or not any("name" in row for row in rows[0])
    running(work, bench)


def test_a_page_ends_with_the_row_for_which_the_bridge_gave_up(bench, sample):  # noqa: F811
    bench.matches, bench.scans, original = 4, [500] * 3, bench.answer_disassemble_function
    bench.answer_disassemble_function = lambda program, address: (
        GAVE_UP if address == "0x1008" and bench.now < 60 else original(program=program, address=address))

    def before(number):
        bench.now = 61 if number > 1 else 1

    async def work(reader, lab):
        handle = await opened(reader, lab)
        following(sample, numbers, named)
        calls, rows = await follow(reader, [handle], before)
        # The route rests during the second call. So it shows the rows as they are, and `next` is the same call.
        assert calls == [(False, 3, 12, ["bridge_gave_up"]), (True, 9, None, ["backend_busy"]), (True, 9, "end", [])]
        assert [["name" in row for row in page] for page in rows] == [[True, True, False], [False] * 9, [True] * 9]
        assert [row["address"] for row in rows[1]] == [row["address"] for row in rows[2]]
    running(work, bench)


def test_a_row_that_waits_for_the_next_page_takes_its_gaps_with_it():
    call, rows = one_program([]), [{"program": "compass", "text": "x" * 1000} for _ in range(30)]

    async def add(row):
        call.miss("id", "ambiguous_space", subject=str(len(call.unknown)))
        row["text"] += "y" * 200
        return row

    first, more = asyncio.run(call.finish("find_sample", {}, rows, 100, add))
    assert len(first) == len(call.unknown) == more["returned"] == 19 and more["total"] == 30
    # What `add` does to its row does not change the kept rows.
    assert {len(row["text"]) for row in rows} == {1000}
    rest, more = asyncio.run(call.finish("find_sample", more["next"]["arguments"], rows, 100, add))
    assert len(rest) == 11 and more is None and len(call.unknown) == 30


def test_a_page_stays_under_24_kib_with_what_a_tool_adds_to_its_rows(bench, sample):  # noqa: F811
    bench.matches, bench.scans = 70, [500] * 3
    bench.answer_disassemble_function = lambda program, address: {
        "program": basename(program), "resolved_function": {"name": "n" * 300, "address": address[2:]}, "count": 1,
        "instructions": [{"address": address[2:], "instruction": "RET"}]}

    async def work(reader, lab):
        handle = await opened(reader, lab)
        following(sample, numbers, named)
        calls, rows = await follow(reader, [handle])
        sizes = [len(json.dumps(page, separators=(",", ":"))) for page in rows]
        assert max(sizes) <= research.PAGE_BYTES + 1 < sizes[0] * 1.05 and sum(map(len, rows)) == 210
        assert calls[0] == (False, 66, 210, []) and all(len(row["name"]) == 300 for page in rows for row in page)
    running(work, bench)


def paged_items(lab, **kinds):
    def answer(program, kind, offset, limit):
        return lab.paged("items", kinds.get(kind, lab.blocks), program, offset, limit, kind=kind)
    lab.answer_list_program_items = answer


def test_two_lists_of_one_route_are_not_mixed(bench, sample):  # noqa: F811
    async def listed(call, handle, text):
        found = await call.all_rows(handle, "list_program_items", 2, kind=text)
        return [{"address": row["address"], "text": row["name"]} for row in found.value or []]

    async def work(reader, lab):
        handle = await opened(reader, lab)
        using(sample, listed)
        paged_items(lab, **{kind: [{"name": f"{kind}{number}", "address": f"{number:08x}"} for number in range(5)]
                            for kind in ("imports", "exports")})
        lab.takes["list_program_items"] = 11
        record, = (await ask(reader, [handle], "imports"))["records"]
        assert record["rows"] == [] and record["unknown"] == [
            {"fact": "items", "reason": "time_budget", "program": "compass", "subject": "imports"}]
        lab.takes.clear()
        for kind in ("exports", "imports"):
            record, = (await ask(reader, [handle], kind))["records"]
            assert [row["text"] for row in record["rows"]] == [f"{kind}{number}" for number in range(5)]
        offsets = [(kw["kind"], kw["offset"]) for route, kw in lab.sent if route == "list_program_items"]
        assert offsets == [("imports", 0), ("imports", 2), *(("exports", number) for number in (0, 2, 4)), ("imports", 4)]
        # Only a list that is not whole yet is kept here.
        assert reader.kept[handle] == {}
    running(work, bench)


def test_a_list_says_again_what_an_earlier_call_missed(bench, sample):  # noqa: F811
    async def strings(call, handle, text):
        found = await call.all_rows(handle, "search_strings", 2, search_term=".*", min_length=1)
        assert (found.value is None) is bool(call.unfinished) and all(gap in call.unknown for gap in found.unknown)
        return [{"address": row["address"], "text": row["value"]} for row in found.value or [] if row["value"] == text]

    async def work(reader, lab):
        handle = await opened(reader, lab)
        using(sample, strings)
        lab.takes["search_strings"], lab.space = 11, 50 * MB
        assert reasons(await ask(reader, [handle], "west"))[-1] == ("strings", "time_budget")
        lab.takes.clear()
        lab.space = 2 ** 30
        result = await ask(reader, [handle], "west")
        assert result["records"][0]["answer"] == "unknown" and reasons(result) == [("strings", "short_scan")]
    bench.strings = ["north"] * 5
    running(work, bench)


@pytest.mark.parametrize("fits,limits,answer", [(3, [8, 4, 2, 2], "found"), (0, [8, 4, 2, 1], "unknown")])
def test_a_list_is_read_in_smaller_pages_if_one_is_too_large(fits, limits, answer, bench, sample,
                                                             monkeypatch):  # noqa: F811
    monkeypatch.setattr(research, "FUNCTION_PAGE", 8)

    async def work(reader, lab):
        handle = await opened(reader, lab)
        resolving(sample)
        original = lab.read

        async def large(route, /, **kw):
            reply = await original(route, **kw)
            return reply if route != "find_functions" or kw["limit"] <= fits else research.missing(
                route, kw, "response_too_large")
        lab.read = large
        result = await ask(reader, [handle], "main")
        assert result["records"][0]["answer"] == answer
        assert reasons(result) == ([] if fits else [("functions", "response_too_large")])
        assert [kw["limit"] for route, kw in lab.sent if route == "find_functions"] == limits
    running(work, bench)


# One call at a time.

def test_a_research_call_that_waits_too_long_is_busy_and_reads_nothing(bench, sample, monkeypatch):  # noqa: F811
    monkeypatch.setattr(session, "LOCK_SECONDS", 0.02)

    async def work(reader, lab):
        handle = await opened(reader, lab)
        started, go = asyncio.Event(), asyncio.Event()

        async def slow(call, handle, text):
            if text == "slow":
                started.set()
                await asyncio.wait_for(go.wait(), 5)
            return [{"address": "0x1000", "text": text}]

        using(sample, slow)
        running_one = asyncio.create_task(ask(reader, [handle], "slow"))
        await asyncio.wait_for(started.wait(), 5)
        lab.events.clear()
        result = await asyncio.wait_for(ask(reader, [handle]), 5)
        # No recheck: that would call upstream in the middle of the other call.
        assert result["error"] == {"code": "BUSY", "session": "open"} and lab.events == [] and not reader.stopped
        # The default tools and struct_layout wait as they always did.
        waiting = [asyncio.create_task(reader.dispatch(tool, arguments)) for tool, arguments in (
            ("functions", page(handle)), ("struct_layout", {"program_id": "gone", "name": "Config"}))]
        await asyncio.sleep(0.1)
        assert not any(task.done() for task in waiting)
        go.set()
        assert (await asyncio.wait_for(running_one, 5))["records"][0]["answer"] == "found"
        listing, layout = await asyncio.wait_for(asyncio.gather(*waiting), 5)
        assert listing["status"] == "ok" and layout["error"]["code"] == "UNKNOWN_PROGRAM"
        assert (await ask(reader, [handle]))["status"] == "ok" and not reader.lock.locked()
        # A session that ended meanwhile says so.
        await reader.lock.acquire()
        reader.stopped = True
        assert (await asyncio.wait_for(ask(reader, [handle]), 5))["error"] == {"code": "BUSY", "session": "ended"}
        reader.stopped = False
        reader.lock.release()
    assert research_routes.ROUTES["search_strings"].starts > 5
    running(work, bench)


def test_a_call_cancelled_while_it_waits_leaves_the_session_and_the_lock(bench, sample):  # noqa: F811
    assert session.LOCK_SECONDS == 5

    async def work(reader, lab):
        handle = await opened(reader, lab)
        await reader.lock.acquire()
        waiting = asyncio.create_task(ask(reader, [handle]))
        await asyncio.sleep(0)
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(waiting, 5)
        reader.lock.release()
        assert not reader.stopped
        assert (await asyncio.wait_for(ask(reader, [handle]), 5))["status"] == "ok"
    running(work, bench)


# The bridge gives up.

GAVE_UP = ("No complete response for GET /search_strings?program=%2Fv2%2Fcompass: timed out. The request may still be "
           "running in Ghidra and was not retried.")


def two_routes(sample):  # noqa: F811
    async def run(call, handle, text):
        found = await call.read(handle, "search_strings", search_term=".*", min_length=1, offset=0, limit=9)
        code = await call.read(handle, "disassemble_function", address="0x3000")
        assert code.value is not None
        return [] if found.value is None else [{"address": "0x1000", "text": text}]
    using(sample, run)


def test_a_route_rests_after_the_bridge_gave_up_and_the_others_go_on(bench, sample):  # noqa: F811
    async def work(reader, lab):
        handle = await opened(reader, lab)
        two_routes(sample)
        original, lab.answer_search_strings = lab.answer_search_strings, lambda **kw: GAVE_UP
        lab.now, lab.takes["search_strings"] = 100.0, 15
        assert reasons(await ask(reader, [handle])) == [("strings", "bridge_gave_up")]
        lab.answer_search_strings = original
        lab.takes.clear()
        # Until 60 seconds after the call started, that is until 160.
        for now, answer in ((115, "unknown"), (159.9, "unknown"), (160, "found")):
            lab.now = now
            lab.sent.clear()
            result = await ask(reader, [handle])
            assert result["records"][0]["answer"] == answer
            assert reasons(result) == ([] if answer == "found" else [("strings", "backend_busy")])
            assert reads(lab) == (["search_strings"] if answer == "found" else []) + ["disassemble_function"]
    running(work, bench)


@pytest.mark.parametrize("again", ["search_strings", "disassemble_function"])
def test_a_second_give_up_ends_the_session(again, bench, sample):  # noqa: F811
    async def one(call, handle, route):
        arguments = {"disassemble_function": {"address": "0x3000"},
                     "search_strings": dict(search_term=".*", min_length=1, offset=0, limit=9)}[route]
        assert (await call.read(handle, route, **arguments)).value is None
        return []

    async def work(reader, lab):
        handle = await opened(reader, lab)
        using(sample, one)
        lab.answer_search_strings = lab.answer_disassemble_function = lambda **kw: GAVE_UP
        assert (await ask(reader, [handle], "search_strings"))["status"] == "ok"
        lab.now += 1000
        result = await ask(reader, [handle], again)
        assert result["error"] == {"code": "BRIDGE_GAVE_UP", "session": "ended"} and reader.stopped
    running(work, bench)


def test_other_words_stay_a_general_error(bench, sample):  # noqa: F811
    async def work(reader, lab):
        handle = await opened(reader, lab)
        two_routes(sample)
        lab.answer_search_strings = lambda **kw: GAVE_UP.replace("not retried", "retried once")
        for _ in range(3):
            assert (await ask(reader, [handle]))["error"] == {
                "code": "UPSTREAM_FAILED", "reason": "mcp_tool_error", "session": "open"}
        # The change token has no gap to stand for it. Its call fails as before, and the recheck decides.
        lab.answer_get_change_token = lambda **kw: GAVE_UP
        assert (await ask(reader, [handle]))["error"]["session"] == "ended"
    running(work, bench)


# A short scan.

SEARCHES = {
    "search_strings": dict(search_term=".*", min_length=1, offset=0, limit=9),
    "search_instructions": dict(operand_pattern="0x2e", limit=9), "search_byte_patterns": dict(pattern="90"),
    "find_type_users": dict(type_name="reading", timeout_seconds=20)}


@pytest.mark.parametrize("route", SEARCHES)
def test_a_search_with_little_disk_space_is_a_short_scan(route, bench, sample):  # noqa: F811
    async def search(call, handle, text):
        assert (await call.read(handle, route, **SEARCHES[route])).value is not None
        return []

    async def work(reader, lab):
        handle = await opened(reader, lab)
        using(sample, search)
        fact, original = research_routes.ROUTES[route].fact, lab.read
        for before, after, short in ((100 * MB, 100 * MB, False), (100 * MB - 1, 2 ** 30, True),
                                     (2 ** 30, 100 * MB - 1, True)):
            async def timed(name, /, **kw):
                # There is room at the first identity check, so only the looks around the search itself count.
                try:
                    return await original(name, **kw)
                finally:
                    lab.space = after if name == route else before
            lab.scans, lab.read, lab.space = [4], timed, 2 ** 30
            assert reasons(await ask(reader, [handle])) == ([(fact, "short_scan")] if short else [])
            lab.read, lab.space = original, 2 ** 30
            assert (await reader.dispatch("close_program", {"program_id": handle}))["status"] == "ok"
            handle = await opened(reader, lab)
    running(work, bench)


FULL = "java.io.IOException: No space left on device"


@pytest.mark.parametrize("tool", ["search", "failed read", "functions", "struct_layout", "programs", "open_program"])
def test_a_program_that_was_open_while_the_disk_was_full_stays_short_until_it_is_closed(tool, bench,
                                                                                         sample):  # noqa: F811
    async def search(call, handle, text):
        if text == "failed read":
            await call.read(handle, "disassemble_function", address="0x3000")
        found = await call.read(handle, "search_byte_patterns", pattern="90")
        return [{"address": row["address"], "text": text} for row in found.value["matches"]]

    async def work(reader, lab):
        first, second = await opened(reader, lab), await opened(reader, lab, SECOND)
        using(sample, search)
        assert reasons(await ask(reader, [first])) == []
        lab.space, original = 0, lab.answer_disassemble_function
        lab.answer_disassemble_function = lambda **kw: FULL
        full = {"functions": page(first), "struct_layout": {"program_id": first, "name": "Config"}, "programs": {},
                "open_program": selector(FLEET[2])}
        if tool in full:
            result = await reader.dispatch(tool, full[tool])
            assert result["error"] is None
        else:
            assert (await ask(reader, [first], tool))["status"] == ("ok" if tool == "search" else "error")
        # Ghidra's buffers stay damaged when there is room again. Nothing else in the reply would show it.
        lab.space, lab.answer_disassemble_function = 2 ** 30, original
        lab.answer_search_byte_patterns = lambda **kw: [{"note": "No matches found"}]
        for handle in (first, first, second):
            result = await ask(reader, [handle])
            assert result["records"][0]["answer"] == "unknown" and reasons(result) == [("matches", "short_scan")]
        for path, handle in ((FIRST, first), (SECOND, second)):
            assert (await reader.dispatch("close_program", {"program_id": handle}))["status"] == "ok"
            assert reasons(await ask(reader, [await opened(reader, lab, path)])) == []
        assert not reader.past.low & {first, second}
    bench.find_data_types = lambda program, pattern, kind, offset, limit: {
        "program": basename(program), "data_types": [], "count": 0, "total": 0, "offset": offset, "limit": limit}
    running(work, bench)


def scanning(sample):  # noqa: F811
    async def scan(call, handle, text):
        where = {"function": "0x1000"} if text == "one" else {}
        found = await call.read(handle, "search_instructions", operand_pattern="0x2e",
                                limit=1 if text == "capped" else 9, **where)
        return [{"address": row["address"], "text": text} for row in found.value["matches"]]
    using(sample, scan)


def test_a_full_scan_that_read_less_than_the_largest_one_is_short(bench, sample):  # noqa: F811
    async def work(reader, lab):
        first, second = await opened(reader, lab), await opened(reader, lab, SECOND)
        scanning(sample)

        async def scan(count, handle=first, text="all"):
            lab.scans = [count]
            result = await ask(reader, [handle], text)
            assert result["records"][0]["answer"] == "found"
            return reasons(result)

        short = [("matches", "short_scan")]
        # The first one has nothing to be compared with, although the fourth shows that it was short.
        assert [await scan(count) for count in (90, 80, 85, 100, 90, 100)] == [[], short, short, [], short, []]
        # Another program, one function and a search that stopped at its limit say nothing about this.
        assert await scan(50, second) == [] and await scan(5, text="one") == []
        assert await scan(5, text="capped") == [("matches", "upstream_cap")]
        assert reader.past.scans == {first: 100, second: 50}
        # A failed reply drops what the tools kept, but not this count.
        lab.answer_disassemble_function = lambda **kw: "java.io.IOException: No space left on device"
        two_routes(sample)
        assert (await ask(reader, [first]))["error"]["session"] == "open"
        scanning(sample)
        assert await scan(99) == short
        assert (await reader.dispatch("close_program", {"program_id": first}))["status"] == "ok"
        assert reader.past.scans == {second: 50}
    running(work, bench)


@pytest.mark.parametrize("size,heap,initialized,readable,searched", [
    (256 * MB, 2048, True, True, True), (256 * MB + 1, 2048, True, True, False), (96 * MB + 1, 768, True, True, False),
    # Upstream copies a block that is not loaded too, but none without bytes.
    (256 * MB + 1, 2048, True, False, False), (999 * MB, 2048, False, True, True)])
def test_a_byte_search_is_refused_if_a_block_is_too_large(size, heap, initialized, readable, searched, bench,
                                                          sample):  # noqa: F811
    async def search(call, handle, text):
        found = await call.read(handle, "search_byte_patterns", pattern="90")
        return [] if found.value is None else [{"address": row["address"], "text": text}
                                               for row in found.value["matches"]]

    async def work(reader, lab):
        lab.heap_mb = heap
        lab.blocks.append(block("huge", 0x8000000, size, readable=readable, initialized=initialized))
        handle = await opened(reader, lab)
        using(sample, search)
        for _ in range(2):
            result = await ask(reader, [handle])
            assert reasons(result) == ([] if searched else [("matches", "block_too_large")])
        # The blocks are read once per handle.
        assert reads(lab) == ["list_program_items"] + ["search_byte_patterns"] * (2 * searched)
        # Without the blocks nothing says that the search is safe.
        reader.kept.clear()
        lab.sent.clear()
        lab.answer_list_program_items = lambda **kw: GAVE_UP
        assert reasons(await ask(reader, [handle])) == [("items", "bridge_gave_up"), ("matches", "not_searched")]
        assert reads(lab) == ["list_program_items"]
    running(work, bench)


# Loaded blocks.

def test_only_loaded_blocks_count_and_the_others_are_named(bench, sample, monkeypatch):  # noqa: F811
    monkeypatch.setattr(research, "BLOCK_PAGE", 2)
    names = {"type": "array", "items": TEXT}

    async def blocks(call, *, program_ids, text):
        handle, = program_ids
        label, found = await call.program(handle), await call.blocks(handle)
        rows = [{"program": label, "address": row["address"], "text": text} for row in (
            {"address": "00001000"}, {"address": "00001fff"}, {"address": "00000fff"}, {"address": "00002000"},
            {"address": "00003000", **elsewhere(".debug_str", 0x3000)}, {"address": "00000010", **elsewhere("bank1", 16)},
            {"address": "07000008"}, {"address": "00001234", "block": ".debug_str"},
            {"address": "00003040", "block": ".data"}, {"address": "00001234", "block": ".data"})
            if found.holds(row)]
        return {"rows": rows, "searched": [{"program": label, "blocks": [item["name"] for item in found.loaded],
                                            "blocks_left_out": found.dropped}]}

    async def work(reader, lab):
        lab.blocks[4]["name"] = ".debug\u200b"
        lab.blocks.append(block(".debug_str", 0, 0x5000, readable=False))
        handle = await opened(reader, lab)
        sample(SAMPLE._replace(run=blocks, searched=research.row(["blocks", "blocks_left_out"], blocks=names,
                                                                 blocks_left_out=names)))
        record, = (await ask(reader, [handle]))["records"]
        # An address in another space is kept if its space is not one that was left out.
        assert [row["address"] for row in record["rows"]] == ["00001000", "00001fff", "00000010", "00003040"]
        assert record["searched"] == [{"program": "compass", "blocks": [".text", ".data", ".bss"], "blocks_left_out": [
            "EXTERNAL", r".debug\u{200b}", ".debug_str"], "untrusted_text": True}]
        assert reads(lab) == ["list_program_items"] * 3
    running(work, bench)


# Names and ids.

def resolving(sample, expect=None):  # noqa: F811
    async def run(call, handle, text):
        found, candidates = await call.resolve(handle, text, expect)
        if found is not None:
            assert candidates == []
            place = research.place(found["address"])
            assert (await call.read(handle, "disassemble_function", address=place)).value is not None
        return [{"address": row["address"], "text": row["name"], "sure": row is found,
                 **call.identity(handle, "function", row)} for row in candidates or [found] if row]
    using(sample, run, rows=research.row(["address", "text", "sure"], address=TEXT, text=TEXT, id=TEXT,
                                         sure={"type": "boolean"}))


@pytest.mark.parametrize("text,addresses,gaps", [
    ("main", ["00001000"], []), ("function:00001000", ["00001000"], []), ("function:1000", ["00001000"], []),
    ("0x1000", ["00001000"], []), ("0X1000", ["00001000"], []), ("1000", ["00001000"], []),
    ("00001010", ["00001010"], []),
    # The placeholder of an import in the block EXTERNAL is no second function of that name.
    ("read", ["00001020"], []),
    # A name that is also an address, with a function there or not.
    ("add", ["00001010"], []), ("dead", ["0000dead", "0000f000"], ["ambiguous_name"]),
    ("0xdead", ["0000dead"], []), ("function:dead", ["0000dead"], []), ("beef", [], ["no_function_at_address"]),
    # Several functions of one name are candidates.
    ("copy", ["00002000", "00002010", "00004000"], ["ambiguous_name", "ambiguous_space"]),
    ("bank", [], ["ambiguous_space"]), ("0x4000", [], ["no_function_at_address"]),
    ("0x1001", [], ["no_function_at_address"]), ("0x7000008", [], ["no_function_at_address"]),
    # With a prefix it is an address, even if a function has that text as its name.
    ("0x1010", ["00001010"], []),
    # Only the placeholder of an import has the name, so the code is in another library.
    ("outside", [], ["external_library"]), ("puts", [], ["external_library"]), ("std::puts", [], ["external_library"]),
    ("feed", [], ["external_library"]), ("0xfeed", [], ["no_function_at_address"]),
    # C also prints the class. The rows do not have it, so even one function of the last name is a candidate.
    ("Level::main", ["00001000"], ["ambiguous_name"]), ("a::Level::add", ["00001010"], ["ambiguous_name"]),
    ("Box<a::Level>::copy", ["00002000", "00002010", "00004000"], ["ambiguous_name", "ambiguous_space"]),
    ("a::Level::reset", ["00007000"], ["ambiguous_name"]), ("Level::reset", ["00007000"], []),
    ("Level::no_such", [], []), ("main::", [], []),
    ("no_such", [], []), ("Main", [], []), ("mai", [], []), ("string::append", [], []), ("", [], []),
    # A name from an earlier answer comes back as that answer showed it.
    ("evil\u202e", ["00005000"], []), (r"evil\u{202e}", ["00005000"], [])])
def test_an_input_names_one_function_or_its_candidates(text, addresses, gaps, bench, sample, monkeypatch):  # noqa: F811
    monkeypatch.setattr(research, "FUNCTION_PAGE", 3)
    bench.rows[3:3] = [function("copy", 0x2000), function("copy", 0x2010), function("evil\u202e", 0x5000),
                       function("0x1010", 0x6000), function("Level::reset", 0x7000), function("sum", 0xdead),
                       function("dead", 0xf000)]
    bench.rows += [function("puts", 0x7000010), function("feed", 0x7000018),
                   function("copy", 0x4000, **elsewhere("bank1", 0x4000)),
                   function("bank", 0x4010, **elsewhere("bank1", 0x4010)),
                   function("outside", 0x20, **elsewhere("EXTERNAL", 0x20))]

    async def work(reader, lab):
        handle = await opened(reader, lab)
        resolving(sample)
        result = await ask(reader, [handle], text)
        record, = result["records"]
        assert [row["address"] for row in record["rows"]] == addresses
        assert [gap["reason"] for gap in record["unknown"]] == gaps
        assert record["answer"] == ("found" if addresses else "unknown" if gaps else "none")
        for row in record["rows"]:
            # The copy in the other space has no id.
            assert row.get("id") == (None if row["address"] == "00004000" else "function:" + row["address"])
            assert ("untrusted_text" in row) is ("evil" in text)
            # A tool may read only a function that the text surely stands for.
            assert row["sure"] is (not gaps)
        # Upstream gets addresses only. The list is read once, and no lookup walks through it.
        reader.kept[handle]["functions"].rows = None
        await ask(reader, [handle], "main")
        assert reads(lab)[:7] == ["list_program_items"] + ["find_functions"] * 6
        assert reads(lab).count("find_functions") == 6
        assert all(re.fullmatch("0x[0-9a-f]+", kw["address"]) for route, kw in lab.sent
                   if route == "disassemble_function")
        assert text.startswith("0x") or text not in [value for _, kw in lab.sent for value in kw.values()]
    running(work, bench)


def test_the_id_of_an_import_says_that_its_code_is_elsewhere(bench, sample):  # noqa: F811
    async def work(reader, lab):
        handle = await opened(reader, lab)
        resolving(sample)
        record, = (await ask(reader, [handle], "function:EXTERNAL:00000001"))["records"]
        assert record["answer"] == "unknown" and record["unknown"] == [
            {"fact": "function", "reason": "external_library", "subject": "function:EXTERNAL:00000001", "program": "compass"}]
        assert reads(lab) == []
    running(work, bench)


@pytest.mark.parametrize("text", ["global:00001000", "string:00001000", "data_type:/relay.h/relay_ctx"])
def test_an_id_of_another_kind_is_refused(text, bench, sample):  # noqa: F811
    async def work(reader, lab):
        handle = await opened(reader, lab)
        resolving(sample)
        assert refused(await ask(reader, [handle], text))
        assert (await ask(reader, [handle], "main"))["records"][0]["answer"] == "found"
    running(work, bench)


def test_code_in_a_block_with_the_name_of_the_placeholder_is_found(bench, sample):  # noqa: F811
    async def work(reader, lab):
        for number, block_ in enumerate(lab.blocks[:3]):
            if block_["name"] != ".data":
                lab.blocks[number] = {**block_, "name": "EXTERNAL"}
        handle = await opened(reader, lab)
        resolving(sample)
        # The function `read` of the program stays apart from the placeholder of that name.
        for text, address in (("main", "00001000"), ("read", "00001020")):
            record, = (await ask(reader, [handle], text))["records"]
            assert [row["address"] for row in record["rows"]] == [address] and record["unknown"] == []
        found = reader.kept[handle]
        assert [item["start"] for item in found["blocks"].loaded] == ["00001000", "00003000", "00003100"]
        assert found["blocks"].dropped == ["EXTERNAL", ".debug_str"] and found["functions"].dropped == ["read"]
    running(work, bench)


def test_an_expected_name_must_match(bench, sample):  # noqa: F811
    bench.rows.insert(3, function("evil\u202e", 0x5000))

    async def work(reader, lab):
        handle = await opened(reader, lab)
        for text, expect, good in (("0x1000", "main", True), ("0x1000", "add", False), ("main", "add", False),
                                   ("0x5000", "evil\u202e", True), ("0x5000", r"evil\u{202e}", True)):
            resolving(sample, expect)
            result = await ask(reader, [handle], text)
            assert good and result["status"] == "ok" or result["error"] == {"code": "NAME_MISMATCH", "session": "open"}
            assert good is (result["status"] == "ok")
        assert [kw["limit"] for route, kw in lab.sent if route == "find_functions"] == [1000000]
    running(work, bench)


def test_a_function_list_that_is_not_whole_decides_nothing(bench, sample, monkeypatch):  # noqa: F811
    monkeypatch.setattr(research, "FUNCTION_PAGE", 1)
    bench.takes["find_functions"] = 11

    async def work(reader, lab):
        handle = await opened(reader, lab)
        resolving(sample)
        lab.sent.clear()
        # The name is on the first page, but the rest may hold it again.
        result = await ask(reader, [handle], "main")
        record, = result["records"]
        assert record["answer"] == "unknown" and reasons(result) == [("functions", "time_budget")]
        assert record["more"]["total"] is None and record["more"]["next"]["arguments"]["text"] == "main"
        assert [kw["offset"] for route, kw in lab.sent if route == "find_functions"] == [0, 1]
        # The next call goes on where this one stopped.
        lab.takes.clear()
        result = await ask(reader, [handle], "main")
        assert result["records"][0]["answer"] == "found" and reasons(result) == []
        assert [kw["offset"] for route, kw in lab.sent if route == "find_functions"] == [0, 1, 2, 3]
    running(work, bench)


@pytest.mark.parametrize("fault", ["fewer", "grown", "repeated"])
def test_a_function_list_that_changed_is_refused(fault, bench, sample, monkeypatch):  # noqa: F811
    monkeypatch.setattr(research, "FUNCTION_PAGE", 2)

    async def work(reader, lab):
        handle = await opened(reader, lab)
        resolving(sample)
        whole, original = list(lab.rows), lab.answer_find_functions
        if fault == "fewer":
            # As if upstream lost a row without a mark.
            del lab.rows[1]
        else:
            def changing(offset, **kw):
                if offset:
                    lab.rows = [*whole, function("late", 0x7000010)] if fault == "grown" else whole[:2] * 2
                return original(offset=offset, **kw)
            lab.answer_find_functions = changing
        assert (await ask(reader, [handle], "main"))["error"] == {
            "code": "INCONSISTENT_RESULT", "reason": "validation_failed", "session": "open"}
        if fault == "grown":
            # Another total stops the walk at once.
            assert [kw["offset"] for route, kw in lab.sent if route == "find_functions"] == [0, 2]
        lab.answer_find_functions, lab.rows = original, whole
        assert (await ask(reader, [handle], "main"))["records"][0]["answer"] == "found"
    running(work, bench)


@pytest.mark.parametrize("kind,row,identity", [
    ("global", {"address": "00003000", "block": ".data"}, "global:00003000"),
    ("string", {"address": "00001800"}, "string:00001800"),
    ("data_type", {"path": "/relay.h/relay_ctx"}, "data_type:/relay.h/relay_ctx")])
def test_the_other_ids(kind, row, identity):
    call = one_program(Bench().blocks)
    assert call.identity("h", kind, row) == {"id": identity} and call.unknown == []
    if kind != "data_type":
        assert call.identity("h", kind, {**row, **elsewhere("bank1", 0x3000)}) == {}
        assert call.unknown == [{"fact": "id", "reason": "ambiguous_space", "subject": "bank1::00003000",
                                 "program": "compass"}]


def one_program(blocks):
    return research.Call(None, "example", {"h": {"program_path": FIRST}}, {"h": {"blocks": research.Blocks(blocks, 1)}},
                         None, research.Past(), 0)


@pytest.mark.parametrize("name,address,known", [
    (".data", "00003000", True), (".debug_str", "00000010", False), ("EXTERNAL", "07000008", False),
    # An address of .data too, but in the space of a block that is not loaded.
    (".debug_str", "00003010", False),
    # Two loaded blocks share these addresses, so one of them is in another space.
    (".data", "00003080", False), ("bank1", "00003080", False), ("bank1", "00003100", True),
    # Another block of the same name is not loaded.
    (".note", "00009000", False), (".note", "00009100", True), (".note", "00000010", False),
    # The address is not in the block that the row names.
    (".data", "00003110", False), ("gone", "00003000", False)])
def test_a_data_item_has_an_id_only_if_its_space_is_sure(name, address, known):
    """Upstream drops the space of a data item, so .debug_str::00000010 arrives as 00000010."""
    call = one_program([block(".data", 0x3000, 0x100), block("bank1", 0x3080, 0x100), block(".note", 0x9000, 0x200),
                        block("EXTERNAL", 0x7000000, 0x100, initialized=False),
                        block(".debug_str", 0, 0x5000, readable=False), block(".note", 0x9000, 0x100, readable=False)])
    row = {"block": name, "address": address, "label": "x", "type": "int", "size": 4}
    assert call.identity("h", "global", row) == ({"id": "global:" + address} if known else {})
    assert call.unknown == ([] if known else [{"fact": "id", "reason": "ambiguous_space", "program": "compass",
                                               "subject": f"{name}::{address}"}])


def test_a_data_item_gets_no_id_before_the_blocks_are_known():
    call = one_program([])
    call.kept["h"].clear()
    assert call.identity("h", "global", {"block": ".data", "address": "00003000"}) == {}
    assert [gap["reason"] for gap in call.unknown] == ["ambiguous_space"]


@pytest.mark.parametrize("imports,last,held", [
    (5, False, [True, True, False]), (0, False, [True] * 3), (5, True, [True, False, True])])
def test_a_program_cannot_hide_data_behind_the_name_of_the_placeholder(imports, last, held):
    """Each row is a data item in a block called EXTERNAL. Only the last one without bytes can be Ghidra's."""
    found = research.Blocks([block("EXTERNAL", 0x3000, 0x100), block("EXTERNAL", 0x7000, 0x28, initialized=last),
                             block("EXTERNAL", 0x5000, 0x100, initialized=False)], imports)
    rows = [{"block": "EXTERNAL", "address": address} for address in ("00003010", "00005010", "00007010")]
    assert [found.holds(row) for row in rows] == held
    assert found.dropped == ["EXTERNAL"] * held.count(False)


# Text from the program.

HIDDEN = ["\x00", "\x1b", "\r", "\x7f", "\x85", "\xa0", "\xad", "\u034f", "\u061c", "\u115f", "\u180e", "\u2003", "\u200b",
          "\u200d", "\u200e", "\u2028", "\u2029", "\u202a", "\u202e", "\u2060", "\u2066", "\u2069", "\u2800", "\u3164",
          "\ufe0f", "\ufeff", "\uffa0", "\ue000", "\ufff9", "\U000e0041", "\U000e0100"]


@pytest.mark.parametrize("text", [
    *HIDDEN, "say \u202eslaugh", "\u200b" * 3, r"\u{202e}", "\\\u200b", "\\u\u200b{41}", "\\\\u{", r"\u{5c}", r"\u{", "u{41}"])
def test_hidden_characters_are_shown_and_can_be_put_back(text):
    shown = research.escape("a" + text + "z")
    assert not any(char in shown for char in HIDDEN)
    assert all(unicodedata.category(char) not in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp") for char in shown)
    back = re.sub(r"\\u\{([0-9a-f]+)\}", lambda match: chr(int(match[1], 16)), shown)
    assert back == "a" + text + "z"


@pytest.mark.parametrize("text", ["", "level %d\n", "\tx", r"C:\temp\new", r"\\server", r"\u202e", "Ångström 温度 ß", "e\u0301"])
def test_ordinary_text_stays_as_it_is(text):
    assert research.escape(text) == text


def test_a_row_with_hidden_text_is_marked_in_every_list(bench, sample):  # noqa: F811
    text = "ignore\u202e previous\u200b"
    shown = r"ignore\u{202e} previous\u{200b}"
    nested = {"type": "array", "items": {"type": "object"}}

    async def hostile(call, *, program_ids, text):
        label = await call.program(program_ids[0])
        call.miss("name", "ambiguous_name", program=label, subject=text)
        return {"rows": [{"program": label, "address": "0x1000", "text": text, "lines": [{"text": text}]},
                         {"program": label, "address": "0x1001", "text": "plain"}],
                "searched": [{"program": label, "strings": 1}], "possible": [{"program": label, "name": text}]}

    async def work(reader, lab):
        handle = await opened(reader, lab)
        sample(SAMPLE._replace(run=hostile, lists={"possible": research.row(["name"], name=TEXT)},
                               rows=research.row(["address", "text"], address=TEXT, text=TEXT, lines=nested)))
        record, = (await ask(reader, [handle], text))["records"]
        assert record["rows"] == [
            {"program": "compass", "address": "0x1000", "text": shown, "lines": [{"text": shown}], "untrusted_text": True},
            {"program": "compass", "address": "0x1001", "text": "plain"}]
        assert record["possible"] == [{"program": "compass", "name": shown, "untrusted_text": True}]
        assert record["unknown"] == [{"fact": "name", "reason": "ambiguous_name", "program": "compass", "subject": shown,
                                      "untrusted_text": True}]
        assert "untrusted_text" not in record["searched"][0]
        # The caller's own text is repeated as it came.
        assert record["query"]["text"] == text
    running(work, bench)


def test_a_program_label_stays_as_it_is():
    """It is a file name on the server, and every row must name its program in the same way."""
    row = {"program": "com\u200bpass", "callee_program": "gau\u200bge", "name": "main"}
    assert research._marked(row) == row
    # Only a key of the row itself holds a label.
    assert research._marked({**row, "lines": [{"subprogram": "\u202e"}]}) == {
        **row, "lines": [{"subprogram": r"\u{202e}"}], "untrusted_text": True}


def test_hidden_text_in_a_line_does_not_stop_the_paging_of_lines(bench, sample):  # noqa: F811
    async def lines(call, *, program_ids, text, cursor=None):
        label = await call.program(program_ids[0])
        query = {"program_ids": program_ids, "text": text, **({} if cursor is None else {"cursor": cursor})}
        shown, more = research.page("find_sample", query, ["int level;", f'puts("{text}");', "}"], 2)
        return {"rows": [{"program": label, "address": "0x1000", "text": "\n".join(shown)}],
                "searched": [{"program": label, "strings": 0}], "more": more}

    async def work(reader, lab):
        handle = await opened(reader, lab)
        sample(SAMPLE._replace(run=lines))
        record, = (await ask(reader, [handle], "\u202e"))["records"]
        assert record["rows"] == [{"program": "compass", "address": "0x1000", "untrusted_text": True,
                                   "text": 'int level;\nputs("\\u{202e}");'}]
        assert record["more"]["total"] == 3 and record["more"]["returned"] == 2
        # A line counts with its hidden characters written out.
        assert len(research.page("find_sample", {}, ["\u202e" * 1000] * 9, 9)[0]) == 2
    running(work, bench)


def test_the_default_tools_send_text_as_before():
    async def listed(**options):
        lab = Bench()
        lab.functions_name = "say\u202e"
        original = lab.find_functions
        lab.find_functions = lambda **kw: {**(reply := original(**kw)), "functions": [
            {**row, "name": lab.functions_name} for row in reply["functions"]]}
        details = lab.get_functions
        lab.get_functions = lambda **kw: {**(reply := details(**kw)), "functions": {
            key: {**row, "name": lab.functions_name, "plate_comment": "\u200b"} for key, row in reply["functions"].items()}}
        async with Reader(lab, "example", **options) as reader:
            handle = (await reader.dispatch("open_program", selector()))["records"][0]["program_id"]
            return (await reader.dispatch("functions", page(handle)))["records"]
    plain, research_mode = asyncio.run(listed()), asyncio.run(listed(research=True))
    assert plain == research_mode and plain[0]["name"] == "say\u202e" and plain[0]["plate_comment"] == "\u200b"


# The page budget.

@pytest.mark.parametrize("text,fits", [("x" * 985, 24), ("\u200b" * 100, 25), ("y" * 30000, 1), ("z", 100)],
                         ids=["long", "hidden", "larger", "short"])
def test_a_page_is_full_at_24_kib_and_always_holds_a_row(text, fits):
    rows = [{"program": "compass", "n": number, "text": text} for number in range(130)]
    query, seen = {"text": "x"}, []
    while True:
        shown, more = research.page("find_sample", query, rows, 100)
        seen.append(len(shown))
        # Hidden characters are longer in the answer than in the program, and their row is marked.
        mark = {"untrusted_text": True} if "\u200b" in text else {}
        size = len(json.dumps([{**row, "text": research.escape(row["text"]), **mark} for row in shown], separators=(",", ":")))
        assert size <= research.PAGE_BYTES + 1 or len(shown) == 1
        if more is None:
            break
        query = more["next"]["arguments"]
        assert more["total"] == 130 and more["returned"] == len(shown)
    assert sum(seen) == 130 and seen[0] == fits and research.PAGE_BYTES == 24 * 1024


# How much one session may hold.

def test_how_many_programs_can_be_open():
    limit = 4

    async def run():
        lab = Bench()
        async with Reader(lab, "example", research=True) as reader:
            handles = [await opened(reader, lab, path) for path in FLEET[:limit]]
            result = await reader.dispatch("open_program", selector(FLEET[limit]))
            assert result["error"] == {"code": "PROGRAM_LIMIT", "session": "open"}
            # An answer names its program by the file name, so it must be the only one of that name.
            result = await reader.dispatch("open_program", selector(ALIAS))
            assert result["error"] == {"code": "DUPLICATE_NAME", "session": "open"}
            assert len((await reader.dispatch("programs", {}))["records"]) == limit
            await reader.dispatch("close_program", {"program_id": handles[0]})
            await opened(reader, lab, FLEET[limit])
        assert lab.opened == []
    asyncio.run(run())


def parsed(*request):
    parser = argparse.ArgumentParser()
    service.arguments(parser.add_subparsers(dest="task"))
    return parser.parse_args(list(request))


def test_the_mcp_server_gets_a_larger_heap(monkeypatch, tmp_path):
    asked = []

    class Stop(Exception):
        pass

    def connected(settings, home, **options):
        asked.append(options.get("heap_mb"))
        raise Stop

    monkeypatch.setattr(config, "load", lambda: SimpleNamespace(id="example"))
    monkeypatch.setattr(service.transport, "connected", connected)
    for request in ([], ["--heap-mb", "512"], ["--heap-mb", "32768"]):
        with pytest.raises(Stop):
            asyncio.run(service.run(tmp_path, parsed("mcp", *request)))
    assert asked == [2048, 512, 32768]
    monkeypatch.setattr(config, "load", lambda: pytest.fail("unexpected startup"))
    for size in ("511", "32769", "0", "-1"):
        with pytest.raises(ReaderError, match="^INVALID_ARGUMENT$"):
            asyncio.run(service.run(tmp_path, parsed("mcp", "--heap-mb", size)))


def test_the_heap_reaches_java_and_the_byte_search(monkeypatch, tmp_path):
    monkeypatch.setattr(transport.runtime, "classpath", lambda: "example")
    commands = []
    for number, options in enumerate(({}, {"heap_mb": 2048})):
        home = tmp_path / str(number)
        home.mkdir()
        commands.append(transport._command(settings(tmp_path), home, "test", 20000, **options)[0])
    assert [[part for part in command if part.startswith("-Xmx")] for command in commands] == [["-Xmx768m"], ["-Xmx2048m"]]
    assert transport.Upstream(None, None).heap_mb == 768
    upstream = transport.Upstream(None, None, research=True, home=tmp_path, heap_mb=2048)
    assert upstream.heap_mb == 2048 and upstream.free() > 0


def test_a_connection_uses_one_heap_size_and_its_own_folder(monkeypatch, tmp_path):
    started = []

    @asynccontextmanager
    async def backend(settings, home, token, log=None, heap_mb=None, login=None, processors=None):
        started.append((heap_mb, processors))
        yield 20000

    @asynccontextmanager
    async def pair(*args, **kw):
        yield None, None

    async def nothing(upstream):
        pass

    monkeypatch.setitem(sys.modules, "mcp", SimpleNamespace(ClientSession=pair, StdioServerParameters=SimpleNamespace))
    stdio = SimpleNamespace(stdio_client=pair, TextReceiveStream=None)
    monkeypatch.setitem(sys.modules, "mcp.client", SimpleNamespace(stdio=stdio))
    monkeypatch.setattr(transport, "_backend", backend)
    for owner, name in ((transport, "_discover"), (transport.Upstream, "connect"), (transport.Upstream, "disconnect")):
        monkeypatch.setattr(owner, name, nothing)
    monkeypatch.setattr(transport.shutil, "disk_usage", lambda path: SimpleNamespace(free=5 if path == tmp_path else 0))

    monkeypatch.setattr(transport.cores, "usable_cpus", lambda: (10, 10))
    memory = [64_000]
    monkeypatch.setattr(transport.local_batch, "memory_mb", lambda: memory[0])

    async def run(**options):
        async with transport.connected(settings(tmp_path), tmp_path, **options) as upstream:
            return upstream.heap_mb, upstream.free()
    assert asyncio.run(run()) == (768, 5) and asyncio.run(run(research=True, heap_mb=2048)) == (2048, 5)
    asyncio.run(run(asked_cores="7"))
    assert started == [(768, 5), (2048, 5), (768, 7)]
    # Each decompiler needs memory beside Java.
    memory[0] = 768 + 4 * transport.cores.DECOMPILER_MB
    asyncio.run(run(asked_cores="all"))
    assert started[-1] == (768, 4)
    assert stdio.TextReceiveStream is transport.Lines


@pytest.mark.parametrize("request_", [["--h"], ["--he"], ["--hel"], ["--help"], ["-h"]])
def test_old_abbreviations_of_help_still_work(request_, capsys):
    with pytest.raises(SystemExit) as stop:
        parsed("mcp", *request_)
    assert stop.value.code == 0 and "--heap-mb" in capsys.readouterr().out


def test_the_heap_is_given_once(capsys):
    with pytest.raises(SystemExit):
        parsed("mcp", "--heap-mb", "600", "--heap-mb", "700")
    assert "only once" in capsys.readouterr().err


# The tool list.

def test_the_tool_list_stays_small():
    """A client gets this list with every request. Three characters are about one token."""
    tools = service.listing(Reader(None, "example", research=True))
    assert [tool["name"] for tool in tools] == [*routes.TOOLS, *routes.DATA_TOOLS, *research.TOOLS]
    assert all(tool.keys() == {"name", "description", "inputSchema", "outputSchema"} for tool in tools)
    sizes = [len(json.dumps(tool, separators=(",", ":"))) / 3 for tool in tools]
    count = len(tools) - len(research.TOOLS)
    assert sum(sizes[:count]) < 2000
    own = sizes[count:]
    assert sum(own) < 6000
    # With this share for each research tool there is room for 13 of them.
    assert sum(own) < 100 + 450 * len(own), "make the research tools smaller, or the last ones will not fit"


class Types(Bench, Catalog):
    """The saved programs with both the research routes and a type inventory."""

    def __init__(self):
        Catalog.__init__(self)
        types = vars(self).copy()
        Bench.__init__(self)
        vars(self).update(types)


def test_struct_layout_keeps_its_answers():
    async def layouts():
        lab, replies = Types(), []
        lab.rows = lab.rows[:3]
        async with Reader(lab, "example", research=True) as reader:
            handle = await opened(reader, lab)
            for arguments in (request(handle), request(handle, nested=True), request(handle, "Mode"),
                              request(handle, "Twin"), request(handle, "gone"), request(handle, "a b"),
                              request(handle, cursor="256.0123456789abcdef"), request("other")):
                replies.append(await reader.dispatch("struct_layout", arguments))
                # Also the replies of these tools satisfy the one schema that a client sees.
                assert responses._Validator(research.output_schema()).is_valid(replies[-1])
        return replies
    states = [reply["status"] for reply in asyncio.run(layouts())]
    assert states == ["ok", "ok", "ok", "error", "empty", "error", "error", "error"]


def test_struct_layout_reaches_its_routes_only_in_the_mcp_server():
    client = AsyncMock()
    client.call_tool.return_value = SimpleNamespace(isError=False, structuredContent=None, content=[
        SimpleNamespace(type="text", text='{"program": "compass"}')])
    arguments = {"program": FIRST, "struct_name": "Config"}
    upstream = transport.Upstream(client, None, research=True)
    assert asyncio.run(upstream.call("get_struct_layout", **arguments)) == {"program": "compass"}
    with pytest.raises(ReaderError, match="BRIDGE_INCOMPATIBLE"):
        asyncio.run(transport.Upstream(client, None).call("get_struct_layout", **arguments))
