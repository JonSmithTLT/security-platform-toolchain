"""Which upstream failures keep the reader session, and what each error says.

Every reply here goes through the real decoder, so cut marks, tool errors
and bad JSON reach the reader the way the bridge would send them.
"""

import asyncio
import json
from posixpath import basename
from types import SimpleNamespace

import pytest
from jsonschema import Draft7Validator

from commands.ghidra_reader import rebatch, responses, wire
from commands.ghidra_reader.session import Reader
from test_reader_data import Meter
from test_reader_session import FIRST, SECOND, Station, open_saved, page, rejected, selector


CANARY = "canary-7f3a-private-path"


def reply(obj, error=False):
    return SimpleNamespace(structuredContent=obj, isError=error, content=[])


class Wired(Station):
    """Send each synthetic reply through the decoder. A fault can change or replace it."""

    def __init__(self, addresses=None):
        super().__init__(addresses or [f"{i + 1:06x}" for i in range(25)])
        self.faults = {}
        self.calls = []

    async def call(self, tool, /, **kw):
        self.calls.append((tool, kw))
        result = getattr(self, tool)(**kw)
        if tool in self.faults:
            result = self.faults[tool](kw, result)
        return wire.decode_result(result if isinstance(result, SimpleNamespace) else reply(result))


def sizes(station, tool):
    if tool == "get_functions":
        return [len(kw["functions"].split(",")) for name, kw in station.calls if name == tool]
    return [kw["limit"] for name, kw in station.calls if name == tool]


def cut_above(size, key="functions", mark=None):
    mark = mark or {"truncated": True}

    def fault(kw, result):
        count = len(kw[key].split(",")) if key == "functions" else kw["limit"]
        return {**result, **mark} if count > size else result
    return fault


def full_page(handle):
    return {"program_id": handle, "offset": 0, "limit": 20}


@pytest.mark.parametrize("mark", [{"truncated": True}, {"status": "partial"}, {"truncation": {"omitted": 3}}])
def test_cut_batch_is_asked_again_in_smaller_pieces(mark):
    async def run():
        station = Wired()
        async with Reader(station, "example") as reader:
            handle = await open_saved_wired(reader, station)
            station.faults["get_functions"] = cut_above(6, mark=mark)
            station.calls.clear()
            result = await reader.dispatch("functions", full_page(handle))
            assert result["status"] == "ok" and result["error"] is None
            assert [row["address"] for row in result["records"]] == station.addresses[:20]
            assert sizes(station, "get_functions") == [20, 10, 5, 5, 10, 5, 5]
            # The page itself is unchanged, so exports and listing clients still accept it.
            assert set(result["page"]) == {"offset", "limit", "total", "next_offset", "function_count",
                                           "import_count"}
    asyncio.run(run())


def test_cut_or_too_large_page_is_asked_again_in_smaller_pieces():
    def fault(kw, result):
        if kw["limit"] > 4:
            return {**result, "truncated": True}
        if kw["limit"] > 2:
            raise wire.ProtocolError("RESPONSE_TOO_LARGE")
        return result

    async def run():
        station = Wired()
        async with Reader(station, "example") as reader:
            handle = await open_saved_wired(reader, station)
            station.faults["find_functions"] = fault
            station.calls.clear()
            for offset in (0, 20):
                result = await reader.dispatch("functions", {**full_page(handle), "offset": offset})
                assert result["status"] == "ok"
                assert [row["address"] for row in result["records"]] == station.addresses[offset:offset + 20]
            assert max(sizes(station, "get_functions")) <= 20
            assert set(sizes(station, "find_functions")) <= {20, 10, 5, 3, 2, 1}
    asyncio.run(run())


async def open_saved_wired(reader, station):
    result = await reader.dispatch("open_program", selector())
    assert result["status"] == "ok"
    return result["records"][0]["program_id"]


@pytest.mark.parametrize("fault,code,reason", [
    (lambda kw, r: {**r, "truncated": True}, "INCONSISTENT_RESULT", "upstream_truncated"),
    # A cut status keeps its old code, but its reason says it was cut, not failed.
    (lambda kw, r: {**r, "status": "incomplete"}, "UPSTREAM_FAILED", "upstream_truncated"),
    (lambda kw, r: (_ for _ in ()).throw(wire.ProtocolError("RESPONSE_TOO_LARGE")),
     "INCONSISTENT_RESULT", "response_too_large"),
])
def test_cut_that_cannot_be_split_is_an_error_that_keeps_the_session(fault, code, reason):
    async def run():
        station = Wired()
        async with Reader(station, "example") as reader:
            handle = await open_saved_wired(reader, station)
            station.faults["get_functions"] = fault
            station.calls.clear()
            result = await reader.dispatch("functions", full_page(handle))
            # A cut list is never presented as complete.
            rejected(result)
            assert result["status"] == "partial"
            assert result["error"] == {"code": code, "reason": reason, "session": "open"}
            assert sizes(station, "get_functions")[-1] == 1
            del station.faults["get_functions"]
            assert (await reader.dispatch("functions", full_page(handle)))["status"] == "ok"
    asyncio.run(run())


def text(value):
    return SimpleNamespace(structuredContent=None, isError=False,
                           content=[SimpleNamespace(type="text", text=value)])


def raises(exc):
    def fault(kw, result):
        raise exc
    return fault


# Every upstream cause gets its own reason. The session ends only when the
# upstream state is unknown: a timeout, a lost connection or an unknown failure.
FAULTS = {
    "mcp_tool_error": (lambda kw, r: SimpleNamespace(structuredContent=None, isError=True, content=[
        SimpleNamespace(type="text", text=CANARY)]), "UPSTREAM_FAILED", "open"),
    "provider_error": (lambda kw, r: {**r, "error": CANARY}, "UPSTREAM_FAILED", "open"),
    "provider_status": (lambda kw, r: {**r, "status": "failed", "message": CANARY}, "UPSTREAM_FAILED", "open"),
    "provider_timeout": (lambda kw, r: {**r, "status": "timeout", "message": CANARY}, "UPSTREAM_FAILED", "ended"),
    "nested_marker": (lambda kw, r: {**r, "functions": {k: {**v, "error": CANARY}
                                                       for k, v in r["functions"].items()}},
                      "UPSTREAM_FAILED", "open"),
    "invalid_json": (lambda kw, r: text("{" + CANARY), "INCONSISTENT_RESULT", "open"),
    "invalid_response": (lambda kw, r: {**r, "count": 0}, "INCONSISTENT_RESULT", "open"),
    "connection_reset": (raises(ConnectionResetError(CANARY)), "UPSTREAM_FAILED", "ended"),
    "connection_error": (raises(BrokenPipeError(CANARY)), "UPSTREAM_FAILED", "ended"),
    "unexpected_exception": (raises(RuntimeError(CANARY)), "UPSTREAM_FAILED", "ended"),
    "timeout_exception": (raises(TimeoutError(CANARY)), "TIMEOUT", "ended"),
}


@pytest.mark.parametrize("reason", sorted(FAULTS))
def test_each_cause_has_a_reason_and_says_whether_the_session_ended(reason):
    fault, code, session = FAULTS[reason]

    async def run():
        station = Wired()
        async with Reader(station, "example") as reader:
            handle = await open_saved_wired(reader, station)
            station.faults["get_functions"] = fault
            result = await reader.dispatch("functions", full_page(handle))
            rejected(result)
            assert result["error"] == {"code": code, "reason": reason, "session": session}
            assert reader.stopped is (session == "ended")
            assert CANARY not in json.dumps(result)
            Draft7Validator(responses.output_schema("functions")).validate(result)
            del station.faults["get_functions"]
            after = await reader.dispatch("functions", full_page(handle))
            if session == "ended":
                assert after["error"] == {"code": "SESSION_ENDED", "session": "ended"}
            else:
                assert after["status"] == "ok"
    asyncio.run(run())


def test_every_reason_is_in_the_schema_and_raw_text_is_refused():
    assert set(responses.REASONS) >= set(FAULTS) | {"upstream_truncated", "response_too_large",
                                                    "validation_failed", "provider_timeout"}
    with pytest.raises(ValueError):
        responses.response("functions", error="UPSTREAM_FAILED", reason=CANARY)
    with pytest.raises(ValueError):
        responses.response("functions", error="UPSTREAM_FAILED", session="maybe")


def test_answered_error_ends_the_session_if_the_recheck_fails():
    def fault(kw, result):
        station.fault = "newer"  # the saved revision moved while the reader worked
        return {**result, "error": CANARY}

    async def run():
        async with Reader(station, "example") as reader:
            handle = await open_saved_wired(reader, station)
            station.faults["get_functions"] = fault
            result = await reader.dispatch("functions", full_page(handle))
            assert result["error"] == {"code": "UPSTREAM_FAILED", "reason": "provider_error", "session": "ended"}
            assert reader.stopped
            # Let the cleanup on exit close the program.
            station.fault = None

    station = Wired()
    asyncio.run(run())


def test_failed_open_closes_the_unreturned_program_and_keeps_the_session():
    async def run():
        station = Wired()
        async with Reader(station, "example") as reader:
            station.faults["get_metadata"] = lambda kw, r: {**r, "error": CANARY}
            result = await reader.dispatch("open_program", selector())
            rejected(result)
            assert result["error"] == {"code": "UPSTREAM_FAILED", "reason": "provider_error", "session": "open"}
            assert not station.opened and not reader.opened
            assert ("close_program", {"name": FIRST, "save": False}) in station.calls
            del station.faults["get_metadata"]
            handle = await open_saved_wired(reader, station)
            assert (await reader.dispatch("functions", full_page(handle)))["status"] == "ok"
    asyncio.run(run())


@pytest.mark.parametrize("route", ["open_project", "open_program", "close_program"])
def test_an_answered_error_from_a_route_that_changes_state_ends_the_session(route):
    # The bridge can answer with an error when it cannot tell whether the
    # project or program was opened or closed. A recheck right away would
    # miss a change that lands later.
    async def run():
        station = Wired()
        async with Reader(station, "example") as reader:
            if route == "close_program":
                handle = await open_saved_wired(reader, station)
            station.faults[route] = lambda kw, r: {**r, "error": CANARY}
            if route == "close_program":
                result = await reader.dispatch("close_program", {"program_id": handle})
            else:
                result = await reader.dispatch("open_program", selector())
            rejected(result)
            assert result["error"] == {"code": "UPSTREAM_FAILED", "reason": "provider_error", "session": "ended"}
            assert reader.stopped
            del station.faults[route]
            assert (await reader.dispatch("programs", {}))["error"] == {"code": "SESSION_ENDED", "session": "ended"}
            if route == "close_program":
                # Say upstream did not close it after all, so the cleanup on exit can.
                station.opened.append(FIRST)
    asyncio.run(run())


@pytest.mark.parametrize("route,key", [("open_project", "shared"), ("open_program", "function_count")])
def test_a_malformed_reply_from_a_route_that_changes_state_ends_the_session(route, key):
    async def run():
        station = Wired()
        async with Reader(station, "example") as reader:
            station.faults[route] = lambda kw, r: {k: v for k, v in r.items() if k != key}
            result = await reader.dispatch("open_program", selector())
            rejected(result)
            assert result["error"] == {"code": "INCONSISTENT_RESULT", "reason": "validation_failed",
                                       "session": "ended"}
            assert reader.stopped
    asyncio.run(run())


def test_one_program_with_several_address_spaces_is_refused_softly():
    class Mixed(Station):
        closed = []

        def list_open_programs(self):
            result = super().list_open_programs()
            for row in result["programs"]:
                row["has_multiple_address_spaces"] = row["path"] == SECOND
            return result

        def close_program(self, name, save):
            self.closed.append((name, save))
            return super().close_program(name, save)

    async def run():
        station = Mixed()
        async with Reader(station, "example") as reader:
            first = await open_saved(reader, FIRST)
            refused = await reader.dispatch("open_program", selector(SECOND))
            rejected(refused)
            assert refused["error"] == {"code": "UNSUPPORTED_ADDRESS_SPACE", "session": "open"}
            assert station.closed == [(SECOND, False)] and station.opened == [FIRST]
            assert (await reader.dispatch("functions", page(first)))["status"] == "ok"
            assert [row["program_id"] for row in (await reader.dispatch("programs", {}))["records"]] == [first]
        assert station.closed == [(SECOND, False), (FIRST, False)]
    asyncio.run(run())


def test_cut_folder_and_repository_lists_are_marked_never_complete():
    async def run():
        station = Wired()
        async with Reader(station, "example") as reader:
            station.faults["server_repository_files"] = lambda kw, r: {**r, "truncated": True, "total_count": 99}
            folder = await reader.dispatch("browse", {"repository": "Weather", "path": "/v2"})
            assert folder["status"] == "truncated" and folder["error"] is None
            assert folder["page"] == {"returned": 2, "total": None, "truncated_by": "upstream"}
            assert [row["path"] for row in folder["records"]] == [FIRST, SECOND]
            station.faults["server_repositories"] = lambda kw, r: {**r, "status": "partial", "count": 7}
            listed = await reader.dispatch("repositories", {})
            assert listed["status"] == "truncated" and listed["records"] == [{"repository": "Weather"}]
            assert listed["page"] == {"returned": 1, "total": None, "truncated_by": "upstream"}
            for tool, result in (("browse", folder), ("repositories", listed)):
                Draft7Validator(responses.output_schema(tool)).validate(result)
            # A name missing from a cut list is not proof that it does not exist.
            station.faults["server_repositories"] = lambda kw, r: {"repositories": [], "count": 0, "truncated": True}
            missing = await reader.dispatch("browse", {"repository": "Weather", "path": "/v2"})
            assert missing["error"] == {"code": "INCONSISTENT_RESULT", "reason": "upstream_truncated",
                                        "session": "open"}
            del station.faults["server_repositories"]
            assert (await reader.dispatch("open_program", selector()))["status"] == "ok"
    asyncio.run(run())


def test_truncated_status_only_where_a_route_cannot_page():
    for tool in ("functions", "defined_data", "open_program", "struct_layout"):
        assert "truncated" not in responses.output_schema(tool)["properties"]["status"]["enum"]
    cut = responses.response("browse", [{"name": "a", "path": "/a", "kind": "folder", "revision": None}],
                             truncated=True)
    bad = {**cut, "page": None}
    with pytest.raises(Exception):
        Draft7Validator(responses.output_schema("browse")).validate(bad)
    complete = {**cut, "status": "ok"}
    with pytest.raises(Exception):
        Draft7Validator(responses.output_schema("browse")).validate(complete)


class Blocks(Meter):
    """Each data row sits in its own block, at the same address."""

    def __init__(self, count):
        super().__init__()
        self.count = count

    def list_program_items(self, program, kind, offset, limit):
        if kind == "imports":
            return super().list_program_items(program, kind, offset, limit)
        rows = [{"address": "1000", "block": f".seg{i}", "label": f"DAT_{i}", "type": "byte", "size": 1}
                for i in range(offset, min(offset + limit, self.count))]
        return dict(program=basename(program), kind=kind, items=rows, count=len(rows),
                    total=self.count, offset=offset, limit=limit)


def test_data_pages_through_more_than_4096_blocks():
    async def run():
        meter = Blocks(5000)
        async with Reader(meter, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            seen, offset = [], 0
            while offset is not None:
                result = await reader.dispatch("defined_data", {"program_id": handle, "offset": offset, "limit": 20})
                assert result["status"] == "ok", result["error"]
                seen.extend(row["block"] for row in result["records"])
                offset = result["page"]["next_offset"]
            assert len(seen) == len(set(seen)) == 5000
            # A read at another offset starts a new chain with fresh cursors.
            again = await reader.dispatch("defined_data", {"program_id": handle, "offset": 4980, "limit": 20})
            assert again["status"] == "ok"
    asyncio.run(run())


def test_a_replayed_data_page_is_still_rejected():
    class Replay(Blocks):
        def list_program_items(self, program, kind, offset, limit):
            # Upstream ignores the offset after the first page.
            return super().list_program_items(program, kind, 0 if offset == 20 else offset, limit) | {
                "offset": offset}

    async def run():
        async with Reader(Replay(60), "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            assert (await reader.dispatch("defined_data", page(handle) | {"limit": 20}))["status"] == "ok"
            replay = await reader.dispatch("defined_data", {"program_id": handle, "offset": 20, "limit": 20})
            rejected(replay)
            assert replay["error"]["session"] == "open"
    asyncio.run(run())


def test_a_rejected_data_page_leaves_the_cursors_as_they_were():
    class Repeat(Blocks):
        repeat = True

        def list_program_items(self, program, kind, offset, limit):
            result = super().list_program_items(program, kind, offset, limit)
            if kind == "data_items" and offset == 20 and self.repeat:
                # New blocks first, then a block from the first page again.
                result["items"][-1] = {**result["items"][-1], "block": ".seg0"}
            return result

    async def run():
        meter = Repeat(60)
        async with Reader(meter, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            first = await reader.dispatch("defined_data", {"program_id": handle, "offset": 0, "limit": 20})
            assert first["status"] == "ok"
            rejected(await reader.dispatch("defined_data", {"program_id": handle, "offset": 20, "limit": 20}))
            # The rejected page moved 19 block cursors before it failed. They are back,
            # so the honest page that follows is accepted.
            meter.repeat = False
            honest = await reader.dispatch("defined_data", {"program_id": handle, "offset": 20, "limit": 20})
            assert honest["status"] == "ok", honest["error"]
    asyncio.run(run())


def test_splitter_checks_the_pieces_before_joining_them():
    class Shifted:
        def __init__(self):
            self.calls = []

        def project_url(self, repository):
            return repository

        async def call(self, tool, /, **kw):
            self.calls.append(kw["limit"])
            if kw["limit"] > 10:
                raise wire.ProtocolError("TRUNCATED_RESULT", value={})
            # The second piece repeats the first piece's rows.
            rows = [{"address": "1"}] * kw["limit"]
            return {"program": "p", "offset": kw["offset"], "limit": kw["limit"], "count": kw["limit"],
                    "total": 30, "functions": rows if kw["offset"] == 0 else rows[:-1]}

    async def run():
        client = rebatch.Smaller(Shifted())
        with pytest.raises(wire.ProtocolError, match="INCOMPLETE_PAGE"):
            await client.call("find_functions", program="p", offset=0, limit=20, sort_by="address")
        assert client.project_url("Weather") == "Weather"
    asyncio.run(run())
