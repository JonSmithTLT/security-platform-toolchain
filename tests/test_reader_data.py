"""Read data from a pinned program, never the ambient current program."""

import argparse
import asyncio
import hashlib
import json
from copy import deepcopy
from posixpath import basename
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from jsonschema import Draft7Validator

import answers as forms

from commands.ghidra_reader import answers, responses, routes, service, transport
from commands.ghidra_reader.config import ReaderError
from commands.ghidra_reader.session import Reader
from commands.ghidra_reader.research_routes import Reply
from test_reader_session import FIRST, SECOND, Station, open_saved, page, rejected, selector


def layout(handle, name="Reading"):
    return {"program_id": handle, "name": name}


class Meter(Station):
    def __init__(self, change=None):
        super().__init__()
        self.change = change
        self.lookups = []
        self.searches = []

    def free(self):
        return 2 ** 30

    async def read(self, route, /, program):
        assert route == "get_change_token" and program in self.opened
        return Reply({"token": "17:a1:3"}, [])

    def list_program_items(self, program, kind, offset, limit):
        if kind == "imports":
            return super().list_program_items(program, kind, offset, limit)
        assert kind == "data_items" and program in self.opened
        # Same address across blocks. A new data block can restart the address sequence.
        entries = [
            {"address": "1000", "block": ".data", "label": basename(program), "type": "Reading", "size": 4},
            {"address": "1000", "block": ".label", "label": "DAT_1000", "type": "byte", "size": 1},
            {"address": "1004", "block": ".data", "label": "summary", "type": "byte", "size": 1},
            {"address": "1008", "block": ".data", "label": "total", "type": "byte", "size": 1},
        ]
        rows = entries[offset:offset + limit]
        result = dict(program=basename(program), kind=kind, items=rows, count=len(rows),
                      total=len(entries), offset=offset, limit=limit)
        if self.change and offset:
            self.change(result)
        return result

    def find_data_types(self, program, pattern, kind, offset, limit):
        # The top-level lookup searches every kind.
        assert program in self.opened and kind == "" and limit == 100 and offset % limit == 0
        size = 4 if program == FIRST else 16
        category = "/types/" + basename(program)
        rows = [{"name": "Reading *", "kind": "pointer", "size": 8},
                {"name": "Reading", "kind": "struct", "size": size,
                 "category": category, "path": category + "/Reading"}]
        total = None
        if pattern == "Unknown":
            rows = []
        if pattern == "Duplicate":
            rows = [dict(name=pattern, kind="struct", size=size, category=p, path=p + "/" + pattern)
                    for p in ("/a", "/b")]
        if pattern == "Scalar":
            rows = [dict(name=pattern, kind="int", size=4)]
        if pattern == "Broad":
            # Over the bound: refused from the first page, with no further calls.
            assert offset == 0
            rows, total = [dict(name="Broad" + str(i)) for i in range(100)], 10001
        if pattern == "Paged":
            # The only exact match is on the third page of a substring search.
            rows = [dict(name="Paged" + str(i)) for i in range(230)]
            rows.append(dict(name=pattern, kind="union", size=8, category="/u", path="/u/" + pattern))
        if total is None:
            total = len(rows)
            rows = rows[offset:offset + limit]
        self.searches.append((pattern, offset))
        return dict(program=basename(program), data_types=rows, total=total,
                    count=len(rows), offset=offset, limit=limit)

    def get_struct_layout(self, program, struct_name):
        assert program in self.opened and struct_name == "Reading"
        self.lookups.append(program)
        width = 2 if program == FIRST else 8
        fields = [{"name": name, "offset": i * width, "type": "word" + str(width), "size": width}
                  for i, name in enumerate(["row", "column"] if program == FIRST else ["sum", "count"])]
        result = dict(program=basename(program), name=struct_name, size=2 * width, alignment=width, fields=fields)
        if self.change:
            self.change(result)
        return result


def test_only_the_mcp_server_can_use_the_additional_routes(monkeypatch):
    monkeypatch.setattr(transport.research_routes, "ROUTES", {})
    cli = argparse.ArgumentParser()
    service.arguments(cli.add_subparsers(dest="task"))
    for gone in ("--with-data", "--research"):
        with pytest.raises(SystemExit):
            cli.parse_args(["mcp", gone])

    async def run():
        assert len(routes.TOOLS) == 6
        for name in routes.DATA_TOOLS:
            Draft7Validator.check_schema(routes.input_schema(name))
            Draft7Validator.check_schema(responses.output_schema(name))
            with pytest.raises(ReaderError, match="UNKNOWN_TOOL"):
                await Reader(Meter(), "demo").dispatch(name, {})
        client = AsyncMock()
        tools = [SimpleNamespace(name=k, inputSchema={"properties": dict.fromkeys(v)})
                 for k, v in transport.ROUTES.items()]
        client.list_tools.return_value = SimpleNamespace(tools=tools, nextCursor=None)
        base = transport.Upstream(client, None)
        await base.discover()
        extra = transport.Upstream(client, None, research=True)
        with pytest.raises(ReaderError, match="BRIDGE_INCOMPATIBLE"):
            await extra.discover()
        tools.extend(SimpleNamespace(name=k, inputSchema={"properties": dict.fromkeys(v)})
                     for k, v in transport.DATA_ROUTES.items())
        await extra.discover()
        with pytest.raises(ReaderError, match="BRIDGE_INCOMPATIBLE"):
            await base.call("get_struct_layout", program=FIRST, struct_name="Reading")
        client.call_tool.assert_not_awaited()
    asyncio.run(run())


def test_handles_keep_layout_and_data_distinct_across_calls_and_close():
    async def run():
        meter = Meter()
        async with Reader(meter, "example", research=True) as reader:
            a, b = await open_saved(reader, FIRST), await open_saved(reader, SECOND)
            assert routes.TOOLS.keys() | routes.DATA_TOOLS.keys() < reader.tools.keys()
            for handle, path, size, first in ((a, FIRST, 4, "row"), (b, SECOND, 16, "sum"), (a, FIRST, 4, "row")):
                info = await reader.dispatch("struct_layout", layout(handle))
                data = await reader.dispatch("defined_data", page(handle))
                assert info["source"] == data["source"] == {"server": "example", **selector(path)}
                record, = info["records"]
                assert record["fields"][0]["name"] == first and record["fields"][1]["offset"] == size // 2
                assert record["size"] == size and record["type_path"] == "/types/" + basename(path) + "/Reading"
                assert data["records"][0]["label"] == basename(path)
                assert data["page"] == dict(offset=0, limit=2, returned=2, total=4, next_offset=2)
                assert [row["block"] for row in data["records"]] == [".data", ".label"]
            assert meter.lookups == [FIRST, SECOND, FIRST]
            last = await reader.dispatch("defined_data", page(a, data["page"]["next_offset"]))
            assert len(last["records"]) == 2 and last["page"]["next_offset"] is None
            empty = await reader.dispatch("defined_data", page(b, 4))
            assert empty["status"] == "empty" and empty["page"]["returned"] == 0
            await reader.dispatch("close_program", {"program_id": a})
            assert a not in reader.data_boundary
            rejected(await reader.dispatch("defined_data", page(a)))
            assert (await reader.dispatch("functions", page(b)))["status"] == "ok"
    asyncio.run(run())


def test_refuse_ambiguous_or_missing_names_before_requesting_layout():
    async def run():
        meter = Meter()
        async with Reader(meter, "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            for name, code in (("Duplicate", "AMBIGUOUS_TYPE"), ("Scalar", "UNSUPPORTED_TYPE"),
                               ("Broad", "TYPE_MATCH_LIMIT"), ("a/b", "INVALID_ARGUMENTS"),
                               ("Reading\n", "INVALID_ARGUMENTS"), (".*", "INVALID_ARGUMENTS")):
                result = await reader.dispatch("struct_layout", layout(handle, name))
                rejected(result)
                # Every refusal says the session goes on, so a caller never reopens for nothing.
                assert result["error"] == {"code": code, "session": "open"}
            result = await reader.dispatch("struct_layout", layout(handle, "Unknown"))
            assert result["status"] == "empty" and result["source"]["revision"] == 4 and not meter.lookups
            assert ("Broad", 100) not in meter.searches
            assert (await reader.dispatch("functions", page(handle)))["status"] == "ok"
            assert not reader.stopped
    asyncio.run(run())


def test_page_the_type_search_instead_of_refusing_past_100_matches():
    async def run():
        meter = Meter()
        async with Reader(meter, "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("struct_layout", layout(handle, "Paged"))
            assert result["status"] == "ok" and result["page"] is None
            assert [s for s in meter.searches if s[0] == "Paged"] == [("Paged", 0), ("Paged", 100), ("Paged", 200)]
            # The completed search is kept for this handle.
            again = await reader.dispatch("struct_layout", layout(handle, "Paged"))
            assert again == result and len(meter.searches) == 3
            # Unions are reported, with what the bridge cannot give marked unknown.
            assert result["records"] == [{
                "name": "Paged", "size": 8, "alignment": None, "fields": [], "type_path": "/u/Paged",
                "type_kind": "union", "unknown": [{"fact": "members", "reason": "not_reported_by_bridge"},
                                                  {"fact": "alignment", "reason": "not_read"}],
                # The member count is unknown, so the record never claims to be whole.
                "field_total": None, "fields_complete": False}]
            assert not meter.lookups and not reader.stopped
    asyncio.run(run())


def test_small_structure_reply_adds_only_the_field_total():
    async def run():
        async with Reader(Meter(), "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("struct_layout", layout(handle))
        # The bytes as the MCP adapter writes them. Only the last two record keys are new.
        assert json.dumps(result, allow_nan=False, separators=(",", ":")) == (
            '{"schema":"spt.tool-result/2","tool":"struct_layout","kind":"structure","status":"ok",'
            '"source":{"server":"example","repository":"Weather","program_path":"/v2/compass","revision":4},'
            '"records":[{"name":"Reading","size":4,"alignment":2,"fields":['
            '{"name":"row","offset":0,"type":"word2","size":2},'
            '{"name":"column","offset":2,"type":"word2","size":2}],'
            '"type_path":"/types/compass/Reading","field_total":2,"fields_complete":true}],'
            '"page":null,"error":null}')
        # A client holding the earlier record schema rejects the new keys, and accepts the rest.
        record = result["records"][0]
        field = {"type": "object", "additionalProperties": False, "required": ["name", "offset", "type", "size"],
                 "properties": {"name": {"type": "string"}, "offset": {"type": "integer", "minimum": 0},
                                "type": {"type": "string"}, "size": {"type": "integer", "minimum": 1}}}
        earlier = {"type": "object", "additionalProperties": False,
                   "required": ["name", "type_path", "size", "alignment", "fields"],
                   "properties": {"name": {"type": "string"}, "type_path": {"type": "string"},
                                  "size": {"type": "integer", "minimum": 1},
                                  "alignment": {"type": "integer", "minimum": 1},
                                  "fields": {"type": "array", "items": field, "minItems": 1, "maxItems": 256}}}
        assert not Draft7Validator(earlier).is_valid(record)
        earlier_keys = {key: value for key, value in record.items() if key not in responses.LAYOUT_KEYS}
        Draft7Validator(earlier).validate(earlier_keys)
        assert routes.input_schema("struct_layout")["required"] == ["program_id", "name"]
    asyncio.run(run())


def test_an_empty_structure_is_whole_with_no_fields():
    async def run():
        async with Reader(Meter(lambda r: r["fields"].clear()), "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            return await reader.dispatch("struct_layout", layout(handle))
    record, = asyncio.run(run())["records"]
    assert (record["fields"], record["field_total"], record["fields_complete"]) == ([], 0, True)


@pytest.mark.parametrize("arguments", [
    {"cursor": "0.0123456789abcdef0"}, {"cursor": "a.0123456789abcdef"}, {"cursor": 5}, {"nested": 1},
    {"nested": "true"}, {"depth": 2},
])
def test_refuse_malformed_paging_arguments(arguments):
    async def run():
        async with Reader(Meter(), "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("struct_layout", {**layout(handle), **arguments})
            rejected(result)
            assert result["error"]["code"] == "INVALID_ARGUMENTS" and not reader.stopped
    asyncio.run(run())


@pytest.mark.parametrize("change", [
    lambda r: r["fields"][1].update(offset=1), lambda r: r["fields"][1].update(offset=0),
    lambda r: r["fields"][1].update(size=0), lambda r: r["fields"][0].pop("name"),
    lambda r: r["fields"][0].update(name=None), lambda r: r["fields"][0].update(name=""),
    lambda r: r["fields"].clear(), lambda r: r["fields"][0].update(name="field 1"),
])
def test_accept_ordinary_c_shapes_and_keep_the_session(change):
    async def run():
        async with Reader(Meter(change), "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("struct_layout", layout(handle))
            assert result["status"] == "ok" and not reader.stopped
            assert (await reader.dispatch("functions", page(handle)))["status"] == "ok"
    asyncio.run(run())


@pytest.mark.parametrize("change", [
    lambda r: r.update(program="other"), lambda r: r.update(kind="imports"),
    lambda r: r.update(offset=0), lambda r: r.update(limit=3), lambda r: r.update(count=1),
    lambda r: r.update(total=5), lambda r: r["items"][0].update(address="001000"),
    lambda r: r["items"][0].update(size=True), lambda r: r["items"][0].pop("block"),
    lambda r: r["items"][0].update(address="no"), lambda r: r["items"][0].update(label=""),
])
def test_malformed_repeated_or_drifting_page_returns_no_rows(change):
    async def run():
        meter = Meter(change)
        async with Reader(meter, "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            first = await reader.dispatch("defined_data", page(handle))
            assert first["status"] == "ok"
            next_page = await reader.dispatch("defined_data", page(handle, 2))
            rejected(next_page)
            # A reply naming another program ends the session. Other bad pages
            # keep it, because the program still matches its saved revision.
            ended = next_page["error"]["code"] == "PROGRAM_MISMATCH"
            assert reader.stopped is ended and next_page["error"]["session"] == ("ended" if ended else "open")
            if not ended:
                assert next_page["error"] == {"code": "INCONSISTENT_RESULT", "reason": "validation_failed",
                                              "session": "open"}
                meter.change = None
                retry = await reader.dispatch("defined_data", page(handle, 2))
                assert retry["status"] == "ok" and retry["page"]["next_offset"] is None
    asyncio.run(run())


def test_a_very_long_name_is_shortened_and_takes_no_other_row_with_it():
    label, kind = "std::map<" + "std::pair<int," * 100, "Holder<" + "x" * 1018   # 1,409 and 1,025 characters
    blocks = ["b" * 1100 + end for end in "12"]

    def change(result):
        first, second = result["items"]
        first.update(label=label, type=kind, block=blocks[0])
        second.update(address="0ff0", label="l" * 1024, block=blocks[1])   # 1,024 still fit

    async def run():
        async with Reader(Meter(change), "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("defined_data", page(handle, 2))
            assert result["status"] == "ok", result
            full = {"label": label, "type": kind, "block": blocks[0]}
            first, second = result["records"]
            assert {key: first[key] for key in full} == {key: text[:1024] for key, text in full.items()}
            assert first["shortened"] == {key: {"length": len(text), "sha256": hashlib.sha256(text.encode()).hexdigest()}
                                          for key, text in full.items()}
            # Blocks that begin alike stay two blocks, so the second address may be lower.
            assert second["label"] == "l" * 1024 and second["block"] == first["block"] and list(second["shortened"]) == ["block"]
            told = forms.check(answers.told("defined_data", page(handle, 2), result))
            assert told["status"] == "partial" and told["data"]["rows"] == [first, second]
            gap, = told["gaps"]
            assert (gap["code"], gap["count"], gap["at"]) == ("TEXT_SHORTENED", 2, [first["address"], "0ff0"])
            # A page without such a name says nothing of it.
            plain = await reader.dispatch("defined_data", page(handle))
            assert answers.told("defined_data", page(handle), plain)["gaps"] == []
            assert not any("shortened" in row for row in plain["records"])
    asyncio.run(run())


def test_a_field_with_a_very_long_type_is_shortened():
    kind = "Holder<" + "x" * 2000

    def change(result):
        result["fields"][0].update(type="word2 *")   # nested looks up no pointer
        result["fields"][1].update(type=kind)

    async def run():
        nonlocal kind
        async with Reader(Meter(change), "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            for more in ({}, {"nested": True}):
                result = await reader.dispatch("struct_layout", layout(handle) | more)
                row, column = result["records"][0]["fields"]
                assert "shortened" not in row and column["type"] == kind[:1024]
                assert column["shortened"] == {"type": {"length": 2007, "sha256": hashlib.sha256(kind.encode()).hexdigest()}}
                gap, = forms.check(answers.told("struct_layout", layout(handle), result))["gaps"]
                assert (gap["code"], gap["at"]) == ("TEXT_SHORTENED", ["column"])
            # A bitfield keeps its width, which is at the end of the whole type.
            kind = "Holder<" + "x" * 2000 + ":3"
            result = await reader.dispatch("struct_layout", layout(handle))
            column = result["records"][0]["fields"][1]
            assert (column["type"], column["bit_size"], column["shortened"]["type"]["length"]) == (kind[:1024], 3, 2009)
    asyncio.run(run())


@pytest.mark.parametrize("change", [
    lambda r: r.update(program="other"), lambda r: r.update(name="Unexpected"), lambda r: r.update(size=8),
    lambda r: r["fields"][1].update(name="row"), lambda r: r["fields"][1].update(offset=3),
    lambda r: r["fields"][1].update(type=None), lambda r: r["fields"][0].update(offset=0.0),
    lambda r: r["fields"][0].update(bits=2), lambda r: r["fields"][1].update(size=-1),
    lambda r: r["fields"].reverse(), lambda r: r["fields"][0].update(name=3),
    lambda r: r["fields"][0].update(type="a\nb"), lambda r: r.update(fields={}),
])
def test_never_emit_a_misleading_layout(change):
    async def run():
        async with Reader(Meter(change), "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            rejected(await reader.dispatch("struct_layout", layout(handle)))
    asyncio.run(run())


def test_changed_revision_and_bad_page_receipt():
    async def run():
        meter = Meter()
        async with Reader(meter, "example", research=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("defined_data", page(handle))
            for key, value in (("returned", 1), ("next_offset", 0)):
                bad = deepcopy(result)
                bad["page"][key] = value
                with pytest.raises(ValueError):
                    responses.validate_result("defined_data", bad)
            meter.fault = "newer"
            rejected(await reader.dispatch("struct_layout", layout(handle)))
            assert reader.stopped
            meter.fault = None
    asyncio.run(run())
