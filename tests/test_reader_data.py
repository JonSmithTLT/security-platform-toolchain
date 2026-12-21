"""Read data from a pinned program, never the ambient current program."""

import argparse
import asyncio
from copy import deepcopy
from posixpath import basename
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from jsonschema import Draft7Validator

from commands.ghidra_reader import responses, routes, service, transport
from commands.ghidra_reader.config import ReaderError
from commands.ghidra_reader.session import Reader
from test_reader_session import FIRST, SECOND, Station, open_saved, page, rejected, selector


def layout(handle, name="Reading"):
    return {"program_id": handle, "name": name}


class Meter(Station):
    def __init__(self, change=None):
        super().__init__()
        self.change = change
        self.lookups = []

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

    def find_data_types(self, program, pattern, offset, limit):
        assert program in self.opened and offset == 0 and limit == 100
        size = 4 if program == FIRST else 16
        category = "/types/" + basename(program)
        rows = [{"name": "Reading *", "kind": "pointer", "size": 8},
                {"name": "Reading", "kind": "struct", "size": size,
                 "category": category, "path": category + "/Reading"}]
        if pattern == "Unknown":
            rows = []
        if pattern == "Duplicate":
            rows = [dict(name=pattern, kind="struct", size=size, category=p, path=p + "/" + pattern)
                    for p in ("/a", "/b")]
        if pattern == "Scalar":
            rows = [dict(name=pattern, kind="int", size=4)]
        if pattern == "Broad":
            rows = [dict(name="Broad" + str(i)) for i in range(100)]
        return dict(program=basename(program), data_types=rows, total=101 if pattern == "Broad" else len(rows),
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


def test_only_enable_additional_routes_on_request():
    cli = argparse.ArgumentParser()
    service.arguments(cli.add_subparsers(dest="task"))
    assert not cli.parse_args(["mcp"]).with_data
    assert cli.parse_args(["mcp", "--with-data"]).with_data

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
        extra = transport.Upstream(client, None, with_data=True)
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
        async with Reader(meter, "example", with_data=True) as reader:
            a, b = await open_saved(reader, FIRST), await open_saved(reader, SECOND)
            assert len(reader.tools) == 8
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
        async with Reader(meter, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            for name, code in (("Duplicate", "AMBIGUOUS_TYPE"), ("Scalar", "UNSUPPORTED_TYPE"),
                               ("Broad", "TYPE_MATCH_LIMIT"), ("a/b", "INVALID_ARGUMENT"),
                               ("Reading\n", "INVALID_ARGUMENT"), (".*", "INVALID_ARGUMENT")):
                result = await reader.dispatch("struct_layout", layout(handle, name))
                rejected(result)
                # Every refusal says the session goes on, so a caller never reopens for nothing.
                assert result["error"] == {"code": code, "session": "open"}
            result = await reader.dispatch("struct_layout", layout(handle, "Unknown"))
            assert result["status"] == "empty" and result["source"]["revision"] == 4 and not meter.lookups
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
        async with Reader(meter, "example", with_data=True) as reader:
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


@pytest.mark.parametrize("change", [
    lambda r: r.update(program="other"), lambda r: r.update(name="Unexpected"), lambda r: r.update(size=8),
    lambda r: r["fields"][1].update(name="row"), lambda r: r["fields"][1].update(offset=1),
    lambda r: r["fields"][1].update(offset=3), lambda r: r["fields"][1].update(type=None),
    lambda r: r["fields"][1].update(size=0), lambda r: r["fields"][0].update(offset=0.0),
    lambda r: r["fields"][0].update(bits=2),
])
def test_never_emit_a_misleading_layout(change):
    async def run():
        async with Reader(Meter(change), "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            rejected(await reader.dispatch("struct_layout", layout(handle)))
    asyncio.run(run())


def test_changed_revision_and_bad_page_receipt():
    async def run():
        meter = Meter()
        async with Reader(meter, "example", with_data=True) as reader:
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
