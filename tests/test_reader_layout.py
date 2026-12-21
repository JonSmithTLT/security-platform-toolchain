"""Large, ordinary C structures through struct_layout, against a fake 7.1.0 bridge."""

import asyncio
from copy import deepcopy
from posixpath import basename

import pytest

from commands.ghidra_reader import definitions, responses
from commands.ghidra_reader.session import Reader
from test_reader_data import Meter
from test_reader_session import FIRST, open_saved, page, rejected


BLOCKS = 300
BLOCK = 60
SIZE = BLOCKS * BLOCK


def config_fields():
    """The members as the bridge sends them: offset, size, type and the name only when Ghidra has one."""
    fields = []
    for i in range(BLOCKS):
        base = i * BLOCK
        fields += [
            {"offset": base, "size": 4, "type": "int", "name": f"count_{i}"},
            # Bitfields: Ghidra gives each the bytes that hold it, so they share an offset or overlap.
            {"offset": base + 4, "size": 1, "type": "uint:3", "name": f"flag_a_{i}"},
            {"offset": base + 4, "size": 1, "type": "uint:5", "name": f"flag_b_{i}"},
            {"offset": base + 5, "size": 2, "type": "uint:12", "name": f"wide_a_{i}"},
            {"offset": base + 6, "size": 2, "type": "uint:12", "name": f"wide_b_{i}"},
            # Unnamed padding and two unnamed bitfields in one byte.
            {"offset": base + 8, "size": 4, "type": "undefined1[4]"},
            {"offset": base + 12, "size": 1, "type": "uint:2"},
            {"offset": base + 12, "size": 1, "type": "uint:6"},
            {"offset": base + 16, "size": 8, "type": "Inner", "name": f"inner_{i}"},
            {"offset": base + 24, "size": 32, "type": "Inner[4]", "name": f"inners_{i}"},
            {"offset": base + 56, "size": 4, "type": "Mode", "name": f"mode_{i}"},
        ]
    # A zero-size trailing array. Its real name matches the generated name of block 0's padding byte.
    fields.append({"offset": SIZE, "size": 0, "type": "char[0]", "name": "field_0xc"})
    return fields


def expected_rows():
    """The same members as the reader should name and group them, written out independently."""
    rows = []
    for i in range(BLOCKS):
        base = i * BLOCK
        small = {"offset": base + 4, "size": 1, "members": 2}
        wide = {"offset": base + 5, "size": 3, "members": 2}
        spare = {"offset": base + 12, "size": 1, "members": 2}
        pad = f"field_0x{base + 12:x}"
        rows += [
            ("count_" + str(i), base, None, False),
            (f"flag_a_{i}", base + 4, small, False), (f"flag_b_{i}", base + 4, small, False),
            (f"wide_a_{i}", base + 5, wide, False), (f"wide_b_{i}", base + 6, wide, False),
            (f"field_0x{base + 8:x}", base + 8, None, True),
            (pad + ("_1" if i == 0 else ""), base + 12, spare, True),
            (pad + ("_2" if i == 0 else "_1"), base + 12, spare, True),
            (f"inner_{i}", base + 16, None, False), (f"inners_{i}", base + 24, None, False),
            (f"mode_{i}", base + 56, None, False),
        ]
    rows.append(("field_0xc", SIZE, None, False))
    return rows


class Catalog(Meter):
    """A program whose type inventory holds a large configuration structure."""

    def __init__(self):
        super().__init__()
        self.layouts = []
        self.config = config_fields()
        inner = [{"offset": 0, "size": 4, "type": "int", "name": "a"},
                 {"offset": 4, "size": 4, "type": "int", "name": "b"}]
        self.structs = {"Config": (SIZE, self.config), "Inner": (8, inner)}
        types = [("Config", "struct", SIZE, "/cfg"), ("Inner", "struct", 8, "/cfg"), ("Mode", "union", 4, "/cfg"),
                 ("Inner *", "pointer", 8, "/cfg"), ("Inner[4]", "array", 32, "/cfg"), ("int", "primitive", 4, "/"),
                 ("uint", "primitive", 4, "/"), ("undefined1", "primitive", 1, "/"), ("char", "primitive", 1, "/"),
                 ("Twin", "struct", 4, "/a"), ("Twin", "struct", 4, "/b")]
        # Many unrelated names contain "int": a search of every kind would need 31 pages.
        types += [(f"Interval{i}", "typedef", 4, "/noise") for i in range(3000)]
        self.types = [{"name": n, "kind": k, "category": c, "size": s, "path": c.rstrip("/") + "/" + n}
                      for n, k, s, c in types]

    def find_data_types(self, program, pattern, kind, offset, limit):
        assert program in self.opened and limit == 100 and offset % limit == 0 and pattern
        assert kind in ("", "struct", "union")
        self.searches.append((pattern, kind, offset))
        needle = pattern.lower()
        found = sorted((t for t in self.types if (needle in t["name"].lower() or needle in t["path"].lower())
                        and kind in ("", t["kind"])), key=lambda t: t["path"])
        rows = deepcopy(found[offset:offset + limit])
        return dict(program=basename(program), data_types=rows, total=len(found), count=len(rows),
                    offset=offset, limit=limit)

    def get_struct_layout(self, program, struct_name):
        assert program in self.opened
        self.layouts.append(struct_name)
        size, fields = self.structs[struct_name]
        return dict(program=basename(program), name=struct_name, size=size, alignment=4,
                    fields=deepcopy(fields))


def request(handle, name="Config", **extra):
    return {"program_id": handle, "name": name, **extra}


async def walk(reader, handle, **extra):
    """Follow next_cursor from the first page to null. Return every field and every page."""
    fields, pages, cursor = [], [], None
    while True:
        arguments = request(handle, **extra) if cursor is None else request(handle, cursor=cursor, **extra)
        result = await reader.dispatch("struct_layout", arguments)
        assert result["status"] == "ok", result["error"]
        pages.append(result["page"])
        fields += result["records"][0]["fields"]
        cursor = result["page"]["next_cursor"]
        if cursor is None:
            return fields, pages


def test_large_config_structure_pages_fully_and_in_order():
    async def run():
        catalog = Catalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            fields, pages = await walk(reader, handle)
            total = len(catalog.config)
            assert total == 3301 and len(pages) == 13
            assert [p["offset"] for p in pages] == list(range(0, total, 256))
            assert all(p["total"] == total for p in pages) and sum(p["returned"] for p in pages) == total
            # Nothing is dropped or reordered, and every name is unique and stable.
            got = [(f["name"], f["offset"], f.get("view"), f.get("unnamed", False)) for f in fields]
            assert got == expected_rows()
            assert len({f["name"] for f in fields}) == total
            for field, raw in zip(fields, catalog.config, strict=True):
                assert (field["offset"], field["size"], field["type"]) == (raw["offset"], raw["size"], raw["type"])
                assert ("bit_offset" in field) == ("view" in field)
                assert field.get("bit_offset", None) is None and "nested" not in field
            # Each page repeats the full layout read. The type search pages too.
            assert catalog.layouts == ["Config"] * len(pages)
            again, _ = await walk(reader, handle)
            assert again == fields
            assert not reader.stopped
            assert (await reader.dispatch("functions", page(handle)))["status"] == "ok"
    asyncio.run(run())


def test_nested_members_give_their_size_and_the_call_that_opens_them():
    async def run():
        catalog = Catalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            fields, _ = await walk(reader, handle, nested=True)
            opener = {"tool": "struct_layout", "arguments": {"program_id": handle, "name": "Inner"}}
            inner = {"kind": "struct", "type_path": "/cfg/Inner", "children": 2, "next": opener}
            by_name = {f["name"]: f for f in fields}
            assert by_name["inner_7"]["nested"] == by_name["inners_7"]["nested"] == inner
            assert by_name["mode_7"]["nested"] == {
                "kind": "union", "type_path": "/cfg/Mode", "children": None,
                "next": {"tool": "struct_layout", "arguments": {"program_id": handle, "name": "Mode"}}}
            for name in ("count_7", "flag_a_7", f"field_0x{7 * BLOCK + 8:x}", "field_0xc"):
                assert "nested" not in by_name[name]
            # Each member type is looked up once per handle. Only structure and union
            # names get the search of every kind, so 13 pages cost few calls.
            assert catalog.layouts.count("Inner") == 1
            assert catalog.searches.count(("Inner", "", 0)) == 1
            assert [s for s in catalog.searches if s[0] == "int"] == [("int", "struct", 0), ("int", "union", 0)]
            assert len(catalog.searches) <= 15, catalog.searches
            # The ready-made call works as given.
            opened = await reader.dispatch(opener["tool"], opener["arguments"])
            assert opened["status"] == "ok" and opened["page"] is None
            assert [f["name"] for f in opened["records"][0]["fields"]] == ["a", "b"]
            union = await reader.dispatch("struct_layout", request(handle, "Mode"))
            assert union["records"][0]["type_kind"] == "union" and union["records"][0]["fields"] == []
            assert not reader.stopped
    asyncio.run(run())


def test_ambiguous_nested_type_is_marked_not_guessed():
    async def run():
        catalog = Catalog()
        catalog.structs["Config"] = (8, [{"offset": 0, "size": 4, "type": "Twin", "name": "twin"},
                                         {"offset": 4, "size": 4, "type": "Twin[1]", "name": "twins"}])
        catalog.types[0]["size"] = 8
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("struct_layout", request(handle, nested=True))
            twin = {"kind": "ambiguous", "type_path": None, "children": None, "next": None}
            assert [f["nested"] for f in result["records"][0]["fields"]] == [twin, twin]
            assert "Twin" not in catalog.layouts and not reader.stopped
            refused = await reader.dispatch("struct_layout", request(handle, "Twin"))
            assert refused["error"]["code"] == "AMBIGUOUS_TYPE" and not reader.stopped
    asyncio.run(run())


def test_nested_search_over_the_bound_is_marked_unknown(monkeypatch):
    monkeypatch.setattr(definitions, "TYPE_MATCHES", 100)

    async def run():
        catalog = Catalog()
        catalog.structs["Config"] = (8, [{"offset": 0, "size": 4, "type": "int", "name": "count"},
                                         {"offset": 4, "size": 4, "type": "Mode", "name": "mode"}])
        catalog.types[0]["size"] = 8
        # 150 structures contain "Mode", over the lowered bound.
        catalog.types += [{"name": f"Modem{i}", "kind": "struct", "category": "/m", "size": 4,
                           "path": f"/m/Modem{i}"} for i in range(150)]
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("struct_layout", request(handle, nested=True))
            count, mode = result["records"][0]["fields"]
            assert "nested" not in count
            assert mode["nested"] == {"kind": "unknown", "type_path": None, "children": None, "next": None}
            assert ("Mode", "struct", 100) not in catalog.searches and not reader.stopped
    asyncio.run(run())


def test_changed_layout_between_pages_gives_a_stale_cursor_and_keeps_the_session():
    async def run():
        catalog = Catalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            first = await reader.dispatch("struct_layout", request(handle))
            cursor = first["page"]["next_cursor"]
            catalog.config[300]["name"] = "renamed"
            stale = await reader.dispatch("struct_layout", request(handle, cursor=cursor))
            rejected(stale)
            assert stale["error"]["code"] == "CURSOR_STALE" and not reader.stopped
            # A cursor from another structure is also stale, and a cursor past the end is refused.
            other = await reader.dispatch("struct_layout", request(handle, "Inner", cursor=cursor))
            assert other["error"]["code"] == "CURSOR_STALE"
            fresh = await reader.dispatch("struct_layout", request(handle))
            past = "9999." + fresh["page"]["next_cursor"].partition(".")[2]
            assert (await reader.dispatch("struct_layout", request(handle, cursor=past)))["error"]["code"] \
                == "INVALID_ARGUMENT"
            fields, _ = await walk(reader, handle)
            assert fields[300]["name"] == "renamed" and not reader.stopped
    asyncio.run(run())


def test_a_page_and_its_rows_must_agree():
    async def run():
        catalog = Catalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            return await reader.dispatch("struct_layout", request(handle))
    result = asyncio.run(run())
    responses.validate_result("struct_layout", result)
    record = result["records"][0]["fields"]
    for change in (
        lambda r: r["page"].update(returned=255), lambda r: r["page"].update(next_cursor=None),
        lambda r: r["page"].update(total=256),
        lambda r: r["page"].update(next_cursor="300." + r["page"]["next_cursor"].partition(".")[2]),
        lambda r: r["records"][0]["fields"][2].pop("view"),
        lambda r: r["records"][0]["fields"][1].pop("bit_offset"),
        lambda r: r["records"][0]["fields"][5].update(name="padding"),
        lambda r: r["records"][0]["fields"][6].update(name=record[5]["name"]),
        lambda r: r["records"][0].update(alignment=None),
        lambda r: r["records"][0]["fields"].append(r["records"][0]["fields"][0]),
        lambda r: r.update(records=[]),
    ):
        bad = deepcopy(result)
        change(bad)
        with pytest.raises(ValueError):
            responses.validate_result("struct_layout", bad)
