"""Large, ordinary C structures through struct_layout, against a fake 7.1.0 bridge."""

import asyncio
from copy import deepcopy
from posixpath import basename

import pytest

from commands.ghidra_reader import definitions, responses, wire
from commands.ghidra_reader.session import Reader
from test_reader_data import Meter
from test_reader_errors import CANARY, Wired, raises, reply, text
from test_reader_session import FIRST, SECOND, open_saved, page, rejected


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

    page_sizes = (100,)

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
        assert program in self.opened and limit in self.page_sizes and offset % limit == 0 and pattern
        assert kind in ("", "struct", "union", "typedef")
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


async def walk(reader, handle, marks=None, **extra):
    """Follow next_cursor from the first page to null. Return every field and every page.

    Each record's field_total and fields_complete are added to marks when it is given.
    """
    fields, pages, cursor = [], [], None
    while True:
        arguments = request(handle, **extra) if cursor is None else request(handle, cursor=cursor, **extra)
        result = await reader.dispatch("struct_layout", arguments)
        assert result["status"] == "ok", result["error"]
        pages.append(result["page"])
        record = result["records"][0]
        fields += record["fields"]
        if marks is not None:
            marks.append((record["field_total"], record["fields_complete"]))
        cursor = result["page"]["next_cursor"]
        if cursor is None:
            return fields, pages


def test_large_config_structure_pages_fully_and_in_order():
    async def run():
        catalog = Catalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            marks = []
            fields, pages = await walk(reader, handle, marks)
            total = len(catalog.config)
            assert total == 3301 and len(pages) == 13
            assert [p["offset"] for p in pages] == list(range(0, total, 256))
            assert all(p["total"] == total for p in pages) and sum(p["returned"] for p in pages) == total
            # Every record gives the whole count and says it is not the whole layout,
            # the last page included: it holds 229 of the 3,301 fields.
            assert marks == [(3301, False)] * 13 and pages[-1]["returned"] == 229
            # Nothing is dropped or reordered, and every name is unique and stable.
            got = [(f["name"], f["offset"], f.get("view"), f.get("unnamed", False)) for f in fields]
            assert got == expected_rows()
            assert len({f["name"] for f in fields}) == total
            for field, raw in zip(fields, catalog.config, strict=True):
                assert (field["offset"], field["size"], field["type"]) == (raw["offset"], raw["size"], raw["type"])
                assert ("bit_offset" in field) == ("view" in field)
                assert field.get("bit_offset", None) is None and "nested" not in field
                # The width comes from Ghidra's bitfield label, such as uint:3.
                label = field["type"]
                assert field.get("bit_size") == (int(label.partition(":")[2]) if ":" in label else None)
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
            # names get the search of every kind. Other names also get a typedef
            # search, and 3,000 typedef names contain "int".
            assert catalog.layouts.count("Inner") == 1
            assert catalog.searches.count(("Inner", "", 0)) == 1
            assert [s for s in catalog.searches if s[0] == "int"] == [
                ("int", "struct", 0), ("int", "union", 0)] + [("int", "typedef", o) for o in range(0, 3000, 100)]
            # Config once, int 32, then three each for undefined1, Inner, Mode and char.
            # Bitfield labels such as uint:3 are never looked up.
            assert len(catalog.searches) == 45, catalog.searches
            # The ready-made call works as given.
            opened = await reader.dispatch(opener["tool"], opener["arguments"])
            assert opened["status"] == "ok" and opened["page"] is None
            assert [f["name"] for f in opened["records"][0]["fields"]] == ["a", "b"]
            assert (opened["records"][0]["field_total"], opened["records"][0]["fields_complete"]) == (2, True)
            union = await reader.dispatch("struct_layout", request(handle, "Mode"))
            assert union["records"][0]["type_kind"] == "union" and union["records"][0]["fields"] == []
            assert (union["records"][0]["field_total"], union["records"][0]["fields_complete"]) == (None, False)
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
            assert mode["nested"] == {"kind": "unknown", "type_path": None, "children": None,
                                      "reason": "match_limit", "next": None}
            assert ("Mode", "struct", 100) not in catalog.searches and not reader.stopped
            # 3,000 typedef names contain "int": the typedef search is over the bound,
            # so the int member stays unmarked, and no page past the first was read.
            assert ("int", "typedef", 100) not in catalog.searches
    asyncio.run(run())


def distinct_types(count):
    """A structure whose members each have a different structure type, as in the review probe."""
    catalog = Catalog()
    names = [f"Part{i:03d}" for i in range(count)]
    catalog.structs["Config"] = (4 * count, [{"offset": 4 * i, "size": 4, "type": n, "name": f"part_{i}"}
                                             for i, n in enumerate(names)])
    catalog.types[0]["size"] = 4 * count
    for n in names:
        catalog.structs[n] = (4, [{"offset": 0, "size": 4, "type": "int", "name": "value"}])
        catalog.types.append({"name": n, "kind": "struct", "category": "/p", "size": 4, "path": "/p/" + n})
    return catalog


def test_nested_lookups_have_a_budget_per_reply():
    async def run():
        catalog = distinct_types(256)
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            calls, replies = [], []
            while True:
                before = len(catalog.searches) + len(catalog.layouts)
                result = await reader.dispatch("struct_layout", request(handle, nested=True))
                calls.append(len(catalog.searches) + len(catalog.layouts) - before)
                assert result["status"] == "ok" and not reader.stopped
                replies.append([f["nested"] for f in result["records"][0]["fields"]])
                if all(n["kind"] == "struct" for n in replies[-1]):
                    break
                assert len(replies) < 20
            # Each part costs 4 calls, so 16 parts fit in a budget of 64. The rest
            # are marked and resolved by repeating the call.
            assert definitions.NESTED_CALLS == 64 and len(replies) == 16
            assert max(calls) <= definitions.NESTED_CALLS + 2, calls
            first = replies[0]
            assert [n["kind"] for n in first] == ["struct"] * 16 + ["unknown"] * 240
            assert first[16] == {"kind": "unknown", "type_path": None, "children": None,
                                 "reason": "lookup_budget", "next": None}
            assert [n["kind"] for n in replies[1]] == ["struct"] * 32 + ["unknown"] * 224
            assert replies[-1][255] == {"kind": "struct", "type_path": "/p/Part255", "children": 1,
                                        "next": {"tool": "struct_layout",
                                                 "arguments": {"program_id": handle, "name": "Part255"}}}
            # Nothing is looked up twice.
            assert sorted(catalog.layouts) == sorted(["Config"] * 16 + [f"Part{i:03d}" for i in range(256)])
    asyncio.run(run())


def test_typedef_members_are_marked_and_built_in_names_are_not():
    async def run():
        catalog = Catalog()
        catalog.structs["Config"] = (8, [{"offset": 0, "size": 4, "type": "int", "name": "count"},
                                         {"offset": 4, "size": 4, "type": "conf_t", "name": "conf"}])
        catalog.types[0]["size"] = 8
        # A structure whose name differs from a built-in type only in case.
        catalog.types += [{"name": "INT", "kind": "struct", "category": "/x", "size": 4, "path": "/x/INT"},
                          {"name": "conf_t", "kind": "typedef", "category": "/cfg", "size": 4,
                           "path": "/cfg/conf_t"}]
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("struct_layout", request(handle, nested=True))
            count, conf = result["records"][0]["fields"]
            assert "nested" not in count
            assert conf["nested"] == {"kind": "typedef", "type_path": "/cfg/conf_t", "children": None,
                                      "reason": "target_not_reported", "next": None}
            assert ("int", "", 0) not in catalog.searches and "INT" not in catalog.layouts
    asyncio.run(run())


@pytest.mark.parametrize("fault, kept", [
    (lambda: wire.ProtocolError("UPSTREAM_ERROR"), True), (lambda: wire.ProtocolError("TOOL_ERROR"), True),
    (lambda: KeyError("fields"), True),
    (lambda: wire.ProtocolError("UPSTREAM_ERROR", reason="provider_timeout"), False),
    (lambda: TimeoutError(), False),
])
def test_a_failed_nested_lookup_marks_the_member(fault, kept):
    async def run():
        catalog = Catalog()
        catalog.structs["Config"] = (8, [{"offset": 0, "size": 8, "type": "Inner", "name": "inner"}])
        catalog.types[0]["size"] = 8
        read = catalog.get_struct_layout

        def failing(program, struct_name):
            if struct_name == "Inner":
                raise fault()
            return read(program, struct_name)
        catalog.get_struct_layout = failing
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            plain = await reader.dispatch("struct_layout", request(handle))
            assert plain["status"] == "ok"
            result = await reader.dispatch("struct_layout", request(handle, nested=True))
            if not kept:
                # A timeout may leave the provider busy: the session still ends.
                rejected(result)
                assert reader.stopped
                return
            assert result["records"][0]["fields"][0]["nested"] == {
                "kind": "unknown", "type_path": None, "children": None, "reason": "lookup_failed", "next": None}
            again = await reader.dispatch("struct_layout", request(handle, nested=True))
            assert again == result and catalog.layouts.count("Config") == 3 and not reader.stopped
    asyncio.run(run())


def test_a_view_cut_by_a_page_keeps_the_session():
    async def run():
        catalog = Catalog()
        fields = [{"offset": 4 * i, "size": 4, "type": "int", "name": f"v{i}"} for i in range(255)]
        # The wider member ends the first page. The narrower one opens the second.
        fields += [{"offset": 1020, "size": 4, "type": "uint:20", "name": "wide"},
                   {"offset": 1020, "size": 1, "type": "uint:3", "name": "tail"}]
        catalog.structs["Config"] = (1024, fields)
        catalog.types[0]["size"] = 1024
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            got, pages = await walk(reader, handle)
            view = {"offset": 1020, "size": 4, "members": 2}
            assert [p["returned"] for p in pages] == [256, 1]
            assert [(f["name"], f["view"], f["bit_size"]) for f in got[255:]] == [("wide", view, 20),
                                                                                ("tail", view, 3)]
            assert not reader.stopped
    asyncio.run(run())


def test_bit_widths_come_from_the_type_label():
    async def run():
        catalog = Catalog()
        catalog.structs["Config"] = (8, [
            {"offset": 0, "size": 1, "type": "uint:4", "name": "lone"},
            {"offset": 1, "size": 1, "type": "char:12", "name": "clipped"},
            {"offset": 2, "size": 2, "type": "ushort:9", "name": "low"},
            {"offset": 2, "size": 2, "type": "word", "name": "whole"},
            {"offset": 4, "size": 0, "type": "int:0", "name": "stop"},
            {"offset": 4, "size": 4, "type": "std::size", "name": "named"},
        ])
        catalog.types[0]["size"] = 8
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            result = await reader.dispatch("struct_layout", request(handle))
            assert not reader.stopped
            got = {f["name"]: (f.get("view"), f.get("bit_offset", "absent"), f.get("bit_size", "absent"))
                   for f in result["records"][0]["fields"]}
            view = {"offset": 2, "size": 2, "members": 2}
            stop = {"offset": 4, "size": 4, "members": 2}
            assert got == {"lone": (None, None, 4), "clipped": (None, "absent", "absent"),
                           "low": (view, None, 9), "whole": (view, None, None),
                           "stop": (stop, None, 0), "named": (stop, None, None)}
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
            assert stale["error"] == {"code": "CURSOR_STALE", "session": "open"} and not reader.stopped
            # A cursor from another structure is also stale, and a cursor past the end is refused.
            other = await reader.dispatch("struct_layout", request(handle, "Inner", cursor=cursor))
            assert other["error"] == {"code": "CURSOR_STALE", "session": "open"}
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
        # The width must match the label, a group must have its member count, and
        # an ordinary member has no bit keys.
        lambda r: r["records"][0]["fields"][1].update(bit_size=4),
        lambda r: [f["view"].update(members=3) for f in r["records"][0]["fields"][1:3]],
        lambda r: r["records"][0]["fields"][0].update(bit_offset=None, bit_size=None),
        lambda r: r["records"][0]["fields"][0].update(nested={"kind": "unknown", "type_path": None,
                                                              "children": None, "next": None}),
        lambda r: r["records"][0]["fields"][0].update(nested={"kind": "struct", "type_path": "/cfg/Inner",
                                                              "children": 2, "next": None}),
    ):
        bad = deepcopy(result)
        change(bad)
        with pytest.raises(ValueError):
            responses.validate_result("struct_layout", bad)


def test_the_record_says_whether_it_holds_the_whole_layout():
    async def run():
        catalog = Catalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            first = await reader.dispatch("struct_layout", request(handle))
            stamp = first["page"]["next_cursor"].partition(".")[2]
            last = await reader.dispatch("struct_layout", request(handle, cursor=f"3072.{stamp}"))
            inner = await reader.dispatch("struct_layout", request(handle, "Inner"))
            union = await reader.dispatch("struct_layout", request(handle, "Mode"))
            assert not reader.stopped
            return first, last, inner, union
    first, last, inner, union = asyncio.run(run())
    assert last["page"]["next_cursor"] is None and last["page"]["returned"] == 229
    marks = [(r["records"][0]["field_total"], r["records"][0]["fields_complete"]) for r in (first, last, inner, union)]
    assert marks == [(3301, False), (3301, False), (2, True), (None, False)]

    def record(r):
        return r["records"][0]

    # Each forgery keeps a valid schema and consistent page boundaries, so only the new check refuses it.
    counts, schema = "inconsistent field total", "invalid reader result"
    for result, change, message in (
        (first, lambda r: record(r).update(fields_complete=True), counts),
        (first, lambda r: record(r).update(field_total=3300), counts),
        (first, lambda r: record(r).update(field_total=256), counts),
        (first, lambda r: record(r).update(field_total=None), counts),
        (last, lambda r: record(r).update(fields_complete=True), counts),
        (last, lambda r: record(r).update(field_total=229), counts),
        (inner, lambda r: record(r).update(field_total=3), counts),
        (inner, lambda r: record(r).update(field_total=None), counts),
        (inner, lambda r: record(r).update(fields_complete=False), counts),
        (union, lambda r: record(r).update(field_total=0), counts),
        (union, lambda r: record(r).update(fields_complete=True), counts),
        (union, lambda r: r.update(page={"offset": 0, "returned": 0, "total": 0, "next_cursor": None}), counts),
        # The schema refuses a record without the keys, or with the wrong types.
        (inner, lambda r: record(r).pop("field_total"), schema),
        (inner, lambda r: record(r).pop("fields_complete"), schema),
        (inner, lambda r: record(r).update(field_total=True), schema),
        (inner, lambda r: record(r).update(fields_complete=1), schema),
    ):
        responses.validate_result("struct_layout", result)
        bad = deepcopy(result)
        change(bad)
        with pytest.raises(ValueError, match=message):
            responses.validate_result("struct_layout", bad)


class WiredCatalog(Catalog):
    """A small Config with one Inner member. Each reply goes through the real decoder, and a fault can change it."""

    page_sizes = (100, 20)
    call = Wired.call

    def __init__(self):
        super().__init__()
        self.faults, self.calls = {}, []
        self.structs["Config"] = (8, [{"offset": 0, "size": 8, "type": "Inner", "name": "inner"}])
        self.types[0]["size"] = 8


# What the bridge can do to one reply: the change, the public code, the reason and whether the session goes on.
REPLIES = {
    "tool error": (lambda kw, r: reply(None, error=True), "UPSTREAM_FAILED", "mcp_tool_error", "open"),
    "error": (lambda kw, r: {**r, "error": CANARY}, "UPSTREAM_FAILED", "provider_error", "open"),
    "cut status": (lambda kw, r: {**r, "status": "partial"}, "UPSTREAM_FAILED", "upstream_truncated", "open"),
    "cut flag": (lambda kw, r: {**r, "truncated": True}, "INCONSISTENT_RESULT", "upstream_truncated", "open"),
    "bad json": (lambda kw, r: text("{" + CANARY), "INCONSISTENT_RESULT", "invalid_json", "open"),
    "too large": (raises(wire.ProtocolError("RESPONSE_TOO_LARGE")), "INCONSISTENT_RESULT", "response_too_large",
                  "open"),
    "wrong size": (lambda kw, r: {**r, "size": 5}, "INCONSISTENT_RESULT", "validation_failed", "open"),
    "missing key": (lambda kw, r: {k: v for k, v in r.items() if k != "fields"}, "INCONSISTENT_RESULT",
                    "validation_failed", "open"),
    "other program": (lambda kw, r: {**r, "program": "other"}, "PROGRAM_MISMATCH", None, "ended"),
    "timeout status": (lambda kw, r: {**r, "status": "timeout"}, "UPSTREAM_FAILED", "provider_timeout", "ended"),
    "timeout": (raises(TimeoutError(CANARY)), "TIMEOUT", "timeout_exception", "ended"),
    "lost connection": (raises(ConnectionResetError(CANARY)), "UPSTREAM_FAILED", "connection_reset", "ended"),
}


def error(code, reason, session):
    return {"code": code, **({"reason": reason} if reason else {}), "session": session}


@pytest.mark.parametrize("name", sorted(REPLIES))
def test_a_layout_error_says_why_and_whether_the_session_ended(name):
    fault, code, reason, session = REPLIES[name]

    async def run():
        catalog = WiredCatalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            catalog.faults["get_struct_layout"] = fault
            result = await reader.dispatch("struct_layout", request(handle))
            rejected(result)
            assert result["error"] == error(code, reason, session) and CANARY not in str(result)
            assert reader.stopped is (session == "ended")
            catalog.faults.clear()
            after = await reader.dispatch("struct_layout", request(handle))
            assert after["status"] == "ok" if session == "open" else after["error"]["code"] == "SESSION_ENDED"
    asyncio.run(run())


@pytest.mark.parametrize("name", sorted(REPLIES))
def test_a_nested_lookup_keeps_the_session_for_the_same_errors(name):
    fault, code, reason, session = REPLIES[name]

    async def run():
        catalog = WiredCatalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            catalog.faults["get_struct_layout"] = lambda kw, r: fault(kw, r) if kw["struct_name"] == "Inner" else r
            result = await reader.dispatch("struct_layout", request(handle, nested=True))
            if session == "ended":
                rejected(result)
                assert result["error"] == error(code, reason, session) and reader.stopped
                return
            assert result["status"] == "ok" and result["error"] is None and not reader.stopped
            assert result["records"][0]["fields"][0]["nested"] == {
                "kind": "unknown", "type_path": None, "children": None, "reason": "lookup_failed", "next": None}
            # The call on the type itself shows the error, as the guide says.
            shown = await reader.dispatch("struct_layout", request(handle, "Inner"))
            assert shown["error"] == error(code, reason, "open")
            # That error drops the kept lookups, so the member can be read once the bridge recovers.
            catalog.faults.clear()
            again = await reader.dispatch("struct_layout", request(handle, nested=True))
            assert again["records"][0]["fields"][0]["nested"]["kind"] == "struct"
    asyncio.run(run())


@pytest.mark.parametrize("failing", [True, False])
def test_a_failed_nested_lookup_rechecks_every_open_program(failing):
    async def run():
        catalog = WiredCatalog()

        def moved(kw, result):
            for row in result["files"]:
                if row["path"] == SECOND:
                    row["latest_version"] = 5
            return result

        def inner(kw, result):
            if kw["struct_name"] != "Inner":
                return result
            # The other program's saved revision moves while this lookup runs.
            catalog.faults["list_project_files"] = moved
            return {**result, "error": CANARY} if failing else result
        async with Reader(catalog, "example", with_data=True) as reader:
            handle, _ = await open_saved(reader, FIRST), await open_saved(reader, SECOND)
            catalog.faults["get_struct_layout"] = inner
            result = await reader.dispatch("struct_layout", request(handle, nested=True))
            if failing:
                rejected(result)
                assert result["error"] == {"code": "REVISION_MISMATCH", "session": "ended"} and reader.stopped
            else:
                # Without an error the read confirms only its own program, like every other read.
                assert result["status"] == "ok" and not reader.stopped
            catalog.faults.clear()
    asyncio.run(run())


def test_a_refusal_does_not_hide_a_changed_program():
    async def run():
        catalog = Catalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            catalog.fault = "newer"
            stale = await reader.dispatch("struct_layout", request(handle, cursor="256." + "0" * 16))
            assert stale["error"] == {"code": "REVISION_MISMATCH", "session": "ended"} and reader.stopped
            catalog.fault = None
    asyncio.run(run())


def test_a_cut_type_search_is_split_for_the_named_type_but_not_for_members():
    async def run():
        catalog = WiredCatalog()
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            plain = await reader.dispatch("struct_layout", request(handle, "Inner"))
            reader.types.clear()
            # The bridge cuts every search reply of more than 20 rows.
            catalog.faults["find_data_types"] = lambda kw, r: {**r, "truncated": True} if kw["limit"] > 20 else r
            catalog.calls.clear()
            assert await reader.dispatch("struct_layout", request(handle, "Inner")) == plain
            assert [kw["limit"] for tool, kw in catalog.calls if tool == "find_data_types"] == [100, 20]
            await reader.dispatch("struct_layout", request(handle))
            catalog.calls.clear()
            result = await reader.dispatch("struct_layout", request(handle, nested=True))
            assert result["records"][0]["fields"][0]["nested"]["reason"] == "lookup_failed" and not reader.stopped
            # One upstream call for the failed lookup, so the reply's budget counts real calls.
            assert [kw["limit"] for tool, kw in catalog.calls if tool == "find_data_types"] == [100]
            # A direct call still reads the type. It gives no error, so the member's mark is kept.
            assert await reader.dispatch("struct_layout", request(handle, "Inner")) == plain
            assert await reader.dispatch("struct_layout", request(handle, nested=True)) == result
    asyncio.run(run())


def test_a_rejected_type_search_is_not_kept():
    async def run():
        catalog = WiredCatalog()

        def misplaced(kw, result):
            for row in result["data_types"]:
                row["path"] = "/elsewhere"
            return result
        async with Reader(catalog, "example", with_data=True) as reader:
            handle = await open_saved(reader, FIRST)
            catalog.faults["find_data_types"] = misplaced
            result = await reader.dispatch("struct_layout", request(handle))
            assert result["error"] == error("INCONSISTENT_RESULT", "validation_failed", "open")
            catalog.faults.clear()
            assert (await reader.dispatch("struct_layout", request(handle)))["status"] == "ok"
    asyncio.run(run())
