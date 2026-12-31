"""Answers of the research tools that must not look right or complete when they are not."""

import struct
import time

import pytest

from commands.ghidra_reader import answers, research_data, research_fields, research_read, research_routes
from commands.ghidra_reader.wire import ProtocolError
from test_reader_research import refused
from test_reader_research_data import Typed, gaps, pair, session
from test_reader_research_find import block, code, function
from test_reader_research_read import app as calling
from test_reader_research_read import library, listing, program
from test_reader_research_read import session as reading


def types(app, **structs):
    """Add structs: a name with its size and its fields as (offset, size, type, name)."""
    for name, (size, fields) in structs.items():
        app.types.append({"name": name, "kind": "struct", "category": "/", "size": size, "path": "/" + name})
        app.layouts[name] = size, fields
    return app


def about(app, start, name, signature, *parameters):
    app.about[f"{start:08x}"] = [name, 16, signature, f"{start + 15:08x}", [list(one) for one in parameters]]


def body(app, *lines, start=0x2000):
    app.pcode[f"{start:08x}"] = [f"block {start:08x} {start + 8:08x}", *lines, f"{start + 8:08x} RETURN const:0:8"]


def seen(record, *keys):
    return {tuple(row.get(key) for key in keys) for row in record["rows"]}


async def following(go, tool, record):
    """Make the next call as it is."""
    result = await go.reader.dispatch(tool, record["more"]["next"]["arguments"])
    assert result["status"] == "ok", result["error"]
    return result["records"][0]


def refusing(lab, route, reason, when=lambda arguments: True):
    """Let one route give nothing for this reason."""
    real = lab.read

    async def read(name, /, **arguments):
        if name == route and when(arguments):
            return research_routes.missing(name, {key: value for key, value in arguments.items() if key != "program"}, reason)
        return await real(name, **arguments)
    lab.read = read


# An array without a number of elements, at the end of a struct.

def message():
    return types(pair([("g_box", 16, "box")], memory={0x5000: bytes(range(1, 65))}),
                 box=(16, [(0, 4, "int", "len"), (16, 0, "node[0]", "items")]))


def test_an_open_array_is_named_and_not_read_as_whole(monkeypatch):
    async def work(go, lab):
        whole = await go("read_data", target="g_box")
        assert seen(whole, "path") == {("g_box.len",)} and ("data", "layout_incomplete") in gaps(whole)
        none = await go("read_data", target="g_box.items")
        assert none["rows"] == [] and none["answer"] == "unknown"
        one = await go("read_data", target="g_box.items[1].count")
        assert seen(one, "path", "value") == {("g_box.items[1].count", str(0x2C2B2A29) + " (0x2c2b2a29)")}
        found, = (await go("find_field", query="count"))["rows"]
        assert (found["path"], found["offset"]) == ("g_box.items[].count", 24) and "elements" not in found
        assert seen(await go("find_field", query="items"), "path", "size") == {("g_box.items", 0)}
    session(monkeypatch, work, app=message())


def test_an_access_behind_the_struct_is_in_its_open_array(monkeypatch):
    app = message()
    about(app, 0x2000, "touch", "void touch(box * b)", ("b", "box *", "RDI:8"))
    # The offset of items[1].count.
    body(app, "00002000 uniq:100:8 = INT_ADD reg:38:8 const:28:8", "00002000 uniq:200:4 = LOAD const:1:8 uniq:100:8")
    app.users = {"node|count": ["00002000"]}

    async def work(go, lab):
        assert seen(await go("field_accesses", function="touch"), "path", "possible") == {("box.items[1].count", None)}
        row, = (await go("field_accesses", field="g_box.items[].count"))["rows"]
        assert (row["function"], row["kind"]) == ("touch", "read")
    session(monkeypatch, work, app=app)


# What one function touches.

def test_addresses_that_a_function_hands_on_are_listed(monkeypatch):
    app = pair([("g_node", 16, "node")])
    body(app, "00002000 uniq:100:8 = INT_ADD reg:38:8 const:8:8", "00002000 CALL ram:2100:8 uniq:100:8")

    async def work(go, lab):
        record = await go("field_accesses", function="touch")
        assert seen(record, "path", "kind", "passed_to") == {("node.count", "addr", "other")}
        assert ("accesses", "helper_accesses_not_included") in gaps(record)
    session(monkeypatch, work, app=app)
    body(app, "00002000 CALL ram:2100:8 reg:38:8")

    async def whole(go, lab):
        # Only the pointer itself goes on. The answer says that the callee was not read.
        record = await go("field_accesses", function="touch")
        assert record["rows"] == [] and record["answer"] == "unknown"
    session(monkeypatch, whole, app=app)


def clearing():
    app = pair([("g_node", 16, "node")])
    app.functions.insert(0, {**function("memset", 0x1000), "is_thunk": True, "size": 16})
    app.parts[0x1000] = []
    app.segments.insert(0, code(".plt", 0x1000, 0x100))
    body(app, "00002000 CALL ram:1000:8 reg:38:8 const:0:4 const:10:8")
    return app


def test_a_library_that_fills_the_whole_struct_can_write_each_field(monkeypatch):
    async def work(go, lab):
        assert seen(await go("field_accesses", function="touch"), "path", "kind", "passed_to") == {("node", "write", "memset")}
        assert seen(await go("field_accesses", field="g_node.count"), "path", "kind", "passed_to", "possible") == {
            ("g_node", "write", "memset", True)}
    session(monkeypatch, work, app=clearing())


def test_an_access_without_a_data_item_is_listed_by_its_address(monkeypatch):
    app = pair([("g_node", 16, "node")], pointers=[(0x2000, 0x5800, "WRITE")])
    body(app, "00002000 ram:5800:4 = COPY const:1:4")

    async def work(go, lab):
        for asked in ({"function": "touch"}, {"field": "0x5800"}):
            assert seen(await go("field_accesses", **asked), "path", "kind", "method") == {("0x5800", "write", "direct")}
    session(monkeypatch, work, app=app)


def test_a_helper_without_types_is_followed_from_an_address_below(monkeypatch):
    app = pair([("g_node", 16, "node")], pointers=[(0x2000, 0x5800, "DATA"), (0x3000, 0x5808, "READ")])
    app.segments[0] = code(".text", 0x2000, 0x2000)
    about(app, 0x2000, "touch", "undefined touch(void)")
    about(app, 0x2100, "other", "undefined other(void)")
    body(app, "00002000 uniq:100:8 = PTRSUB const:0:8 const:5800:8", "00002000 CALL ram:2100:8 uniq:100:8")
    body(app, "00002100 uniq:100:8 = INT_ADD reg:38:8 const:8:8", "00002100 STORE const:1:8 uniq:100:8 const:7:4", start=0x2100)

    async def work(go, lab):
        record = await go("field_accesses", field="0x5808")
        assert seen(record, "function", "kind", "method") == {("other", "write", "join")}
        # The code at 0x3000 is in no function.
        assert ("functions", "no_function_at_address") in gaps(record)
    session(monkeypatch, work, app=app)


def test_the_memory_behind_a_pointer_without_a_type_is_asked_for_by_its_offset(monkeypatch):
    app = pair([("g_state", 8, "undefined8")], pointers=[(0x2000, 0x5000, "READ")])
    app.segments[0] = code(".text", 0x2000, 0x2000)
    for start, name in ((0x2000, "touch"), (0x2100, "other")):
        about(app, start, name, f"undefined {name}(void)")
    # g_state->0x18 = 7; other(g_state + 0x10)
    body(app, "00002000 uniq:200:8 = INT_ADD ram:5000:8 const:18:8", "00002000 STORE const:1:8 uniq:200:8 const:7:4",
         "00002004 uniq:300:8 = INT_ADD ram:5000:8 const:10:8", "00002004 CALL ram:2100:8 uniq:300:8",
         # g_state->0x30->0x4 = 7
         "00002006 uniq:400:8 = INT_ADD ram:5000:8 const:30:8", "00002006 uniq:500:8 = LOAD const:1:8 uniq:400:8",
         "00002006 uniq:600:8 = INT_ADD uniq:500:8 const:4:8", "00002006 STORE const:1:8 uniq:600:8 const:7:4")
    # other(p): p->0x8 = 7
    body(app, "00002100 uniq:100:8 = INT_ADD reg:38:8 const:8:8", "00002100 STORE const:1:8 uniq:100:8 const:7:4", start=0x2100)

    async def work(go, lab):
        for field in ("0x5000->0x18", "g_state->0x18"):
            record = await go("field_accesses", field=field, length=4)
            assert seen(record, "function", "path", "kind", "method", "possible") == {
                ("touch", field, "write", "global-alias", None), ("other", field, "write", "join", None)}
            # A pointer that is kept elsewhere is not followed.
            assert ("accesses", "pointer_accesses_not_complete") in gaps(record)
        assert seen(await go("field_accesses", field="g_state->0x30->0x4"), "function", "kind") == {("touch", "write")}
        assert (await go("field_accesses", field="g_state->0x20"))["rows"] == []
        assert ("field", "outside_program") in gaps(await go("field_accesses", field="0x99999->0x20"))
        # The answer for a function says how to ask for the others.
        assert seen(await go("field_accesses", function="touch"), "path", "kind") >= {
            ("g_state->0x18", "write"), ("g_state->0x30", "read"), ("g_state->0x30->0x4", "write")}
    session(monkeypatch, work, app=app)


def test_code_outside_functions_is_counted_and_not_listed(monkeypatch):
    # Each of these instructions uses both halves of the global.
    app = pair([("g_node", 16, "node")], pointers=[(0x2000, 0x5800, "WRITE"), *(
        (0x3000 + at, place, "READ") for at in range(500) for place in (0x5800, 0x5804))])
    app.segments[0] = code(".text", 0x2000, 0x2000)
    about(app, 0x2000, "touch", "undefined touch(void)")
    body(app, "00002000 ram:5800:4 = COPY const:1:4")

    async def work(go, lab):
        record = await go("field_accesses", field="0x5800", length=8)
        assert seen(record, "function", "kind") == {("touch", "write")}
        outside = [gap for gap in record["unknown"] if gap["reason"] == "no_function_at_address"]
        assert [gap.get("address") for gap in outside] == [f"0x{0x3000 + at:x}" for at in range(19)] + [None]
        assert outside[-1]["count"] == 481 and outside[-1]["subject"] == (
            "481 more places up to 0x31f3, references with target 0x5800 and length 5 lists all")
        listed = await go("references", target="0x5800", length=5)
        assert listed["more"]["total"] == 1001
    session(monkeypatch, work, app=app)


def test_a_loop_that_can_go_over_the_field_is_a_row(monkeypatch):
    # Behind g_state is an array of structs of 0x100 bytes, and rdi has the index.
    index = ["00002000 uniq:100:8 = INT_MULT reg:38:8 const:100:8", "00002000 uniq:200:8 = INT_ADD ram:5000:8 uniq:100:8"]
    app = pair([("g_state", 8, "undefined8")], pointers=[(0x2000, 0x5000, "READ"), (0x2100, 0x5000, "READ")])
    app.segments[0] = code(".text", 0x2000, 0x2000)
    for start, name in ((0x2000, "touch"), (0x2100, "other")):
        about(app, start, name, f"undefined {name}(void)")
    # g_state[i].0x10 = 7. No i leads to 0x18.
    body(app, *index, "00002004 uniq:300:8 = INT_ADD uniq:200:8 const:10:8", "00002004 STORE const:1:8 uniq:300:8 const:7:4")
    # A loop writes 0 to the words of g_state[i], from 0x8 on.
    app.pcode["00002100"] = [
        "block 00002100 00002104", *(line.replace("00002000", "00002100") for line in index),
        "00002104 uniq:300:8 = INT_ADD uniq:200:8 const:8:8",
        "block 00002106 00002110", "00002106 uniq:400:8 = MULTIEQUAL uniq:300:8 uniq:500:8",
        "00002108 STORE const:1:8 uniq:400:8 const:0:8", "0000210c uniq:500:8 = PTRADD uniq:400:8 const:1:8 const:8:8",
        "00002110 CBRANCH ram:2106:8 reg:206:1", "block 00002112 00002112", "00002112 RETURN const:0:8"]

    async def work(go, lab):
        record = await go("field_accesses", field="g_state->0x18", length=4)
        assert seen(record, "function", "kind", "starts_at", "possible") == {("other", "write", "+0x8", True)}
        assert record["rows"][0]["sites"] == ["00002108"]
        # What starts behind the field does not reach it.
        assert seen(await go("field_accesses", field="g_state->0x4", length=4), "function") == set()
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize("lines", [
    # g_state[i * 0x100 + j] = 0, and j is any number.
    ["uniq:100:8 = INT_MULT reg:38:8 const:100:8", "uniq:200:8 = INT_ADD ram:5000:8 uniq:100:8",
     "uniq:300:8 = INT_ZEXT reg:30:4", "uniq:400:8 = INT_ADD uniq:200:8 uniq:300:8", "STORE const:1:8 uniq:400:8 const:0:1"],
    # *(i < 0 ? g_state + 4 : g_state + 8 + i * 8) = 0. Both places are at one instruction.
    ["uniq:100:8 = INT_MULT reg:38:8 const:8:8", "uniq:200:8 = INT_ADD ram:5000:8 uniq:100:8",
     "uniq:300:8 = INT_ADD uniq:200:8 const:8:8", "uniq:400:8 = INT_ADD ram:5000:8 const:4:8",
     "uniq:500:8 = MULTIEQUAL uniq:300:8 uniq:400:8", "STORE const:1:8 uniq:500:8 const:0:4"]])
def test_a_loop_that_may_go_over_the_field_is_at_least_counted(monkeypatch, lines):
    app = pair([("g_state", 8, "undefined8")], pointers=[(0x2000, 0x5000, "READ")])
    about(app, 0x2000, "touch", "undefined touch(void)")
    body(app, *("00002000 " + line for line in lines))

    async def work(go, lab):
        record = await go("field_accesses", field="g_state->0x18", length=4)
        counted = [gap for gap in record["unknown"] if gap["reason"] == "not_read"]
        assert record["rows"] == [] and counted[0]["subject"] == (
            "once, a loop or an index starts before the field, and it is not clear if it reaches the field: in touch")
    session(monkeypatch, work, app=app)


def test_a_loop_over_a_whole_struct_is_a_row_for_each_field_but_one_over_an_array_is_not(monkeypatch):
    app = types(pair([("g_box", 32, "box")], pointers=[(0x2000, 0x5000, "DATA"), (0x2100, 0x5008, "DATA")]),
                box=(32, [(0, 4, "int", "len"), (8, 16, "char[16]", "name"), (24, 8, "long", "seen")]))
    app.segments[0] = code(".text", 0x2000, 0x2000)
    for start, name, first in ((0x2000, "touch", 0x5000), (0x2100, "other", 0x5008)):
        about(app, start, name, f"void {name}(void)")
        app.pcode[f"{start:08x}"] = [
            f"block {start:08x} {start:08x}", f"{start:08x} uniq:300:8 = PTRSUB const:0:8 const:{first:x}:8",
            f"block {start + 6:08x} {start + 16:08x}", f"{start + 6:08x} uniq:400:8 = MULTIEQUAL uniq:300:8 uniq:500:8",
            f"{start + 8:08x} STORE const:1:8 uniq:400:8 const:0:8",
            f"{start + 12:08x} uniq:500:8 = PTRADD uniq:400:8 const:1:8 const:8:8",
            f"{start + 16:08x} CBRANCH ram:{start + 6:x}:8 reg:206:1",
            f"block {start + 18:08x} {start + 18:08x}", f"{start + 18:08x} RETURN const:0:8"]

    async def work(go, lab):
        record = await go("field_accesses", field="g_box.seen")
        assert seen(record, "function", "path", "kind", "starts_at", "possible") == {
            ("touch", "g_box.seen", "write", "0x5000", True)}
    session(monkeypatch, work, app=app)

    # Words over a text at the start are not a loop over that text.
    app.layouts["box"] = (32, [(0, 16, "char[16]", "name"), (16, 4, "int", "len"), (24, 8, "long", "seen")])
    session(monkeypatch, work, app=app)


def test_memory_that_a_function_fills_before_it_saves_the_pointer_is_the_same_memory(monkeypatch):
    app = pair([("g_state", 8, "undefined8")], pointers=[(0x2004, 0x5000, "WRITE")])
    app.segments[0] = code(".text", 0x2000, 0x2000)
    for start, name in ((0x2000, "touch"), (0x2100, "other"), (0x2200, "make")):
        about(app, start, name, f"undefined {name}(void)")
    # other(p): p->0x8 = 7
    body(app, "00002100 uniq:100:8 = INT_ADD reg:38:8 const:8:8", "00002100 STORE const:1:8 uniq:100:8 const:7:4", start=0x2100)

    async def work(go, lab):
        # p = make(); p->0x18 = 7; other(p + 0x10); g_state = p. Other memory from make() does not count.
        body(app, "00002000 reg:0:8 = CALL ram:2200:8", "00002001 reg:18:8 = CALL ram:2200:8",
             "00002002 uniq:200:8 = INT_ADD reg:0:8 const:18:8", "00002002 STORE const:1:8 uniq:200:8 const:7:4",
             "00002003 uniq:300:8 = INT_ADD reg:18:8 const:18:8", "00002003 STORE const:1:8 uniq:300:8 const:7:4",
             "00002004 ram:5000:8 = COPY reg:0:8",
             "00002005 uniq:400:8 = INT_ADD reg:0:8 const:10:8", "00002005 CALL ram:2100:8 uniq:400:8")
        record = await go("field_accesses", field="g_state->0x18", length=4)
        assert {(row["function"], row["kind"], tuple(row["sites"]), row.get("possible")) for row in record["rows"]} == {
            # Nothing says that the function always saves the pointer.
            ("touch", "write", ("00002002",), True), ("other", "write", ("00002100",), True)}

    session(monkeypatch, work, app=app)


def test_a_struct_in_a_frame_is_the_memory_behind_the_pointer_to_it(monkeypatch):
    app = pair([("g_state", 8, "undefined8")], pointers=[(0x2004, 0x5000, "WRITE")])
    app.segments[0] = code(".text", 0x2000, 0x2000)
    for start, name in ((0x2000, "touch"), (0x2100, "other")):
        about(app, start, name, f"undefined {name}(void)")
    # struct s; s.0x18 = 7; other(&s.0x10); g_state = &s. The struct starts at -0x80 in the frame.
    body(app, "00002002 uniq:200:8 = INT_ADD reg:20:8 const:ffffffffffffff98:8",
         "00002002 STORE const:1:8 uniq:200:8 const:7:4",
         "00002004 uniq:300:8 = INT_ADD reg:20:8 const:ffffffffffffff80:8", "00002004 ram:5000:8 = COPY uniq:300:8",
         "00002005 uniq:400:8 = INT_ADD reg:20:8 const:ffffffffffffff90:8", "00002005 CALL ram:2100:8 uniq:400:8",
         # Another variable, before the struct.
         "00002006 uniq:500:8 = INT_ADD reg:20:8 const:ffffffffffffff70:8", "00002006 CALL ram:2100:8 uniq:500:8")
    # other(p): p->0x8 = 7
    body(app, "00002100 uniq:100:8 = INT_ADD reg:38:8 const:8:8", "00002100 STORE const:1:8 uniq:100:8 const:7:4", start=0x2100)

    async def work(go, lab):
        # Nothing says where the struct ends, so another variable could be there.
        record = await go("field_accesses", field="g_state->0x18", length=4)
        assert seen(record, "function", "kind", "possible") == {("touch", "write", True), ("other", "write", True)}
        assert (await go("field_accesses", field="g_state->0x8"))["rows"] == []
    session(monkeypatch, work, app=app)


HELPER = ("00002100 uniq:100:8 = INT_ADD reg:38:8 const:8:8", "00002100 STORE const:1:8 uniq:100:8 const:7:4")


def state(*lines, helper=HELPER, item=("g_state", 8, "undefined8")):
    """A program with a pointer without a type. touch has these lines, and other(p) writes p->0x8."""
    app = pair([item], pointers=[(0x2000, 0x5000, "READ")])
    app.segments[0] = code(".text", 0x2000, 0x2000)
    for start, name in ((0x2000, "touch"), (0x2100, "other"), (0x2200, "make")):
        about(app, start, name, f"undefined {name}(void)")
    body(app, *lines)
    body(app, *helper, start=0x2100)
    return app


@pytest.mark.parametrize("field, lines, helper, expected", [
    # void set(struct s *p) { p->0x18 = 7; g_state = p; }
    ("g_state->0x18", ["00002000 uniq:200:8 = INT_ADD reg:38:8 const:18:8", "00002000 STORE const:1:8 uniq:200:8 const:7:4",
                       "00002004 ram:5000:8 = COPY reg:38:8"], HELPER, {("touch", "write", True)}),
    # p = make(); q = make(); p->0x10 = q; g_state = p; q->0x8 = 7
    ("g_state->0x10->0x8", ["00002000 reg:0:8 = CALL ram:2200:8", "00002001 reg:18:8 = CALL ram:2200:8",
                            "00002002 uniq:200:8 = INT_ADD reg:0:8 const:10:8", "00002002 STORE const:1:8 uniq:200:8 reg:18:8",
                            "00002004 ram:5000:8 = COPY reg:0:8", "00002006 uniq:300:8 = INT_ADD reg:18:8 const:8:8",
                            "00002006 STORE const:1:8 uniq:300:8 const:7:4"], HELPER, {("touch", "write", True)}),
    # other(&g_state), and other does (*p)->0x18 = 7
    ("g_state->0x18", ["00002000 CALL ram:2100:8 const:5000:8"],
     ["00002100 uniq:100:8 = LOAD const:1:8 reg:38:8", "00002100 uniq:200:8 = INT_ADD uniq:100:8 const:18:8",
      "00002100 STORE const:1:8 uniq:200:8 const:7:4"], {("other", "write", True)}),
    # other(&g_state->0x30), and other goes back to g_state->0x10, whose 0x8 it writes
    ("g_state->0x10->0x8", ["00002000 uniq:200:8 = INT_ADD ram:5000:8 const:30:8", "00002000 CALL ram:2100:8 uniq:200:8"],
     ["00002100 uniq:100:8 = INT_ADD reg:38:8 const:ffffffffffffffe0:8", "00002100 uniq:200:8 = LOAD const:1:8 uniq:100:8",
      "00002100 uniq:300:8 = INT_ADD uniq:200:8 const:8:8", "00002100 STORE const:1:8 uniq:300:8 const:7:4"],
     {("other", "write", None)}),
    # A field before the struct, as in a list node inside another struct.
    ("g_state->-0x8", ["00002000 uniq:200:8 = INT_ADD ram:5000:8 const:fffffffffffffff8:8",
                       "00002000 STORE const:1:8 uniq:200:8 const:7:4"], HELPER, {("touch", "write", None)}),
])
def test_ways_to_the_memory_behind_a_pointer(field, lines, helper, expected, monkeypatch):
    async def work(go, lab):
        assert seen(await go("field_accesses", field=field, length=4), "function", "kind", "possible") == expected
    session(monkeypatch, work, app=state(*lines, helper=helper))


def test_the_same_address_passed_often_counts_once(monkeypatch):
    app = state(*["00002000 CALL ram:2100:8 ram:5000:8"] * 40, "00002004 uniq:200:8 = INT_ADD ram:5000:8 const:10:8",
                "00002004 CALL ram:2100:8 uniq:200:8")

    async def work(go, lab):
        record = await go("field_accesses", field="g_state->0x18", length=4)
        assert seen(record, "function", "kind") == {("other", "write")}
        assert ("accesses", "match_limit") not in gaps(record)
    session(monkeypatch, work, app=app)


def test_later_fields_leave_room_for_the_next_pointer(monkeypatch):
    # other(&g_state->0x20), other(&g_state->0x28) and so on for 33 fields, then other(g_state->0x10).
    passed = [line for at in range(33) for line in (
        f"{0x2000 + at:08x} uniq:{0x1000 + 16 * at:x}:8 = INT_ADD ram:5000:8 const:{0x20 + 8 * at:x}:8",
        f"{0x2000 + at:08x} CALL ram:2100:8 uniq:{0x1000 + 16 * at:x}:8")]
    app = state(*passed, "00002040 uniq:200:8 = INT_ADD ram:5000:8 const:10:8",
                "00002040 uniq:300:8 = LOAD const:1:8 uniq:200:8", "00002040 CALL ram:2100:8 uniq:300:8")

    async def work(go, lab):
        record = await go("field_accesses", field="g_state->0x10->0x8", length=4)
        assert seen(record, "function", "kind", "possible") == {("other", "write", None)}
        assert ("accesses", "match_limit") in gaps(record)
    session(monkeypatch, work, app=app)


def test_a_call_that_gets_a_later_field_is_not_counted(monkeypatch):
    app = state("00002000 uniq:200:8 = INT_ADD ram:5000:8 const:30:8", "00002001 uniq:900:8 = LOAD const:1:8 ram:5000:8",
                "00002002 CALLIND uniq:900:8 uniq:200:8")

    async def work(go, lab):
        assert ("accesses", "helper_accesses_not_included") not in gaps(await go("field_accesses", field="g_state->0x10->0x8"))
    session(monkeypatch, work, app=app)


def test_a_call_that_is_not_followed_is_counted(monkeypatch):
    app = state("00002000 uniq:200:8 = LOAD const:1:8 ram:5000:8", "00002001 uniq:300:8 = INT_ADD ram:5000:8 const:4:8",
                "00002002 CALLIND uniq:200:8 ram:5000:8 uniq:300:8")

    async def work(go, lab):
        record = await go("field_accesses", field="g_state->0x8", length=4)
        assert record["rows"] == [] and ("accesses", "helper_accesses_not_included") in gaps(record)
        # One call, although it gets two addresses.
        assert [gap["subject"][:2] for gap in record["unknown"] if gap["reason"] == "helper_accesses_not_included"] == ["1 "]
    session(monkeypatch, work, app=app)


def test_a_stub_leads_to_the_function_of_the_program(monkeypatch):
    app = state("00002000 uniq:200:8 = INT_ADD ram:5000:8 const:10:8", "00002000 CALL ram:1000:8 uniq:200:8")
    app.functions.insert(0, {**function("other", 0x1000), "is_thunk": True, "size": 16})
    app.parts[0x1000] = []
    app.segments.insert(0, code(".plt", 0x1000, 0x100))

    async def work(go, lab):
        record = await go("field_accesses", field="g_state->0x18", length=4)
        assert seen(record, "function", "kind", "method") == {("other", "write", "join")}
    session(monkeypatch, work, app=app)


def test_an_array_of_pointers_is_asked_for_by_element(monkeypatch):
    app = state("00002000 uniq:200:8 = INT_ADD ram:5008:8 const:8:8", "00002000 STORE const:1:8 uniq:200:8 const:7:4",
                item=("g_tab", 32, "node *[4]"))
    app.pointers = [(0x2000, 0x5008, "READ")]

    async def work(go, lab):
        assert seen(await go("field_accesses", field="g_tab[1]->0x8", length=4), "function", "kind") == {("touch", "write")}
        record = await go("field_accesses", field="g_tab[]->0x8", length=4)
        assert record["answer"] == "unknown" and ("field", "not_searched") in gaps(record)
    session(monkeypatch, work, app=app)


def test_a_function_lists_the_memory_that_it_hands_on(monkeypatch):
    app = state("00002000 uniq:200:8 = INT_ADD ram:5000:8 const:18:8", "00002000 CALL ram:2100:8 uniq:200:8")

    async def work(go, lab):
        record = await go("field_accesses", function="touch")
        assert ("g_state->0x18", "addr", "other") in seen(record, "path", "kind", "passed_to")
        assert ("accesses", "helper_accesses_not_included") in gaps(record)
    session(monkeypatch, work, app=app)


def test_all_of_the_raw_bytes_that_were_asked_for_are_shown(monkeypatch):
    app = pair([("g_node", 16, "node")], memory={
        0x5000: bytes(range(200)) + b"deadbeef" + bytes.fromhex("deadbeef") + bytes(16) + b"3333"})

    async def work(go, lab):
        [shown] = (await go("read_data", target="0x5000", length=200))["rows"]
        assert shown["value"] == bytes(range(200)).hex() and "length" not in shown
        # Bytes that are also a text have both, so that neither is taken for the other.
        for start, saved, more in ((200, b"deadbeef", {"text": "deadbeef"}), (208, bytes.fromhex("deadbeef"), {}),
                                   (212, bytes(16), {}),
                                   (228, b"3333", {"text": "3333"})):
            [shown] = (await go("read_data", target=f"0x{0x5000 + start:x}", length=len(saved)))["rows"]
            assert {key: shown[key] for key in ("value", "text") if key in shown} == {"value": saved.hex(), **more}
    session(monkeypatch, work, app=app)


def test_a_wide_access_names_every_field_that_it_covers(monkeypatch):
    app = pair([("g_node", 16, "node")])
    body(app, "00002000 STORE const:1:8 reg:38:8 reg:1200:10")

    async def work(go, lab):
        assert seen(await go("field_accesses", function="touch"), "path", "kind", "wide") == {
            ("node.next", "write", True), ("node.count", "write", True)}
    session(monkeypatch, work, app=app)


def test_a_part_of_a_copied_struct_is_only_read(monkeypatch):
    app = pair([("g_node", 16, "node"), ("g_other", 16, "node")], pointers=[(0x2000, 0x5008, "READ")])
    body(app, "00002000 ram:5008:4 = SUBPIECE ram:5008:8 const:0:4", "00002000 ram:500c:4 = SUBPIECE ram:5008:8 const:4:4",
         "00002000 uniq:100:8 = INT_ADD reg:38:8 const:8:8", "00002000 STORE const:1:8 uniq:100:8 ram:5008:4")

    async def work(go, lab):
        # One instruction reads the global and writes through the pointer. Both rows stay.
        assert seen(await go("field_accesses", field="g_node.count"), "kind", "method", "possible") == {
            ("read", "direct", None), ("write", "type", True)}
        assert seen(await go("field_accesses", field="g_node.count", kind="write"), "kind", "possible") == {("write", True)}
    session(monkeypatch, work, app=app)


# Sure or only possible.

@pytest.mark.parametrize(("offset", "possible"), [("8", None), ("18", True), ("fffffffffffffff8", "not listed")])
def test_an_access_outside_the_struct_is_not_sure(monkeypatch, offset, possible):
    app = pair([("g_node", 16, "node")])
    body(app, f"00002000 uniq:100:8 = INT_ADD reg:38:8 const:{offset}:8", "00002000 uniq:200:4 = LOAD const:1:8 uniq:100:8")

    async def work(go, lab):
        by_field, by_function = await go("field_accesses", field="node.count"), await go("field_accesses", function="touch")
        wanted = set() if possible == "not listed" else {("read", possible)}
        # Ghidra's C names the field in any case.
        assert seen(by_field, "kind", "possible") == (wanted or {("unknown", True)})
        assert seen(by_function, "kind", "possible") == wanted
        assert by_function["answer"] == ("found" if wanted else "unknown")
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize(("offset", "wanted"), [("8", {("unknown", True)}), ("4", set())])
def test_a_pointer_to_a_header_can_be_the_whole_struct(monkeypatch, offset, wanted):
    app = types(pair([("g_node", 16, "node"), ("g_other", 16, "node")], pointers=[(0x2000, 0x5108, "WRITE")]),
                header=(8, [(0, 4, "int", "kind"), (4, 4, "int", "length")]))
    about(app, 0x2000, "touch", "void touch(header * h)", ("h", "header *", "RDI:8"))
    # The function also writes the field of the other global, which explains the name in the C.
    body(app, f"00002000 uniq:100:8 = INT_ADD reg:38:8 const:{offset}:8", "00002000 STORE const:1:8 uniq:100:8 const:5:4",
         "00002000 ram:5108:4 = COPY const:1:4")

    async def work(go, lab):
        assert seen(await go("field_accesses", field="g_other.count"), "kind", "possible") == {("write", None)}
        assert seen(await go("field_accesses", field="g_node.count"), "kind", "possible") == wanted
    session(monkeypatch, work, app=app)


def test_a_pointer_from_behind_the_struct_does_not_stop_the_answer(monkeypatch):
    app = pair([("g_node", 16, "node")])
    # node[1].next is only possible, so nothing is known about the struct that it points to.
    body(app, "00002000 uniq:100:8 = INT_ADD reg:38:8 const:10:8", "00002000 uniq:200:8 = LOAD const:1:8 uniq:100:8",
         "00002000 uniq:300:8 = INT_ADD uniq:200:8 const:8:8", "00002000 uniq:400:4 = LOAD const:1:8 uniq:300:8",
         "00002000 CALL ram:2100:8 uniq:300:8",
         "00002000 uniq:500:8 = INT_ADD reg:38:8 const:8:8", "00002000 STORE const:1:8 uniq:500:8 const:5:4")

    async def work(go, lab):
        for field in ("node.count", "g_node.count"):
            assert seen(await go("field_accesses", field=field), "function", "kind") == {("touch", "write")}
        assert ("node.count", "write", None) in seen(await go("field_accesses", function="touch"), "path", "kind", "possible")
    session(monkeypatch, work, app=app)


def test_a_store_that_the_p_code_leaves_out_is_possible(monkeypatch):
    # Ghidra drops code that it takes for unreachable. The instruction still has its reference.
    app = pair([("g_node", 16, "node")], pointers=[(0x2000, 0x5008, "WRITE")])
    body(app, "00002000 reg:0:4 = COPY ram:5008:4")

    async def work(go, lab):
        found = await go("field_accesses", field="g_node.count")
        assert seen(found, "function", "kind", "possible") == {("touch", "read", None), ("touch", "write", True)}
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize(("use", "code", "wanted"), [
    # The comparison takes the value from a join of older values of the field.
    ("READ", ["00002000 ram:5008:4 = INDIRECT ram:5008:4 const:1:4", "00002000 uniq:100:4 = MULTIEQUAL ram:5008:4 ram:5008:4",
              "00002000 uniq:200:1 = INT_EQUAL uniq:100:4 const:7:4"], {("read", None)}),
    ("READ", ["00002000 reg:0:4 = COPY const:1:4"], {("read", None)}),
    ("READ_WRITE", ["00002000 reg:0:4 = COPY const:1:4"], {("rmw", True)}),
    ("READ_WRITE", ["00002000 ram:5008:4 = COPY const:1:4"], {("rmw", None)}),
    ("READ_WRITE", ["00002000 uniq:100:4 = INT_ADD ram:5008:4 const:1:4", "00002000 ram:5008:4 = COPY uniq:100:4"], {("rmw", None)}),
    # One instruction with a reference for each.
    ("READ WRITE", ["00002000 reg:0:4 = COPY const:1:4"], {("rmw", True)}),
    ("WRITE READ", ["00002000 reg:0:4 = COPY const:1:4"], {("rmw", True)}),
    ("DATA", ["00002000 reg:0:4 = COPY const:1:4"], {("unknown", True)})])
def test_a_read_that_the_p_code_leaves_out_is_listed(monkeypatch, use, code, wanted):
    app = pair([("g_node", 16, "node")], pointers=[(0x2000, 0x5008, one) for one in use.split()])
    monkeypatch.setattr(Typed, "exported", {"0x2000", "0x5008"})
    body(app, *code)

    async def work(go, lab):
        assert seen(await go("field_accesses", field="g_node.count"), "kind", "possible") == wanted
    session(monkeypatch, work, app=app)


def test_a_copy_that_comes_back_is_only_a_possible_write(monkeypatch):
    app = pair([("g_node", 16, "node")], pointers=[(0x2000, 0x5008, "READ")])
    body(app, "00002000 uniq:100:4 = COPY ram:5008:4", "00002000 ram:5008:4 = COPY uniq:100:4")

    async def work(go, lab):
        assert seen(await go("field_accesses", field="g_node.count"), "kind", "possible") == {("read", None), ("write", True)}
    session(monkeypatch, work, app=app)


def test_a_pointer_into_a_table_can_be_any_element(monkeypatch):
    async def work(go, lab):
        assert seen(await go("field_accesses", field="g_nodes[2].count"), "path", "possible") == {("g_nodes[2].count", True)}
        assert seen(await go("field_accesses", field="g_nodes[].count"), "path", "possible") == {("g_nodes[].count", True)}
        assert seen(await go("field_accesses", field="node.count"), "path", "possible") == {("node.count", None)}
    session(monkeypatch, work, app=pair([("g_nodes", 64, "node[4]")]))


def test_an_index_goes_on_into_a_helper(monkeypatch):
    app = pair([("g_nodes", 64, "node[4]")], pointers=[(0x2000, 0x5000, "DATA")])
    app.users = {}
    about(app, 0x2000, "touch", "void touch(int i)", ("i", "int", "EDI:4"))
    about(app, 0x2100, "other", "void other(void * p)", ("p", "void *", "RDI:8"))
    body(app, "00002000 uniq:80:8 = INT_SEXT reg:38:4", "00002000 uniq:90:8 = INT_MULT uniq:80:8 const:10:8",
         "00002000 uniq:a0:8 = PTRSUB const:0:8 const:5000:8", "00002000 uniq:100:8 = INT_ADD uniq:a0:8 uniq:90:8",
         "00002000 CALL ram:2100:8 uniq:100:8")
    body(app, "00002100 uniq:100:8 = INT_ADD reg:38:8 const:8:8", "00002100 STORE const:1:8 uniq:100:8 const:5:4", start=0x2100)

    async def work(go, lab):
        for element, possible in (("", None), ("0", True), ("3", True)):
            assert seen(await go("field_accesses", field=f"g_nodes[{element}].count"), "function", "kind", "possible") == {
                ("other", "write", possible)}
        assert seen(await go("field_accesses", function="touch"), "path") == {("g_nodes[]",)}
    session(monkeypatch, work, app=app)


def test_a_sure_read_does_not_make_a_possible_write_sure():
    rows = research_fields._Rows()
    rows.add(1, "g.x", "type", "base", 5, "read")
    rows.add(1, "g.x", "type", "base", 9, "write", possible=True)
    rows.add(1, "g.x", "type", "base", 13, "read", possible=True)
    rows.settle()
    assert [(sorted(one["kinds"]), sorted(one["sites"]), one.get("possible")) for one in rows.rows.values()] == [
        (["read"], [5, 13], None), (["write"], [9], True)]


# A next call works as it is, and says what the first one said.

def many(count):
    """Functions that each read g_node.count."""
    app = pair([("g_node", 16, "node")], users={})
    app.segments[0] = code(".text", 0x2000, 0x3000)
    for number in range(count):
        start = 0x3000 + 16 * number
        app.functions.append({**function(f"user{number}", start), "size": 16})
        app.parts[start] = []
        about(app, start, f"user{number}", f"void user{number}(void)")
        app.pointers.append((start, 0x5008, "READ"))
        body(app, f"{start:08x} uniq:100:4 = COPY ram:5008:4", start=start)
    return app


def test_a_page_after_a_refused_search_for_users(monkeypatch):
    async def work(go, lab):
        refusing(lab, "find_type_users", "lookup_failed")
        first = await go("field_accesses", field="g_node.count")
        second = await following(go, "field_accesses", first)
        assert len(first["rows"]) + len(second["rows"]) == 60 and gaps(first) == gaps(second)
        assert ("functions", "lookup_failed") in gaps(first)
    session(monkeypatch, work, app=many(60))


def test_a_page_after_more_functions_than_the_reader_keeps_the_code_of(monkeypatch):
    async def work(go, lab):
        first = await go("field_accesses", field="g_node.count")
        assert first["more"]["total"] == 310
        assert len((await following(go, "field_accesses", first))["rows"]) == 50
        before = len(lab.sent)
        await go("field_accesses", field="g_node.count")
        assert len(lab.sent) - before < 5
    session(monkeypatch, work, app=many(310))


def test_a_page_after_a_refused_layout(monkeypatch):
    app = types(pair([("g_node", 16, "node")]), bad=(8, []),
                **{f"s{number}": (8, [(0, 4, "int", "wanted")]) for number in range(60)})

    async def work(go, lab):
        refusing(lab, "get_struct_layout", "lookup_failed", lambda arguments: arguments["struct_name"] == "bad")
        first = await go("find_field", query="wanted")
        second = await following(go, "find_field", first)
        assert len(second["rows"]) == 10 and gaps(first) == gaps(second) == {("fields", "lookup_failed")}
    session(monkeypatch, work, app=app)


def test_a_page_after_refused_instructions(monkeypatch):
    async def work(go, lab, more):
        lab.programs["/v2/app"].notes["main"] = {"lines": 900}
        refusing(lab, "disassemble_function", "no_function_at_address", lambda arguments: arguments["address"] == "0x2100")
        first = await go("read_function", functions=["main", "work"], sections=["c", "disassembly"])
        second = await following(more, "read_function", first)
        assert gaps(first) == gaps(second) == {("instructions", "no_function_at_address")}
    reading(monkeypatch, work)


def numbers(monkeypatch, app):
    """60 instructions that use one number."""
    app.functions[0]["size"], app.functions[1]["address"] = 0x80, "00002100"
    app.parts[0x2000] = listing("\n".join(f"{0x2000 + at:x} MOV EAX, 0x1f901" for at in range(60)))
    real = Typed.answer_search_instructions

    def answer(self, program, limit, operand_pattern, function=None):
        found = real(self, program, function or "0x2000", limit, operand_pattern=operand_pattern)
        if function is None:
            del found["resolved_function"]
            found["scope"] = "program"
        return found
    monkeypatch.setattr(Typed, "answer_search_instructions", answer)
    return app


def test_the_second_page_of_numbers_names_the_functions(monkeypatch):
    app = numbers(monkeypatch, pair([("g_node", 16, "node")]))
    # A block that is too large for a byte search.
    app.segments.append(block(".big", 0x10000000, 1 << 30))

    async def work(go, lab):
        first = await go("find_number", value="0x1f901")
        second = await following(go, "find_number", first)
        assert len(second["rows"]) == 10 and seen(first, "function") == seen(second, "function") == {("touch",)}
        assert ("matches", "block_too_large") in gaps(first) & gaps(second)
    session(monkeypatch, work, app=app)


def test_the_second_page_of_strings_names_the_users(monkeypatch):
    app = pair([("g_node", 16, "node")])
    app.functions[1]["name"] = "touch"
    app.segments.append(block(".rodata", 0x6000, 0x1000))
    app.strings = [{"address": f"{0x6000 + 16 * at:08x}", "value": f"msg {at}", "encoding": "ascii"} for at in range(60)]
    app.pointers = [(0x2000 + (0x100 if at >= 50 else 0), 0x6000 + 16 * at, "DATA") for at in range(60)]

    async def work(go, lab):
        arguments = {"program_ids": [go.first], "query": "msg"}
        first = (await go.reader.dispatch("find_string", arguments))["records"][0]
        second = await following(go, "find_string", first)
        assert [row["users"] for row in second["rows"]] == [[{"id": "function:00002100", "name": "touch"}]] * 10
    session(monkeypatch, work, app=app)


def test_a_reference_whose_function_is_not_known_says_so(monkeypatch):
    app = pair([("g_node", 16, "node")], pointers=[(0x2000, 0x5000, "READ"), (0x2100, 0x5000, "WRITE")])
    app.functions[1]["name"] = "touch"

    async def work(go, lab):
        refusing(lab, "get_functions", "lookup_failed")
        record = await go("references", target="g_node")
        assert len(record["rows"]) == 2 and ("function", "lookup_failed") in gaps(record)
    session(monkeypatch, work, app=app)


# calls with reach

def test_reach_goes_deep_enough_and_finds_an_import(monkeypatch):
    async def work(go, lab, _):
        for goal in ("send", "work.cold"):
            record = await go("calls", function="main", direction="callees", reach=goal)
            assert ("main", "work") in seen(record, "caller", "callee") and goal in {row["callee"] for row in record["rows"]}
        short = await go("calls", function="main", direction="callees", reach="work.cold", max_depth=1)
        assert short["rows"] == [] and ("calls", "not_searched") in gaps(short) and short["answer"] == "unknown"
        absent = await go("calls", function="main", direction="callees", reach="no_such_name")
        assert absent["rows"] == [] and absent["searched"][0]["not_found"] == ["no_such_name"]
    reading(monkeypatch, work, app=calling())


def test_a_goal_that_no_open_program_has_is_a_gap_of_the_answer(monkeypatch):
    async def work(go, lab, _):
        for direction in ("callees", "callers"):
            record = await go("calls", function="main", direction=direction, reach="no_such_name")
            # The row of the other program says nothing about the name, and must not hide this.
            assert record["rows"] == [] and answers._researched(record)[1][0]["code"] == "NOT_FOUND"
        assert len(record["searched"]) == 2
    reading(monkeypatch, work, app=calling(), liba_so=library())


def test_reach_finds_an_import_that_is_called_without_a_stub(monkeypatch):
    app = program([("main", 0x2000, 0x40, "2000 CALL qword ptr [0x00004000] -> 6000 COMPUTED_CALL\n2008 RET"),
                   ("receive", 0x6000, 1, "")], imports=["receive"], segments=[
        code(".text", 0x2000, 0x1000), block(".got", 0x4000, 0x100), block("EXTERNAL", 0x6000, 0x100, initialized=False)])

    async def work(go, lab, _):
        record = await go("calls", function="main", direction="callees", reach="receive")
        assert seen(record, "caller", "callee", "is_import") == {("main", "receive", True)}
        # Its code is elsewhere. That is not the same as a name that is not there.
        record = await go("field_accesses", function="receive")
        assert ("function", "external_library") in gaps(record) and "not_found" not in record["searched"][0]
    reading(monkeypatch, work, app=app)


# Saved values

def test_a_path_without_a_number_reads_every_element(monkeypatch):
    async def work(go, lab):
        assert seen(await go("read_data", target="g_nodes[].count"), "path", "value") == {
            (f"g_nodes[{at}].count", str(at + 1)) for at in range(4)}
    session(monkeypatch, work, app=pair([("g_nodes", 64, "node[4]")], memory={
        0x5000: b"".join(struct.pack("<QII", 0, at + 1, 0) for at in range(4))}))


def test_a_signed_bit_field_keeps_its_sign(monkeypatch):
    app = types(pair([("g_bits", 4, "bits")], memory={0x5000: b"\x07\0\0\0"}),
                bits=(4, [(0, 1, "int:3", "low"), (0, 1, "uint:2", "high")]))

    async def work(go, lab):
        assert seen(await go("read_data", target="g_bits"), "path", "value") == {("g_bits.low", "-1"), ("g_bits.high", "0")}
    session(monkeypatch, work, app=app)


def test_a_saved_number_is_searched_in_the_order_of_the_program(monkeypatch):
    app = pair([("g_node", 16, "node")], memory={0x5000: struct.pack(">QIHH", 0, 0x12345678, 0, 0)})
    app.metadata.update(endian="big", language="PowerPC:BE:32:default")

    async def work(go, lab):
        found = await go("find_number", value="0x12345678", scope="data")
        assert seen(found, "path", "encoding") == {("g_node.count", "value")}
        assert (await go("find_number", value="0x78563412", scope="data"))["rows"][0]["encoding"] == "swapped_32"
    session(monkeypatch, work, app=app)


# Limits and odd input

def test_an_address_outside_the_program_keeps_the_session(monkeypatch):
    async def work(go, lab):
        for asked in ({"target": "0xfffffffffffffff8", "length": 16}, {"target": "0xffffffffffffffff", "length": 1 << 20}):
            result = await go.reader.dispatch("references", {"program_id": go.first, **asked})
            assert refused(result)
        for tool, arguments in (("references", {"target": "0x0"}), ("read_data", {"target": "0xffffffffffffffff", "length": 99}),
                                ("field_accesses", {"field": "0xffffffffffffffff", "length": 99})):
            record = await go(tool, **arguments)
            assert record["rows"] == [] and "outside_program" in {gap["reason"] for gap in record["unknown"]}
    session(monkeypatch, work, app=pair([("g_node", 16, "node")]))


def test_a_helper_that_calls_itself_ends_soon(monkeypatch):
    size = 1 << 16
    app = pair([("g_buffer", size, f"char[{size}]")], pointers=[(0x2000, 0x5000, "DATA")])
    app.segments[1] = block(".data", 0x5000, size)
    about(app, 0x2000, "touch", "void touch(void)")
    about(app, 0x2100, "other", "void other(char * p)", ("p", "char *", "RDI:8"))
    body(app, "00002000 uniq:100:8 = PTRSUB const:0:8 const:5000:8", "00002000 CALL ram:2100:8 uniq:100:8")
    body(app, "00002100 uniq:100:8 = INT_ADD reg:38:8 const:1:8", "00002100 CALL ram:2100:8 uniq:100:8", start=0x2100)

    async def work(go, lab):
        start = time.monotonic()
        record = await go("field_accesses", field="g_buffer")
        assert ("accesses", "match_limit") in gaps(record) and time.monotonic() - start < 10
    session(monkeypatch, work, app=app)


def test_structs_in_structs_are_counted_and_not_listed_one_by_one(monkeypatch):
    app = types(pair([("g_top", 16, "level0")]), **{f"level{at}": (8, [
        (4 * number, 4, f"level{at + 1}" if at < 11 else "int", f"m{number}") for number in range(6)]) for at in range(12)})

    async def work(go, lab):
        start = time.monotonic()
        record = await go("field_accesses", field="g_top.m0.m0")
        assert record["rows"] == [] and time.monotonic() - start < 10
    session(monkeypatch, work, app=app)


def test_find_field_says_that_it_kept_only_a_part(monkeypatch):
    monkeypatch.setattr(research_data, "FIELDS", 3)

    async def work(go, lab):
        for _ in range(2):
            record = await go("find_field", query="id")
            assert record["rows"] == [] and ("fields", "match_limit") in gaps(record)
    session(monkeypatch, work, app=pair([("g_hub", 40, "hub")]))


def test_two_structs_with_one_name_are_said_to_be_two(monkeypatch):
    app = types(pair([("g_node", 16, "node")], memory={0x5000: bytes(16)}), Node=(16, [(0, 4, "int", "other")]))

    async def work(go, lab):
        assert ("fields", "ambiguous_name") in gaps(await go("read_data", target="g_node"))
        assert ("fields", "ambiguous_name") in gaps(await go("field_accesses", field="g_node.count"))
    session(monkeypatch, work, app=app)


# Questions about very large items

def short_span(monkeypatch):
    """Search less of one item than the real limit of 1 MiB, which would take hundreds of megabytes of made replies."""
    assert research_read.SPAN == research_fields.SPAN == 1 << 20
    for module in (research_read, research_fields):
        monkeypatch.setattr(module, "SPAN", 1 << 15)


def test_a_very_large_global_is_read_in_part(monkeypatch):
    short_span(monkeypatch)
    size, last = 1 << 30, (1 << 30) - 16
    app = types(pair([("g_big", size, "big")], pointers=[(0x2000, 0x5000 + last, "READ"), (0x2100, 0x5010, "READ")]),
                big=(size, [(0, last, f"char[{last}]", "bytes"), (last, 4, "int", "last")]))
    app.segments[1] = block(".data", 0x5000, size)
    body(app, f"00002000 uniq:100:4 = COPY ram:{0x5000 + last:x}:4")
    body(app, "00002100 uniq:100:1 = COPY ram:5010:1", start=0x2100)

    async def work(go, lab):
        whole = await go("references", target="g_big")
        assert seen(whole, "function") == {("other",)} and ("references", "match_limit") in gaps(whole)
        assert whole["searched"][0]["length"] == 1 << 15
        field = await go("field_accesses", field="g_big.last")
        assert seen(field, "function", "method") == {("touch", "direct")} and ("references", "match_limit") in gaps(field)
    session(monkeypatch, work, app=app)


def test_reading_a_very_long_table_stops_at_the_most_values(monkeypatch):
    app = pair([("g_table", 1 << 28, f"int[{1 << 26}]")], memory={0x5000: bytes(1 << 18)})

    async def work(go, lab):
        start = time.monotonic()
        record = await go("read_data", target="g_table")
        assert record["more"]["total"] == 5000 and ("data", "match_limit") in gaps(record) and time.monotonic() - start < 5
        assert any("5000 values" in gap.get("subject", "") for gap in record["unknown"])
    session(monkeypatch, work, app=app)


def test_a_limit_on_functions_and_code_is_said(monkeypatch):
    monkeypatch.setattr(research_fields, "FUNCTIONS", 3)

    async def work(go, lab):
        record = await go("field_accesses", field="g_node.count")
        assert len(record["rows"]) == 3 and ("functions", "match_limit") in gaps(record)
    session(monkeypatch, work, app=many(5))

    def refuse(*_):
        raise ProtocolError("TOO_LARGE")
    monkeypatch.setattr(research_fields.pcode, "read", refuse)

    async def large(go, lab):
        record = await go("field_accesses", function="touch")
        assert record["answer"] == "unknown" and ("basic_blocks", "match_limit") in gaps(record)
    session(monkeypatch, large, app=pair([("g_node", 16, "node")]))


# Types that the bridge does not explain

def test_a_typedef_that_can_be_a_struct_is_said(monkeypatch):
    app = types(pair([("g_conf", 16, "conf"), ("g_number", 4, "myint"), ("g_size", 8, "size_t")], memory={
        0x5000: struct.pack("<ii8x", -1, 2), 0x5100: struct.pack("<i", -7), 0x5200: struct.pack("<Q", 1 << 63)}),
        holder=(20, [(0, 4, "int", "id"), (4, 16, "conf", "inner")]))
    app.types += [{"name": name, "kind": "typedef", "category": "/", "size": size, "path": "/" + name}
                  for name, size in (("conf", 16), ("myint", 4), ("size_t", 8))]

    async def work(go, lab):
        record = await go("find_field", query="count")
        assert "conf" in next(gap for gap in record["unknown"] if gap["fact"] == "typedef")["subject"]
        assert gaps(await go("read_data", target="g_conf")) == gaps(await go("read_data", target="g_number")) == {
            ("typedef", "target_not_reported")}
        assert (await go("read_data", target="g_size"))["unknown"] == []
        assert ("typedef", "target_not_reported") in gaps(await go("find_type", query="conf"))
    session(monkeypatch, work, app=app)


def test_a_type_with_string_or_elf_in_its_name_is_no_text(monkeypatch):
    names = (("g_pool", "string_pool"), ("g_king", "ElfinKing"), ("s_text", "string"), ("g_head", "Elf64_Ehdr"))
    app = types(pair([(name, 16, kind) for name, kind in names]), string_pool=(16, []), ElfinKing=(16, []))
    body(app, "00002000 uniq:100:8 = PTRSUB const:0:8 const:5000:8", "00002000 CALL ram:2100:8 uniq:100:8")

    async def work(go, lab):
        record = await go("find_global")
        assert seen(record, "name") == {("g_pool",), ("g_king",)}
        assert record["searched"][0]["left_out"] == {"strings": 1, "file_and_unwind_tables": 1}
        used = await go("field_accesses", function="touch")
        assert seen(used, "path", "passed_to") == {("g_pool", "other")}
        lab.programs["/v2/app"].segments[1].update(name=".bss")
    session(monkeypatch, work, app=app)
    assert not research_data._is_string({"type": "string", "block": ".bss"})


def test_a_path_in_a_type_without_a_global_is_found(monkeypatch):
    async def work(go, lab):
        for query in ("right.count", "hub.right.count"):
            assert seen(await go("find_field", query=query), "path") == {("hub.right.count",)}
        assert seen(await go("find_field", query="count"), "path") == {("node.count",)}
    session(monkeypatch, work, app=pair([("g_int", 4, "int")]))


def test_a_struct_with_free_bits_says_that_bit_fields_can_be_elsewhere(monkeypatch):
    app = types(pair([("g_loose", 4, "loose"), ("g_full", 4, "full")], memory={0x5000: b"\xc5\x09\0\0", 0x5100: b"\xc5\x09\0\0"}),
                loose=(4, [(0, 1, "uint:3", "a"), (0, 1, "uint:3", "b"), (1, 1, "uint:4", "c")]),
                full=(4, [(0, 1, "uint:3", "a"), (0, 1, "uint:5", "b"), (1, 1, "uint:8", "c"), (2, 2, "short", "d")]))

    async def work(go, lab):
        assert gaps(await go("read_data", target="g_loose")) == {("bit_offset", "not_reported_by_bridge")}
        full = await go("read_data", target="g_full")
        assert full["unknown"] == [] and ("g_full.b", "24 (0x18)") not in seen(full, "path", "value")
        assert ("g_full.b", "24") in seen(full, "path", "value")
        shared = await go("field_accesses", field="g_loose.b")
        assert shared["searched"][0]["path"] == "g_loose.b"
    session(monkeypatch, work, app=app)
    big = types(pair([("g_loose", 4, "loose")], memory={0x5000: bytes(4)}), loose=(4, [(0, 1, "uint:8", "a"), (1, 3, "char[3]", "r")]))
    big.metadata.update(endian="big", language="PowerPC:BE:32:default")

    async def other(go, lab):
        # The order of the bits is another one there.
        assert ("bit_offset", "not_reported_by_bridge") in gaps(await go("read_data", target="g_loose"))
    session(monkeypatch, other, app=big)


def test_a_negative_number_is_shown_with_its_sign(monkeypatch):
    app = pair([("g_int", 4, "wchar_t"), ("g_state", 4, "state")], memory={
        0x5000: struct.pack("<i", -5), 0x5100: struct.pack("<i", -5)}, enums={"state": (4, {"BAD": -5})})
    app.types.append({"name": "state", "kind": "enum", "category": "/", "size": 4, "path": "/state"})

    async def work(go, lab):
        assert seen(await go("read_data", target="g_int"), "value") == {("-5",)}
        assert seen(await go("read_data", target="g_state"), "value") == {("-5 (BAD)",)}
    session(monkeypatch, work, app=app)
    assert research_data._number("wchar_t", b"\xff\xff", "little") == "65535 (0xffff)"


def test_a_member_is_found_beside_a_type_with_a_like_name(monkeypatch):
    app = types(pair([], enums={"state": (4, {"ST_BUSY": 1, "ST_IDLE": 0})}), busy_t=(8, []))
    app.types.append({"name": "state", "kind": "enum", "category": "/", "size": 4, "path": "/state"})

    async def work(go, lab):
        assert seen(await go("find_type", query="busy"), "name") == {("busy_t",), ("state",)}
        assert (await go("find_type", query="busy_t", value="1"))["rows"] == []
    session(monkeypatch, work, app=app)


def test_two_enums_with_one_name_are_said_to_be_two(monkeypatch):
    app = pair([], enums={"state": (4, {"ON": 1})})
    app.types += [{"name": "state", "kind": "enum", "category": place, "size": 4, "path": f"{place}/state"} for place in ("/a", "/b")]
    monkeypatch.setattr(Typed, "answer_get_type_size", lambda self, program, type_name: {
        "program": program.rpartition("/")[2], "type_name": type_name, "size": 4, "alignment": 4, "path": "/a/state"}, raising=False)

    async def work(go, lab):
        assert ("values", "ambiguous_name") in gaps(await go("find_type", query="state"))
    session(monkeypatch, work, app=app)


# Numbers and texts in other places

def test_an_odd_place_of_a_saved_number(monkeypatch):
    app = pair([("g_packed", 16, "node")], memory={0x5000: b"\1" + struct.pack("<II", 0xCAFEBABE, 7) + bytes(7)})

    async def work(go, lab):
        assert seen(await go("find_number", value="0xCAFEBABE", scope="data"), "address") == {("00005001",)}
        # A short number is there too often by chance.
        short = await go("find_number", value="7", scope="data")
        assert short["rows"] == [] and any("packed" in gap.get("subject", "") for gap in short["unknown"])
        assert any("1 byte" in gap.get("subject", "") for gap in short["unknown"])
        large = await go.reader.dispatch("find_number", {"program_id": go.first, "value": "18446744073709551625"})
        assert refused(large)
    session(monkeypatch, work, app=app)


def test_a_saved_number_in_network_order(monkeypatch):
    app = pair([("g_port", 16, "node")], memory={0x5000: struct.pack(">HHI", 80, 0, 80) + bytes(8)})

    async def work(go, lab):
        record = await go("find_number", value="80", scope="data")
        assert seen(record, "address", "encoding") == {("00005000", "swapped_16"), ("00005004", "swapped_32"),
                                                       ("00005006", "swapped_16")}
        assert record["searched"][0]["kinds"] == {"data": 3}
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize(("operands", "number", "use"), [
    ("AL, 0xb3", -77, "value"), ("byte ptr [RAX], 0xb3", -77, "value"), ("word ptr [RAX], 0xffb3", -77, "value"),
    ("EAX, 0xffffffb3", -77, "value"), ("AX, -0x4d", -77, "value"), ("AX, -0x4d", 77, "negated"), ("AX, -0x4d", 0xFFB3, "value"),
    ("EAX, 0xb3", -77, None), ("EAX, -0x4d", 0xB3, None), ("RAX, qword ptr [RBP + -0x1]", 0xFFFFFFFF, None),
    ("AX, 0x5000", 80, "swapped_16"), ("AL, 0xb3", 77, "negated"), ("AX, -0x44ff", 443, "swapped_16"),
    ("EAX, -0x44ff", 443, None), ("RAX, qword ptr [RBP + -0x44ff]", 443, None), ("EAX, -0x44ff0000", 443, "swapped_32"),
    ("dword ptr [RBP + -0x50], 0x50", 80, "value")])
def test_the_form_of_a_number_in_an_instruction(operands, number, use):
    found = research_data._uses(operands.lower(), number)
    assert (found or (None, None))[1] == use
    # The search for the texts must bring this line.
    assert use is None or any(text in operands.lower() for text in research_data._forms(number))


def texts():
    app = pair([("g_names", 32, "char[32]")], memory={0x5000: b"alpha_mode\0\0my alpha_mode\0\0\0\0"})
    app.segments.append(block(".rodata", 0x6000, 0x100))
    app.strings = [{"address": "00006000", "value": "alpha_mode is set", "encoding": "ascii"}]
    app.memory[0x6000] = b"alpha_mode is set\0"
    return app


def test_a_text_in_a_struct_is_found_beside_a_listed_one(monkeypatch):
    async def work(go, lab):
        async def ask(**arguments):
            result = await go.reader.dispatch("find_string", {"program_ids": [go.first], "query": "alpha_mode", **arguments})
            return result["records"][0]
        assert seen(await ask(), "address", "id", "method") == {
            (None, "string:00006000", None), ("00005000", None, "raw_bytes"), ("0000500f", None, "raw_bytes")}
        assert seen(await ask(mode="exact"), "address") == {("00005000",)}
        assert ("raw_bytes", "not_searched") in gaps(await ask(query="alpha"))
        assert ("raw_bytes", "not_searched") in gaps(await ask(ignore_case=True))
    session(monkeypatch, work, app=texts())


@pytest.mark.parametrize("listed", ["Datei nicht ge", "Datei nicht ge\ufffd\ufffdffnet"])
def test_a_text_that_ghidra_lists_only_in_part_is_found(monkeypatch, listed):
    app = texts()
    app.strings = [{"address": "00006000", "value": listed, "encoding": "ascii"}]
    app.memory[0x6000] = "Datei nicht geöffnet\0next_mode\0".encode()

    async def work(go, lab):
        for mode in ("contains", "exact"):
            for query, address in (("Datei nicht geöffnet", "00006000"), ("next_mode", "00006016")):
                result = await go.reader.dispatch("find_string", {"program_ids": [go.first], "query": query, "mode": mode})
                assert seen(result["records"][0], "address", "text", "method") == {(address, query, "raw_bytes")}
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize("longer, listed", [
    ("cannot open file", True), ("error:\nopen file", True), ("error:\nopen file", False), ("\topen file", True),
    ("größe öopen file", True), ("größe öopen file", False)])
def test_the_end_of_a_longer_text_is_said(monkeypatch, longer, listed):
    app = texts()
    app.strings = [{"address": "00006000", "value": longer if listed else longer[:3], "encoding": "ascii"}]
    app.memory[0x6000] = longer.encode() + b"\0"

    async def work(go, lab):
        result = await go.reader.dispatch("find_string", {"program_ids": [go.first], "query": "open file", "mode": "exact"})
        record = result["records"][0]
        assert (record["answer"], record["rows"], gaps(record)) == ("unknown", [], {("longer_strings", "not_searched")})
        assert [gap["subject"][:8] for gap in record["unknown"]] == ["1 places"]
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize("listed", [True, False])
@pytest.mark.parametrize("query, mode, fold, fact", [
    ("read %s of", "exact", False, "longer_strings"), ("READ %s OF", "exact", True, "longer_strings"),
    ('read %s of "', "exact", False, "longer_strings"), (r'cannot read %s of \"%s\"\n', "exact", False, "escapes"),
    (r"of \"%s\"\012", "contains", False, "escapes"), (r"\x1b[0mcannot read", "contains", False, "escapes"),
    (r"CANNOT READ %s OF \"%s\"\N", "contains", True, None), (r"C:\temp is full", "contains", False, None), ("write %s of", "exact", False, None)])
def test_a_text_that_is_there_in_another_form_is_said(monkeypatch, listed, query, mode, fold, fact):
    """An exact search for a part of a format string, or a text as C source has it, must not read as if the program did not have it."""
    app, text = texts(), '\x1b[0mcannot read %s of "%s"\n'
    app.strings = [{"address": "00006000", "value": text if listed else "alpha", "encoding": "ascii"}]
    app.memory[0x6000] = text.encode() + b"\0"

    async def work(go, lab):
        async def ask(query, **more):
            result = await go.reader.dispatch("find_string", {"program_ids": [go.first], "query": query, "mode": mode, "ignore_case": fold, **more})
            return result["records"][0]
        record = await ask(query)
        said = {gap["fact"] for gap in record["unknown"]} - {"raw_bytes"}
        # Without a listed string and with ignore_case nobody looks at the bytes, and the answer says that.
        assert record["rows"] == [] and said == ({fact} if fact and (listed or not fold) else set())
        assert fact is None or not said or record["answer"] == "unknown"
        for good, how in ((text, "exact"), ("read %s of", "contains"), ('of "%s"\n', "contains")):
            record = await ask(good, mode=how, ignore_case=False)
            assert len(record["rows"]) == 1 and gaps(record) == set()
    session(monkeypatch, work, app=app)


def test_each_program_counts_its_own_longer_strings(monkeypatch):
    apps = {name: texts() for name in ("one", "two", "three")}
    for app, saved in zip(apps.values(), (b"no open file\0an open file\0", b"open files\0", b"nothing here\0")):
        app.strings, app.memory = [], {0x6000: saved}

    async def work(go, lab):
        result = await go.reader.dispatch("find_string", {"program_ids": list(go.handles.values()), "query": "open file", "mode": "exact"})
        record = result["records"][0]
        assert record["rows"] == [] and {(gap["program"], gap["fact"], gap["subject"].split()[0]) for gap in record["unknown"]} == {
            ("one", "longer_strings", "2"), ("two", "longer_strings", "1")}
        assert len(record["unknown"]) == 2
    session(monkeypatch, work, **apps)


def test_the_longer_strings_are_counted_also_where_ghidra_does_not_list_them(monkeypatch):
    app = texts()
    app.memory[0x6000] = b"alpha_mode is set\0" + b"an alpha_mode\0" * 5 + b"zz beta\n\0"

    async def work(go, lab):
        async def ask(query, mode="exact"):
            result = await go.reader.dispatch("find_string", {"program_ids": [go.first], "query": query, "mode": mode})
            return result["records"][0]
        app.memory[0x5000] = b"\0" * 32
        record = await ask("alpha_mode")
        assert record["rows"] == [] and [gap["subject"].split()[0] for gap in record["unknown"]] == ["6"]
        assert len((await ask("alpha_mode", "contains"))["rows"]) == 6
        # Too short for a search in the bytes, once with its end and once as it is meant.
        for query, mode in (("n alp", "exact"), (r"beta\n", "contains"), (r"beta\n", "exact")):
            record = await ask(query, mode)
            assert (record["answer"], record["rows"], gaps(record)) == ("unknown", [], {("raw_bytes", "not_searched")}), query
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize("query, more", [(" ", {}), ("\n", {}), (" " * 90 + "x", {"ignore_case": True}), (" ", {"mode": "line"})])
def test_a_text_without_a_visible_start_is_answered(monkeypatch, query, more):
    async def work(go, lab):
        result = await go.reader.dispatch("find_string", {"program_ids": [go.first], "query": query, **more})
        assert result["status"] == "ok"
    session(monkeypatch, work, app=texts())


def test_a_capped_search_for_bytes_is_said_on_each_page(monkeypatch):
    app = pair([("g_names", 1200, "char[1200]")], memory={0x5000: b"alpha_mode\0\0" * 100})

    async def work(go, lab):
        real = lab.read

        async def read(name, /, **arguments):
            reply = await real(name, **arguments)
            if name == "search_byte_patterns":
                reply = reply._replace(unknown=[{"fact": "matches", "reason": "upstream_cap"}])
            return reply
        lab.read = read
        first = (await go.reader.dispatch("find_string", {"program_ids": [go.first], "query": "alpha_mode"}))["records"][0]
        second = await following(go, "find_string", first)
        assert len(second["rows"]) == 50 and gaps(first) == gaps(second) == {("matches", "upstream_cap")}
    session(monkeypatch, work, app=app)


# An argument that does not fit is not dropped without a word.

def test_an_address_outside_the_function_is_said(monkeypatch):
    async def work(go, lab, _):
        record = await go("read_function", functions=["main"], around="0x2100")
        assert ("instructions", "not_read") in gaps(record)
        assert (await go("read_function", functions=["main"], around="0x2004"))["unknown"] == []
    reading(monkeypatch, work)


def test_an_address_in_a_function_that_could_not_be_read_is_not_called_outside(monkeypatch):
    async def work(go, lab, _):
        refusing(lab, "disassemble_function", "lookup_failed")
        assert gaps(await go("read_function", functions=["main"], around="0x2004")) == {("instructions", "lookup_failed")}
    reading(monkeypatch, work)


def test_a_length_for_a_path_is_said(monkeypatch):
    async def work(go, lab):
        assert ("length", "not_read") in gaps(await go("read_data", target="g_node.count", length=2))
    session(monkeypatch, work, app=pair([("g_node", 16, "node")], memory={0x5000: bytes(16)}))


def test_the_marks_of_an_access_to_one_field(monkeypatch):
    app = pair([("g_node", 16, "node")], pointers=[(0x2000, 0x5000, "WRITE")])
    body(app, "00002000 ram:5000:10 = COPY reg:1200:10")

    async def wide(go, lab):
        assert seen(await go("field_accesses", field="g_node.count"), "kind", "wide", "possible") == {("write", True, None)}
    session(monkeypatch, wide, app=app)
    real = research_fields.pcode.read

    def unsure(*arguments):
        result = real(*arguments)
        return result._replace(accesses=[one._replace(certain=False) for one in result.accesses])
    monkeypatch.setattr(research_fields.pcode, "read", unsure)

    async def other(go, lab):
        assert seen(await go("field_accesses", field="g_node.count"), "kind", "possible") == {("write", True)}
    session(monkeypatch, other, app=app)


def test_an_address_deep_in_a_large_item_is_searched(monkeypatch):
    short_span(monkeypatch)
    size, deep, edge = 1 << 17, 0x5000 + (1 << 16), 0x5000 + (1 << 15)
    app = pair([("g_big", size, f"char[{size}]")], pointers=[(0x2000, deep, "READ"), (0x2008, edge + 20, "READ")])
    app.segments[1] = block(".data", 0x5000, size)

    async def work(go, lab):
        record = await go("references", target=f"0x{deep:x}")
        assert seen(record, "from", "offset") == {("00002000", 1 << 16)}
        assert ("references", "match_limit") in gaps(record)
        assert seen(await go("references", target=f"0x{edge - 10:x}"), "from", "offset") == {("00002008", (1 << 15) + 20)}
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize("name, saved, value, sure", [
    ("intptr_t", struct.pack("<q", -1), "-1", True), ("__suseconds_t", struct.pack("<q", -1), "-1", True),
    ("int_fast32_t", struct.pack("<i", -1), "-1", True), ("real_t", struct.pack("<f", 0.1), "1036831949 (0x3dcccccd)", False),
    ("count_t", struct.pack("<i", 7), "7", True)])
def test_a_typedef_of_a_number_is_read_or_said(monkeypatch, name, saved, value, sure):
    app = pair([("g_one", len(saved), name)], memory={0x5000: saved})
    app.types.append({"name": name, "kind": "typedef", "category": "/", "size": len(saved), "path": "/" + name})

    async def work(go, lab):
        record = await go("read_data", target="g_one")
        assert record["rows"][0]["value"] == value
        assert (("typedef", "target_not_reported") not in gaps(record)) == sure
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize("saved, value", [(-5, "-5 (BAD, ERR)"), (-7, "-7"), (3, "3 (ONE | TWO)")])
def test_an_enum_with_negative_members(monkeypatch, saved, value):
    app = pair([("g_state", 4, "state")], memory={0x5000: struct.pack("<i", saved)},
               enums={"state": (4, {"BAD": -5, "ERR": -5, "ONE": 1, "TWO": 2})})
    app.types.append({"name": "state", "kind": "enum", "category": "/", "size": 4, "path": "/state"})

    async def work(go, lab):
        assert (await go("read_data", target="g_state"))["rows"][0]["value"] == value
    session(monkeypatch, work, app=app)


def test_the_constant_goes_before_the_offset():
    assert research_data._uses("dword ptr [rbp + 0x50], 0x50", 80) == ("immediate", "value")


def test_a_table_whose_elements_have_no_length_ends_at_once(monkeypatch):
    app = types(pair([("g_all", 4 << 22, f"odd[{1 << 22}]")], memory={0x5000: bytes(0x1000)}),
                odd=(4, [(0, 0, "int[0]", "tail")]))

    async def work(go, lab):
        started = time.monotonic()
        assert ("data", "layout_incomplete") in gaps(await go("read_data", target="g_all"))
        assert time.monotonic() - started < 5
    session(monkeypatch, work, app=app)


def test_a_path_that_starts_with_the_type_of_a_global(monkeypatch):
    async def work(go, lab):
        assert seen(await go("find_field", query="hub.right.count"), "path", "method") == {("hub.right.count", None)}
    session(monkeypatch, work, app=pair([("main_state", 32, "hub")]))
    session(monkeypatch, work, app=pair([("g_hub", 32, "hub"), ("main_state", 32, "hub")]))
