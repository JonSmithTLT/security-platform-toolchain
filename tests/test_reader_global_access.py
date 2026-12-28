"""Which functions use which fields of a global. The records come from real exports, see tests/fixtures/global-access."""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands.ghidra_reader import global_access

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/global-access"
SCHEMA = Draft7Validator(json.loads((ROOT / "schemas/ghidra-global-access.schema.json").read_bytes()))


def load(name):
    return [json.loads(line) for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()]


def join(records, **options):
    joined = global_access.Join(**options)
    for item in records:
        joined.add(copy.deepcopy(item))
    rows = joined.rows()
    for row in rows:
        SCHEMA.validate(row)
    return rows


def uses(rows, function):
    return {(row["global_name"], row["path"], row["access_kind"], row["method"])
            for row in rows if row["function_name"] == function and "only a step" not in row.get("note", "")}


@pytest.fixture(scope="module")
def cases():
    return join(load("cases.jsonl"))


@pytest.mark.parametrize("function,expected", [
    ("by_name", {("main_plant", "mode", "write", "direct"), ("main_plant", "limits[2].high", "rmw", "direct")}),
    ("by_parameter", {("main_plant", "mode", "write", "alias"), ("copy", "mode", "write", "alias")}),
    ("calls_by_parameter", {("main_plant", "", "addr", "direct"), ("copy", "", "addr", "direct")}),
    ("nobody_calls", {("main_plant", "limits[1].low", "write", "type"), ("copy", "limits[1].low", "write", "type"),
                      ("spare", "[*].limits[1].low", "write", "type")}),
    ("field_address", {("main_plant", "limits[3].high", "write", "alias")}),
    ("calls_field_address", {("main_plant", "limits[3]", "addr", "direct")}),
    ("select_current", {("spare", "[*]", "addr", "direct"), ("current", "", "write", "direct")}),
    ("by_current", {("spare", "[*].mode", "write", "global-alias"), ("current", "", "read", "direct")}),
    ("by_holder", {("main_plant", "limits[1].low", "write", "global-alias"), ("holder", "owner", "read", "direct")}),
    ("link_next", {("main_plant", "next", "write", "direct"), ("spare", "[1]", "addr", "direct")}),
    ("by_next", {("main_plant", "next", "read", "direct"), ("spare", "[1].mode", "write", "global-alias")}),
    ("getter", {("copy", "", "addr", "direct")}),
    ("by_getter", {("copy", "next", "write", "alias")}),
    ("either", {("main_plant", "grid[0][2]", "write", "join"), ("copy", "grid[0][2]", "write", "join")}),
    ("two_indexes", {("main_plant", "grid[*][*]", "write", "direct")}),
    ("walk", {("main_plant", "limits[*].low", "write", "direct"), ("main_plant", "limits[0]", "addr", "direct")}),
    ("library", {("copy", "", "addr", "direct"), ("copy", "name[0]", "write", "direct"),
                 ("copy", "limits[0].low", "write", "direct"), ("copy", "limits[0].high", "write", "direct")}),
    ("bits", {("main_plant", "level", "write", "direct")}),
    ("read_bits", {("main_plant", "count", "read", "direct")}),
    ("turn_bit", {("main_plant", "ready", "rmw", "direct")}),
    ("member", {("main_plant", "raw.number", "read", "direct")}),
    ("late_slot", {("slots", "[7].id", "write", "direct"), ("slots", "[*].pairs[*].high", "write", "direct")}),
    ("heap", set()),
])
def test_each_way_to_reach_a_field(cases, function, expected):
    assert uses(cases, function) == expected


def test_a_row_names_the_record_of_the_field(cases):
    keys = {row["key"] for item in load("cases.jsonl") if item["kind"] == "global_fields" for row in item["rows"]}
    seen = 0
    for row in cases:
        if row["path"] and row["access_kind"] != "addr" and row["global_name"] != "slots":
            assert set(row["keys"]) <= keys
            seen += 1
    assert seen > 20


def test_what_is_not_certain_is_marked(cases):
    marked = {row["function_name"]: (row["possible"], row["others"]) for row in cases if row["access_kind"] != "addr"
              and row["global_name"] in ("main_plant", "spare")}
    assert marked["by_name"] == (False, False)
    # Two callers pass two structs, and every one of them is known.
    assert marked["by_parameter"] == (True, False)
    # Nobody is seen to call it. Its type says which globals it can get.
    assert marked["nobody_calls"] == (True, True)
    rows = {row["global_name"]: row for row in cases if row["function_name"] == "nobody_calls"}
    assert rows["main_plant"]["could_be"] == ["spare[*]", "copy"] and rows["main_plant"]["could_be_count"] == 2
    assert rows["copy"]["could_be"] == ["main_plant", "spare[*]"] and rows["copy"]["stored_value"] == 4


def test_a_pointer_that_the_program_stores(cases):
    [row] = [row for row in cases if row["function"] is None]
    assert (row["global_name"], row["method"], row["access_kind"], row["offset"]) == ("main_plant", "data", "addr", 0)
    holder = next(item for item in load("cases.jsonl") if item["kind"] == "global" and item["name"] == "holder")
    assert int(row["instructions"][0], 16) == int(holder["address"], 16) + 8


def test_a_later_element_of_an_array_that_is_listed_once(cases):
    [row] = [row for row in cases if row["path"] == "[7].id"]
    assert row["offset"] == 7 * 804 and row["keys"] == [f"{row['global'][7:]}+0x{7 * 804:x}/4"]


def test_a_member_of_a_union_names_the_others(cases):
    [row] = [row for row in cases if row["function_name"] == "member"]
    assert row["paths"] == ["raw.number", "raw.bytes[0]"]


def test_without_types_the_offsets_remain(cases):
    rows = join(load("cases-no-types.jsonl"))
    assert {row["path"] for row in rows} == {None}
    # The same functions use the same bytes. Only the type of a parameter is no longer known.
    typed = {(row["function_name"], row["global_name"], row["offset"]) for row in cases
             if row["access_kind"] in ("read", "write", "rmw") and not row["indexed"] and row["method"] != "type"
             and row["global_name"] in ("main_plant", "spare", "copy") and "grid" not in row["path"]}
    plain = {(row["function_name"], row["global_name"], row["offset"]) for row in rows}
    assert {item for item in typed - plain if item[0] != "library"} == set()
    [cleared] = [row for row in rows if row["function_name"] == "library" and row["access_kind"] == "write"]
    assert (cleared["offset"], cleared["width"]) == (0, 24)
    [walk] = [row for row in rows if row["function_name"] == "walk" and row["access_kind"] == "write"]
    assert (walk["offset"], walk["steps"]) == (16, [8])


def test_bit_fields_of_a_big_endian_program():
    rows = join(load("big_endian.jsonl"), big_endian=True)
    assert ("settings", "low", "write", "direct") in uses(rows, "set_low")
    assert ("settings", "wide", "write", "direct") in uses(rows, "set_wide")
    assert uses(rows, "get_last") == {("settings", "last", "read", "direct")}
    assert uses(rows, "set_number") == {("settings", "number", "write", "alias")}


def test_the_order_of_the_records_does_not_matter(cases):
    assert join(reversed(load("cases.jsonl"))) == cases


def test_a_function_that_timed_out_still_has_its_references():
    records = load("cases.jsonl")
    for item in records:
        if item["kind"] == "function" and item["name"] in ("by_name", "bits"):
            for key in ("memory", "callers", "thunk_final_target"):
                item.pop(key)
            item["status"] = "timed_out"
    rows = join(records)
    found = {row["path"]: row for row in rows if row["function_name"] == "by_name"}
    assert set(found) == {"mode", "limits[2].high"}
    assert {row["method"] for row in found.values()} == {"reference"} and found["mode"]["access_kind"] == "write"


def function(entry, name, *, accesses=(), addresses=(), called=True):
    return {"kind": "function", "id": "function:" + entry, "name": name, "status": "complete",
            "thunk_final_target": None, "callers": [{}] if called else [],
            "memory": {"status": "complete", "accesses": list(accesses), "addresses": list(addresses)}}


def number(address, name, length=8):
    return {"kind": "global", "id": "global:" + address, "name": name, "status": "complete", "address": address,
            "label": name, "length": length, "data_type": None, "typed": False}


def access(offset, *, base=None, steps=(), anchor=None, width=4, kind="read", at="00001000", **more):
    return {"instruction": at, "base": base or {"kind": "global"}, "offset": offset, "steps": list(steps),
            "anchor": offset if anchor is None else anchor, "loop": False, "certain": True, "others": False,
            "width": width, "kind": kind, **more}


def passed(base, offset, callee, argument=0):
    return {"instruction": "00001000", "base": base, "offset": offset, "anchor": offset, "loop": False, "steps": [],
            "certain": True, "others": False, "use": "passed", "points_to": None, "callee": callee, "argument": argument, "constant_arguments": {}}


def test_a_function_that_calls_itself_with_the_next_address_ends():
    first = {"kind": "parameter", "index": 0}
    read = access(0, base=first)
    rows = join([number("00004000", "table", 4096),
                 function("00001000", "start", addresses=[passed({"kind": "global"}, 0x4000, "00001100")]),
                 function("00001100", "next", accesses=[read], addresses=[passed(first, 8, "00001100")])])
    found = [row for row in rows if row["function_name"] == "next" and row["access_kind"] == "read"]
    assert 1 < len(found) <= global_access.MAX_TARGETS and all(row["others"] for row in found)
    assert [row["offset"] for row in found[:3]] == [0, 8, 16]


def test_what_the_program_cannot_write_is_no_place_for_a_write():
    # 50 constant texts and 30 variables go to three functions. That is more than a pointer keeps.
    blocks = [{"start": "00001000", "end": "00001fff", "loaded": True, "execute": True, "write": False},
              {"start": "00002000", "end": "00002fff", "loaded": True, "execute": False, "write": False},
              {"start": "00004000", "end": "00004fff", "loaded": True, "execute": False, "write": True}]
    texts, places = [0x2000 + 8 * at for at in range(50)], [0x4000 + 8 * at for at in range(30)]
    first, callees = {"kind": "parameter", "index": 0}, ("00001000", "00001040", "00001080")
    rows = join([
        *(number(f"{at:08x}", f"at_{at:x}", 8) for at in [*texts, *places, 0x4800]),
        *(function(f"{0x1100 + at:08x}", f"user_{at}", addresses=[passed({"kind": "global"}, place, to) for to in callees])
          for at, place in enumerate(texts + places)),
        function(callees[0], "will_read", accesses=[access(0, base=first)]),
        function(callees[1], "will_write", accesses=[access(0, base=first, kind="write")]),
        # This one saves a pointer there. Another function reads the pointer from a text, and then what it points to.
        function(callees[2], "will_save", addresses=[
            {**passed({"kind": "global"}, 0x4800, None), "use": "stored", "callee": None,
             "to": [{**first, "offset": 0, "anchor": 0, "loop": False, "steps": []}]}]),
        *(function(entry, name, accesses=[access(0, base={"kind": "loaded", "from": {
            "kind": "global", "offset": place, "anchor": place, "loop": False, "steps": []}})])
          for entry, name, place in (("00001c00", "from_text", texts[0]), ("00001c40", "from_variable", places[0])))], blocks=blocks)

    def used(name, kind):
        return [int(row["address"], 16) for row in rows if (row["function_name"], row["access_kind"]) == (name, kind)]
    kept = (texts + places)[:global_access.MAX_TARGETS]
    assert used("will_read", "read") == kept
    assert used("will_write", "write") == kept[len(texts):]
    # Each row says that the pointer can have other values too.
    assert all(row["possible"] and row["others"] for row in rows if row["function_name"] in ("will_read", "will_write"))
    assert 0x4800 in used("from_variable", "read") and 0x4800 not in used("from_text", "read")


def test_a_certain_write_into_constant_memory_stays():
    blocks = [{"start": "00002000", "end": "00002fff", "loaded": True, "execute": False, "write": False}]
    [row] = join([number("00002000", "text", 8), function("00001000", "wrong", accesses=[access(0x2000, kind="write")])], blocks=blocks)
    assert (row["access_kind"], row["possible"]) == ("write", False)


def test_a_value_passes_through_a_thunk_and_several_functions():
    first = {"kind": "parameter", "index": 0}
    thunk = function("00001200", "thunk")
    thunk["thunk_final_target"] = {"address": "00001300"}
    write = access(4, base=first, kind="write", stored_value=1)
    rows = join([number("00004000", "table", 64),
                 function("00001000", "start", addresses=[passed({"kind": "global"}, 0x4010, "00001100")]),
                 function("00001100", "middle", addresses=[passed(first, 8, "00001200")]), thunk,
                 function("00001300", "end", accesses=[write])])
    [row] = [row for row in rows if row["function_name"] == "end"]
    assert (row["offset"], row["method"], row["possible"], row["others"]) == (0x1c, "alias", False, False)


def test_a_wide_read_and_a_write_past_the_end():
    whole = access(0x4000, width=32, kind="write")
    rows = join([number("00004000", "table", 8), function("00001000", "start", accesses=[whole])])
    assert [(row["offset"], row["width"]) for row in rows] == [(0, 8)]
    # The compiler can use two globals that are next to each other with one instruction.
    rows = join([number("00004000", "table", 8), number("00004008", "after", 4),
                 function("00001000", "start", accesses=[access(0x4000, width=16)])])
    assert [(row["global_name"], row["offset"], row["width"]) for row in rows] == [("table", 0, 8), ("after", 0, 4)]
    assert join([]) == []


COMPILERS = "gcc", "clang", "thumb"


@pytest.fixture(scope="module")
def compiled():
    return {name: join(load(f"compiled-{name}.jsonl"), blocks=[
        {"start": "00001000", "end": "00001fff", "loaded": True, "execute": True}]) for name in COMPILERS}


def fields(rows, function, *kinds):
    """Return the fields that a function reads or writes, and whether that is certain."""
    return {(row["global_name"], row["path"], row["access_kind"], not row["possible"]) for row in rows
            if row["function_name"] == function and row["access_kind"] in (kinds or ("read", "write", "rmw"))}


@pytest.mark.parametrize("compiler", COMPILERS)
@pytest.mark.parametrize("function,expected", [
    # The address in the code is before the array, in another field.
    ("before_first", {("first", "ranges[*].low", "write", True)}),
    ("set_letters", {("title", "[*]", "write", True), ("title", "[2]", "write", True)}),
    ("get_byte", {("buffer", "[*]", "read", True), ("buffer", "[5]", "read", True)}),
    # The last member has no length in the type.
    ("of_entry", {("catalog", "entries[*].size", "read", True)}),
    ("set_entry", {("catalog", "entries[1].id", "write", True)}),
    ("choose", {("first", "last", "write", False), ("second", "last", "write", False)}),
    # A loop that counts bytes from the field to the end.
    ("sum_late", {("wides", "[*].e", "read", True)}),
    # Only the bits that the code changes, also where it does so with a sum.
    ("set_mode", {("flags", "[*].mode", "write", True)}),
    ("add_count", {("flags", "[*].count", "rmw", True)}),
    ("digit", {("digits", "[*]", "read", True)}),
    # A table of 2,000 pointers, two of them set.
    ("from_many", {("many", "[*]", "read", True), ("first", "before[1]", "read", False),
                   ("first", "last", "read", False)}),
    # It gets a struct of this function too, which is not in a global.
    ("take", {("first", "last", "write", False)}),
    ("next_of", {("wides", "[*].d", "read", False)}),
    # Two elements of one array are two places, also for a bit field.
    ("copy_flags", {("flags", f"[*].{name}", "rmw", True) for name in ("enabled", "mode", "count", "rest")}),
    ("copy_mode", {("flags", "[*].mode", "rmw", True)}),
    ("swap_rest", {("flags", "[*].rest", "rmw", True)}),
    ("get_high", {("level", "high", "read", True)}),
    # The table has empty places.
    ("set_speed", {("devices", "[*]", "read", True), ("pump", "speed", "write", False),
                   ("valve", "speed", "write", False), ("fan", "speed", "write", False)}),
    # It starts at the last field of an element and ends in the next one.
    ("clear_part", {("wides", f"[*].{name}", "write", True) for name in "eab"}),
])
def test_what_an_optimizing_compiler_makes_of_a_field(compiled, compiler, function, expected):
    assert fields(compiled[compiler], function) == expected


@pytest.mark.parametrize("compiler", COMPILERS)
def test_every_element_of_a_list(compiled, compiler):
    found = {item[0] for item in fields(compiled[compiler], "walk") if item[1] == "value"}
    assert found == {"head", "second_node", "third"}


@pytest.mark.parametrize("compiler", COMPILERS)
def test_every_element_of_a_tree(compiled, compiler):
    found = {item[:2] for item in fields(compiled[compiler], "find_key") if item[0] != "root"}
    assert found == {(name, path) for name in ("leaf", "low_leaf", "inner", "top") for path in ("less", "more", "key")}


@pytest.mark.parametrize("compiler", COMPILERS)
def test_an_index_before_an_array_names_the_array(compiled, compiler):
    found = fields(compiled[compiler], "door_before")
    # GCC keeps the address of the array. For Clang the sum starts in the array before it, and both get a row.
    assert found == ({("doors", "[*].high", "write", True)} if compiler == "gcc" else
                     {("doors", "[*].high", "write", False), ("gates", "[*].high", "write", False)})
    found = {(row["path"].partition(".")[2], row["possible"]) for row in compiled[compiler]
             if row["function_name"] == "value_before"}
    assert found == {("before[*]", True), ("values[*]", True)}


@pytest.mark.parametrize("compiler", COMPILERS)
def test_two_loops_over_an_array_in_an_array(compiled, compiler):
    rows = [row for row in compiled[compiler] if row["function_name"] == "all_values"]
    assert {(row["global_name"], row["path"].partition("[*]")[2][:7], row["possible"]) for row in rows} == {
        ("rows", ".values", False)}


@pytest.mark.parametrize("compiler", COMPILERS)
def test_a_value_that_is_put_back_after_a_call(compiled, compiler):
    # The call can have changed the fields, so each of them is written.
    found = fields(compiled[compiler], "save_flags", "write", "rmw")
    assert {item[1] for item in found} == {f"[0].{name}" for name in ("enabled", "mode", "count", "rest")}
    assert fields(compiled[compiler], "save_flags", "read", "rmw")


@pytest.mark.parametrize("compiler", COMPILERS)
def test_an_array_that_is_cleared_at_once(compiled, compiler):
    for function, first in (("clear_wides", 0), ("clear_last_wides", 70)):
        rows = [row for row in compiled[compiler] if row["function_name"] == function
                and row["access_kind"] == "write"]
        assert {row["path"] for row in rows} == {f"[*].{name}" for name in "abcde"}
        # Each element has its bytes in a row, and no element before the first one.
        covered = {at for row in rows for at in range(row["offset"], row["offset"] + row["width"])}
        assert covered == set(range(first * 24, 2400))


@pytest.mark.parametrize("compiler", COMPILERS)
def test_an_address_in_a_local_struct(compiled, compiler):
    rows = [row for row in compiled[compiler] if row["function_name"] == "local_struct"]
    assert {(row["path"], row["access_kind"]) for row in rows} >= {("ranges[3]", "addr"), ("last", "write")}


@pytest.mark.parametrize("compiler", COMPILERS)
def test_others_is_set_if_a_caller_passes_something_else(compiled, compiler):
    [row] = [row for row in compiled[compiler] if row["function_name"] == "take"]
    assert row["others"] and row["possible"]


@pytest.mark.parametrize("compiler", COMPILERS)
def test_a_loop_from_the_last_element_to_the_first(compiled, compiler):
    found = fields(compiled[compiler], "downward")
    # Clang takes four elements in each turn. Then the loop alone does not say which array it is.
    assert {item[:3] for item in found} == {("pairs", "[*].high", "read")}


def test_an_index_that_counts_from_far_before_the_array(compiled):
    assert fields(compiled["gcc"], "from_letter") == {("pairs", "[*].high", "read", True)}
    assert fields(compiled["gcc"], "letter_of_table") == {("first", "table[*]", "read", True)}
    # Clang subtracts the letter from the address. Only a reference still says which global it is.
    assert fields(compiled["clang"], "from_letter") == {("pairs", "[*].high", "read", False)}
    [row] = [row for row in compiled["clang"] if row["function_name"] == "letter_of_table"
             and row["access_kind"] == "read"]
    assert (row["global_name"], row["path"], row["offset"], row["width"]) == ("first", None, 0, 232)
    assert "does not show which field" in row["note"]
    # For ARM there is no reference. The row says that a use is not known, and does not name a wrong global.
    [row] = [row for row in compiled["thumb"] if row["function_name"] == "from_letter"]
    assert row["global"] is None and row["possible"] and "outside the program" in row["note"]


@pytest.mark.parametrize("compiler", COMPILERS)
@pytest.mark.parametrize("function,used", [
    ("copy_all", {"first": "read", "second": "write"}), ("clear_all", {"second": "write"})])
def test_a_copy_of_a_whole_struct_uses_every_field(compiled, compiler, function, used):
    records = load(f"compiled-{compiler}.jsonl")
    for name, kind in used.items():
        rows = [row for row in compiled[compiler] if row["function_name"] == function and row["global_name"] == name
                and row["access_kind"] == kind]
        covered = set()
        for row in rows:
            covered.update(range(row["offset"], row["offset"] + row["width"]))
        wanted = [row for item in records if item["kind"] == "global_fields" and item["name"] == name
                  for row in item["rows"]]
        missing = [row["views"][0]["path"] for row in wanted if row["offset"] not in covered]
        assert wanted and missing == []


@pytest.mark.parametrize("compiler", COMPILERS)
def test_a_function_that_is_only_called_through_a_table(compiled, compiler):
    # The struct comes from a call through a pointer. Its type says which globals it can be.
    assert fields(compiled[compiler], "open_plant") == {("first", "last", "write", False),
                                                        ("second", "last", "write", False)}
    table = {row["path"] for row in compiled[compiler] if row["function_name"] == "call_handler"
             and row["global_name"] == "handlers"}
    assert table == {"[*].open"}


def test_without_symbols_every_use_has_an_address():
    records = load("compiled-stripped.jsonl")
    blocks = [{"start": "00401000", "end": "00401795", "loaded": True, "execute": True},
              {"start": "00402000", "end": "00408047", "loaded": True, "execute": False}]
    rows = join(records, blocks=blocks)
    # The linker of Rocky 8 puts constants into the segment of the code.
    constants = dict(blocks[1], name=".rodata", execute=True)
    assert join(records, blocks=[blocks[0], constants]) == rows
    # With a function in it, or under another name, it is code.
    inside = dict(next(record for record in records if record["kind"] == "function"), id="function:00407000", memory=None)
    code = join(records, blocks=[blocks[0], dict(constants, name=".text")])
    assert len(code) < len(rows) and join([*records, inside], blocks=[blocks[0], constants]) == code
    known = join(load("compiled-gcc.jsonl"))
    entries = {row["function"]: row["function_name"] for row in known}
    # Where Ghidra has no data, the row has an address and no global.
    assert {row["global"] is None for row in rows} == {True, False}
    found = {(entries.get(row["function"]), int(row["address"], 16) + by) for row in rows for by in range(row["width"])}
    # Only a table has the address of this one, so without symbols Ghidra has no function there.
    listed = {item["id"] for item in records if item["kind"] == "function"}
    assert entries.keys() - listed - {None} == {
        row["function"] for row in known if row["function_name"] == "open_plant"}
    for row in known:
        # Only its name says what memset does with an address.
        if row["function"] in listed and "passed_to" not in row and row["access_kind"] in ("read", "write") and not row["indexed"] and row["method"] == "direct":
            assert (row["function_name"], int(row["address"], 16)) in found


def test_an_address_outside_the_data():
    blocks = [{"start": "00004000", "end": "00004fff", "loaded": True, "execute": False},
              {"start": "00001000", "end": "00001fff", "loaded": True, "execute": True}]
    code = access(0x1800, steps=[4])
    before = access(0x3f00, steps=[8], at="00001004")
    unlisted = access(0x4800, at="00001008")
    end = access(0x4040, at="0000100c")
    rows = join([number("00004000", "table", 64), function("00001000", "start", accesses=[code, before, unlisted, end])],
                blocks=blocks)
    # A table in the code itself is not a global.
    assert [(row["address"], row["global"], row["possible"]) for row in rows] == [
        ("00003f00", None, True), ("00004040", None, False), ("00004800", None, False)]


def test_only_the_first_of_many_possible_globals_get_rows():
    def struct(place):
        address = f"{0x4000 + place * 16:08x}"
        return [{**number(address, f"unit_{place}", 16), "typed": True,
                 "structs": [{"type": "/unit", "path": "", "offset": 0, "length": 16, "arrays": []}]},
                {"kind": "global_fields", "id": "global_fields:" + address, "name": f"unit_{place}",
                 "status": "complete", "address": address, "references": [],
                 "rows": [{"key": f"{address}+0x4/4", "offset": 4, "length": 4, "bit_offset": None, "bit_size": None,
                           "views": [{"path": "speed"}]}]}]
    pointer = {"kind": "parameter", "index": 0, "type": "/unit", "type_offset": 0}
    rows = join([item for place in range(20) for item in struct(place)]
                + [function("00001000", "start", accesses=[access(4, base=pointer)], called=False)])
    assert len(rows) == global_access.MAX_HOMES
    assert {row["could_be_count"] for row in rows} == {19}
    assert {(row["struct"], row["struct_offset"], row["path"]) for row in rows} == {("/unit", 4, "speed")}


def test_a_table_that_ghidra_did_not_find():
    blocks = [{"start": "00004000", "end": "00004fff", "loaded": True, "execute": False}]
    start = function("00001000", "start", accesses=[
        access(0, base={"kind": "loaded", "from": {"kind": "global", "offset": 0x4800, "anchor": 0x4800, "loop": False,
                                                   "steps": [8]}}, kind="write")])
    start["memory"]["tables"] = [{"offset": 0x4800, "step": 8, "values": [0x4000, 0x4010]}]
    rows = join([number("00004000", "table", 64), start], blocks=blocks)
    # Nothing says where the table ends.
    assert [(row["global_name"], row["offset"], row["others"]) for row in rows] == [
        ("table", 0, True), ("table", 16, True)]


def test_a_stored_pointer_to_new_memory_is_open():
    pointer = {"kind": "loaded", "from": {"kind": "global", "offset": 0x4000, "anchor": 0x4000, "loop": False,
                                          "steps": []}}
    known = {**passed({"kind": "global"}, 0x4010, None), "use": "stored", "callee": None,
             "to": [{"kind": "global", "offset": 0x4000, "anchor": 0x4000, "loop": False, "steps": []}]}
    write = access(0x4000, kind="write", width=8)
    reader = function("00001200", "reader", accesses=[access(4, base=pointer)])
    records = [number("00004000", "table", 64), reader,
               function("00001000", "start", accesses=[write], addresses=[known])]
    [row] = [row for row in join(records) if row["function_name"] == "reader"]
    assert (row["offset"], row["others"], row["possible"]) == (0x14, False, False)
    records.append(function("00001100", "allocate", accesses=[access(0x4000, kind="write", width=8, at="00001104")]))
    [row] = [row for row in join(records) if row["function_name"] == "reader"]
    assert (row["offset"], row["others"], row["possible"]) == (0x14, True, True)


def test_a_known_reference_is_kept_beside_other_uses():
    fields_of = {"kind": "global_fields", "id": "global_fields:00004000", "name": "table", "status": "complete",
                 "address": "00004000", "rows": [], "references": [
                     {"offset": offset, "function": "00001000", "from": f"0000102{index}", "type": "DATA"}
                     for index, offset in enumerate((16, 32))]}
    rows = join([number("00004000", "table", 64), fields_of,
                 function("00001000", "start", accesses=[access(0x4010, kind="write")])])
    assert [(row["offset"], row["method"], row["possible"]) for row in rows] == [
        (16, "direct", False), (32, "reference", True)]


def test_a_very_long_array_of_pointers_is_read_quickly():
    base = {"kind": "loaded", "from": {"kind": "global", "offset": 0x100000, "anchor": 0x100000, "loop": False,
                                       "steps": [8]}}
    rows = join([number("00100000", "heap", 400_000_000)]
                + [function(f"{0x1000 + index * 16:08x}", f"reader_{index}", accesses=[access(0, base=base)])
                   for index in range(20)])
    assert rows == []


def test_what_a_library_function_reads_and_writes():
    call = {**passed({"kind": "global"}, 0x4000, "00001100", 1), "constant_arguments": {"2": 32}}
    rows = join([number("00004000", "table", 64), function("00001000", "start", addresses=[call]),
                 function("00001100", "read")])
    assert {(row["access_kind"], row["width"]) for row in rows} == {("addr", 1), ("write", 32)}


def test_an_index_can_mean_the_next_array():
    def array(place, name):
        return {"key": f"00004000+0x{place:x}/40", "offset": place, "length": 40, "bit_offset": None,
                "bit_size": None, "views": [{"path": name, "array": {"first": 0, "elements": 10, "element_length": 4}}]}
    records = [{**number("00004000", "table", 88), "typed": True, "structs": []},
               {"kind": "global_fields", "id": "global_fields:00004000", "name": "table", "status": "complete",
                "address": "00004000", "references": [], "rows": [array(0, "before"), array(40, "list")]},
               function("00001000", "start", accesses=[
                   access(0x4000, steps=[4]), access(0x401c, steps=[4], at="00001004"),
                   access(0x4030, steps=[4], at="00001008")])]
    # before[i], then before[i + 7] or list[i - 3], then list[i + 2]
    assert [(row["path"], row["offset"], row["possible"]) for row in join(records)] == [
        ("before[*]", 0, False), ("before[*]", 28, True), ("list[*]", 40, True), ("list[*]", 48, False)]


def test_a_table_with_a_known_length_has_all_its_pointers():
    base = {"kind": "loaded", "from": {"kind": "global", "offset": 0x4800, "anchor": 0x4800, "loop": False,
                                       "steps": [8]}}
    start = function("00001000", "start", accesses=[access(0, base=base, kind="write")])
    # The exporter stopped at the first empty place.
    start["memory"]["tables"] = [{"offset": 0x4800, "step": 8, "values": [0x4000, 0]}]
    table = {"kind": "global_fields", "id": "global_fields:00004800", "name": "devices", "status": "complete",
             "address": "00004800", "references": [], "rows": [],
             "pointers": [{"offset": 0, "address": "00004000"}, {"offset": 24, "address": "00004010"}]}
    devices = {**number("00004800", "devices", 32), "length_from": "symbol"}
    rows = join([number("00004000", "table", 64), devices, table, start])
    assert [(row["offset"], row["others"]) for row in rows if row["function_name"]] == [(0, False), (16, False)]


def test_an_index_before_data_without_a_length():
    # emp[i - 1].high: the sum starts in the data before it, and the code names the list.
    before = access(0x3ffc, steps=[8], anchor=0x4000)
    rows = join([number("00003ff0", "other", 16), number("00004000", "list", 4), number("00004004", "part", 4),
                 function("00001000", "start", accesses=[before])])
    assert [(row["global_name"], row["offset"], row["possible"]) for row in rows] == [("part", 0, True)]


def test_a_reference_to_the_end_of_an_array_is_not_a_use():
    node = {"kind": "global_fields", "id": "global_fields:00004040", "name": "node", "status": "complete",
            "address": "00004040", "rows": [],
            "references": [{"offset": 0, "function": "00001000", "from": "00001004", "type": "DATA"}]}
    length = {"length_from": "symbol"}
    rows = join([{**number("00004000", "table", 64), **length}, {**number("00004040", "node", 24), **length}, node,
                 function("00001000", "start", accesses=[access(0x4008, steps=[8])])])
    assert [(row["global_name"], row["offset"], row["method"]) for row in rows] == [
        ("table", 8, "direct"), ("node", 0, "reference")]


def test_a_read_that_the_decompiled_code_leaves_out():
    fields_of = {"kind": "global_fields", "id": "global_fields:00004000", "name": "table", "status": "complete",
                 "address": "00004000", "rows": [],
                 "references": [{"offset": 0, "function": "00001000", "from": "00001004", "type": "READ"}]}
    rows = join([number("00004000", "table", 64), fields_of,
                 function("00001000", "start", accesses=[access(0x4000, kind="write")])])
    assert {(row["access_kind"], row["method"]) for row in rows} == {("write", "direct"), ("read", "reference")}


def _at(address, name, points_to=0):
    """A pointer in the program, as two records."""
    row = {"key": f"{address:016x}+0x0/8", "offset": 0, "length": 8, "bit_offset": None, "bit_size": None,
           "views": [{"path": "", "type": "/void *", "type_class": "pointer",
                      **({"value": {"address": f"{points_to:016x}"}} if points_to else {})}]}
    return [{"kind": "global", "id": f"global:{address:016x}", "name": name, "status": "complete", "address": f"{address:016x}",
             "label": name, "length": 8, "typed": True, "length_from": "data", "inside": None, "fields_left_out": None,
             "long_arrays": [], "structs": []},
            {"kind": "global_fields", "id": f"global_fields:{address:016x}+0-8", "name": name, "status": "complete",
             "address": f"{address:016x}", "references": [], "rows": [row]}]


@pytest.mark.parametrize("start", [0, 0xffffffff80000000])
def test_a_kernel_in_the_upper_half_has_its_globals(start):
    first, second = start + 0x3000, start + 0x3100
    # Java writes the address as a signed number.
    signed = first - (1 << 64) if start else first
    place = {"offset": signed, "anchor": signed, "steps": [], "loop": False, "width": 8, "kind": "write", "certain": True,
             "others": False}
    walk = {"next": {"at": signed, "links": [[0, 0]]}}
    functions = [{"kind": "function", "id": f"function:{start + number:016x}", "name": name, "status": "complete", "callers": [],
                  "thunk_final_target": None, "memory": {"status": "complete", "unknown_bases": 0, "addresses": [], "accesses": [
                      {"instruction": f"{start + number:016x}", "base": {"kind": "global", **more}, **place}]}}
                 for number, name, more in ((0x1000, "one", {}), (0x1100, "all", walk))]
    blocks = [{"start": f"{start + 0x3000:016x}", "end": f"{start + 0x3fff:016x}", "execute": False, "loaded": True}]
    rows = join(_at(first, "first", second) + _at(second, "second") + functions, blocks=blocks)
    assert {(row["function_name"], row["global_name"], row["possible"]) for row in rows if row["function"]} == {
        ("one", "first", False), ("all", "first", True), ("all", "second", True)}


KERNEL = 0xffffffff81003000


@pytest.mark.parametrize("given, wanted", [
    ({"offset": KERNEL - (1 << 64), "anchor": KERNEL - (1 << 64)}, {"offset": KERNEL, "anchor": KERNEL}),
    # An index before a list at the start of memory.
    ({"offset": -8, "anchor": 16}, {"offset": -8, "anchor": 16}),
    # An index that starts at 8, to which the address was added.
    ({"offset": KERNEL + 8 - (1 << 64), "anchor": 8}, {"offset": KERNEL + 8, "anchor": 8}),
    ({"offset": 0x403000, "anchor": -8}, {"offset": 0x403000, "anchor": -8}),
    ({"offset": 0, "next": {"at": -8, "links": [[-8, 0]]}}, {"offset": 0, "next": {"at": -8, "links": [[-8, 0]]}}),
    # An index that starts 4000 structs of 24 bytes before the list.
    ({"offset": KERNEL - 0x17708 - (1 << 64), "anchor": KERNEL - (1 << 64)}, {"offset": KERNEL - 0x17708, "anchor": KERNEL}),
    # The start of a list can lie just before the first block.
    ({"offset": KERNEL - 0x3010 - (1 << 64)}, {"offset": KERNEL - 0x3010}),
])
def test_which_numbers_of_a_kernel_are_addresses(given, wanted):
    blocks = [{"start": f"{KERNEL - 0x3000:016x}", "end": f"{KERNEL + 0xfff:016x}", "execute": False, "loaded": True}]
    item = {"base": {"kind": "global"}, **given}
    global_access._unsigned([item], *global_access.Join(blocks=blocks).high)
    assert item == {"base": {"kind": "global"}, **wanted}


def test_a_block_at_the_very_top_leaves_low_addresses_alone():
    blocks = [{"start": "ffffffffffff0000", "end": "ffffffffffffffff", "execute": False, "loaded": True}]
    item = {"base": {"kind": "global"}, "offset": 0x1008, "anchor": 0x1000}
    global_access._unsigned([item], *global_access.Join(blocks=blocks).high)
    assert (item["offset"], item["anchor"]) == (0x1008, 0x1000)


def test_a_program_in_the_lower_half_has_no_signed_addresses():
    blocks = [{"start": "00400000", "end": "00403fff", "execute": False, "loaded": True}]
    assert global_access.Join(blocks=blocks).high is None


@pytest.mark.parametrize("more", [{"steps": []}, {"steps": [8], "loop": True}])
def test_an_index_with_the_address_of_a_kernel_list_added_names_the_list(more):
    place = {"offset": KERNEL + 8 - (1 << 64), "anchor": 8, "loop": False, "width": 8, "kind": "write",
             "certain": True, "others": False, **more}
    function = {"kind": "function", "id": f"function:{KERNEL - 0x2000:016x}", "name": "one", "status": "complete", "callers": [],
                "thunk_final_target": None, "memory": {"status": "complete", "unknown_bases": 0, "addresses": [], "accesses": [
                    {"instruction": f"{KERNEL - 0x2000:016x}", "base": {"kind": "global"}, **place}]}}
    blocks = [{"start": f"{KERNEL:016x}", "end": f"{KERNEL + 0xfff:016x}", "execute": False, "loaded": True}]
    rows = join(_at(KERNEL + 8, "list") + [function], blocks=blocks)
    assert {(row["function_name"], row["global_name"]) for row in rows if row["function"]} == {("one", "list")}
