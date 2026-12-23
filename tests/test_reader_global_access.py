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
            for row in rows if row["function_name"] == function}


@pytest.fixture(scope="module")
def cases():
    return join(load("cases.jsonl"))


@pytest.mark.parametrize("function,expected", [
    ("by_name", {("main_plant", "mode", "write", "direct"), ("main_plant", "limits[2].high", "rmw", "direct")}),
    ("by_parameter", {("main_plant", "mode", "write", "alias"), ("copy", "mode", "write", "alias")}),
    ("calls_by_parameter", {("main_plant", "", "addr", "direct"), ("copy", "", "addr", "direct")}),
    ("nobody_calls", {("main_plant", "limits[1].low", "write", "type")}),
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
    ("walk", {("main_plant", "limits[*].low", "write", "direct")}),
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
    [row] = [row for row in cases if row["function_name"] == "nobody_calls"]
    assert row["could_be"] == ["spare[*]", "copy"] and row["stored_value"] == 4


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
    [walk] = [row for row in rows if row["function_name"] == "walk"]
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


def passed(base, offset, callee, argument=0):
    return {"instruction": "00001000", "base": base, "offset": offset, "steps": [], "certain": True, "use": "passed",
            "points_to": None, "callee": callee, "argument": argument, "constant_arguments": {}}


def test_a_function_that_calls_itself_with_the_next_address_ends():
    first = {"kind": "parameter", "index": 0}
    read = {"instruction": "00001004", "base": first, "offset": 0, "steps": [], "certain": True, "width": 4,
            "kind": "read"}
    rows = join([number("00004000", "table", 4096),
                 function("00001000", "start", addresses=[passed({"kind": "global"}, 0x4000, "00001100")]),
                 function("00001100", "next", accesses=[read], addresses=[passed(first, 8, "00001100")])])
    found = [row for row in rows if row["function_name"] == "next" and row["access_kind"] == "read"]
    assert 1 < len(found) <= global_access.MAX_TARGETS and all(row["others"] for row in found)
    assert [row["offset"] for row in found[:3]] == [0, 8, 16]


def test_a_value_passes_through_a_thunk_and_several_functions():
    first = {"kind": "parameter", "index": 0}
    thunk = function("00001200", "thunk")
    thunk["thunk_final_target"] = {"address": "00001300"}
    write = {"instruction": "00001304", "base": first, "offset": 4, "steps": [], "certain": True, "width": 4,
             "kind": "write", "stored_value": 1}
    rows = join([number("00004000", "table", 64),
                 function("00001000", "start", addresses=[passed({"kind": "global"}, 0x4010, "00001100")]),
                 function("00001100", "middle", addresses=[passed(first, 8, "00001200")]), thunk,
                 function("00001300", "end", accesses=[write])])
    [row] = [row for row in rows if row["function_name"] == "end"]
    assert (row["offset"], row["method"], row["possible"], row["others"]) == (0x1c, "alias", False, False)


def test_a_wide_read_and_a_write_past_the_end():
    whole = {"instruction": "00001000", "base": {"kind": "global"}, "offset": 0x4000, "steps": [], "certain": True,
             "width": 32, "kind": "write"}
    rows = join([number("00004000", "table", 8), function("00001000", "start", accesses=[whole])])
    assert [(row["offset"], row["width"]) for row in rows] == [(0, 8)]
    assert join([]) == []
