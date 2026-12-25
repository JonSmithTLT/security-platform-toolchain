"""Which functions use which fields of allocated memory that a global points to. See tests/fixtures/global-access."""

import copy
import json
import random
import time
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands.ghidra_reader import global_access, pointer_access

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/global-access"
SCHEMA = Draft7Validator(json.loads((ROOT / "schemas/ghidra-pointer-access.schema.json").read_bytes()))


def load(name):
    return [json.loads(line) for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()]


def join(records, tick=lambda *_: None, pointer_size=8):
    joined = global_access.Join(pointer_size=pointer_size)
    for item in records:
        joined.add(copy.deepcopy(item))
    joined.rows()
    rows = pointer_access.rows(joined, tick)
    for row in rows:
        SCHEMA.validate(row)
    return rows


def uses(rows, function):
    return {(row["name"], row["access_kind"], row["possible"]) for row in rows if row["function_name"] == function}


@pytest.fixture(scope="module")
def typed():
    return join(load("behind.jsonl"))


@pytest.mark.parametrize("function,expected", [
    ("by_name", {("station->port", "read", False)}),
    ("set_name", {("station->port", "write", False)}),
    ("by_parameter", {("station->mode", "write", False)}),
    ("by_getter", {("station->mode", "read", False), ("station->mode", "write", False)}),
    ("through_two", {("station->backup", "read", False), ("station->backup->port", "read", False)}),
    ("by_index", {("station->channels[*].rate", "read", False)}),
    ("by_two_pointers", {("station->channels[*].latest", "read", False),
                         ("station->channels[*].latest->value", "read", False)}),
    ("calls_field_address", {("station->channels[2].rate", "addr", False)}),
    ("field_address", {("station->channels[2].rate", "write", False)}),
    ("walk", {("station->history", "read", False), ("station->history->value", "read", False),
              ("station->history->next", "read", False)}),
    ("library", {("station->title[0]", "write", False)}),
    ("either", {("station->channels[0].rate", "read", True), ("spare->rate", "read", True)}),
    ("calls_parse", {("station->packet", "read", False)}),
])
def test_each_way_to_reach_a_field(typed, function, expected):
    assert uses(typed, function) == expected


def test_a_loop_with_a_pointer_to_the_link_reaches_the_first_and_the_next_elements(typed):
    names = {name for name, _, _ in uses(typed, "drop")}
    assert {"station->history", "station->history->value", "station->history->next",
            "station->history->next->value"} <= names


def test_a_function_that_calls_itself_for_a_later_byte_gets_one_name(typed):
    # Each call moves the pointer. Without care every sum of the moves would be a row.
    assert {name for name, _, _ in uses(typed, "parse")} == {"station->packet[*]"}


def test_no_row_for_a_struct_that_is_not_behind_a_global(typed):
    # by_known reads a pointer whose target is a global: global_access has that.
    assert not uses(typed, "by_known") and not uses(typed, "unrelated")
    assert {row["pointer"]["global_name"] for row in typed} == {"station", "spare"}


def test_what_a_library_function_does_is_a_use(typed):
    [row] = [row for row in typed if row["function_name"] == "library"]
    # The compiler made one write of this copy.
    assert (row["offset"], row["width"]) == (6, 8) and "passed_to" not in row
    rows = {row["access_kind"]: row for row in typed if row["function_name"] == "copy_text"}
    assert rows.keys() == {"addr", "write"} and rows["write"]["passed_to"] == rows["addr"]["passed_to"] == "strncpy"
    assert rows["write"]["name"] == "station->title[0]" and "length is not known" in rows["write"]["note"]


def test_one_instruction_or_copy_can_use_many_fields(typed):
    written = {name for name, kind, _ in uses(typed, "reset") if kind == "write"}
    assert {"station->mode", "station->port", "station->title[0]", "station->channels[0].rate",
            "station->channels[3].latest", "station->packet", "station->on", "station->level",
            "station->counts[0]"} <= written
    assert uses(typed, "two_at_once") == {("station->mode", "write", False), ("station->port", "write", False)}


def test_a_loop_that_clears_a_struct_says_that_its_end_is_not_known(typed):
    rows = {row["name"]: row for row in typed if row["function_name"] == "reset"}
    assert not rows["station->mode"]["possible"] and rows["station->packet"]["possible"]
    assert "A loop starts here" in rows["station->packet"]["note"]


def test_bit_fields_in_the_same_bytes_are_both_possible(typed):
    # The code says only which bytes it changes.
    assert {("station->on", "write", True), ("station->level", "write", True)} <= uses(typed, "set_level")


def test_without_types_the_offsets_say_the_same(typed):
    """The same program without symbols: the same functions use the same bytes."""
    def places(rows, entries):
        # Without types a loop is one row with its steps, and one instruction is one row for all of its bytes.
        return {(entries[row["function"]], tuple(one["offset"] for one in row["way"]), row["offset"],
                 row["access_kind"]) for row in rows if row["function"] in entries
                and row["function"] not in loops}

    plain = join(load("behind-stripped.jsonl"))
    loops = {row["function"] for row in typed if row["function_name"] in ("parse", "reset")}
    entries = {row["function"]: row["function"] for row in typed}
    with_names = places(typed, entries)
    assert with_names and with_names <= places(plain, entries)
    assert all(row["path"] is None and row["name"] is None or row["struct"] for row in plain)


@pytest.mark.parametrize("name", ["behind.jsonl", "traps.jsonl", "behind-stripped.jsonl"])
def test_the_rows_do_not_depend_on_the_order_of_the_records(name):
    records = load(name)
    rows = join(records)
    assert join(reversed(records)) == rows
    for seed in range(4):
        random.Random(seed).shuffle(records)
        assert join(records) == rows


def test_a_value_through_three_calls_is_certain():
    def function(at, name, callee, base):
        item = {"instruction": at, "use": "passed", "callee": callee, "argument": 0, "base": base, "offset": 0,
                "steps": [], "anchor": 0, "loop": False, "certain": True, "others": False, "constant_arguments": {}}
        return {"kind": "function", "id": "function:" + at, "name": name, "status": "complete", "callers": [1],
                "memory": {"status": "complete", "accesses": [], "addresses": [item] if callee else [], "tables": [],
                           "open_arguments": [], "open_result": False}}
    state = {"kind": "global", "id": "global:9000", "name": "state", "address": "9000", "status": "complete",
             "label": "state", "length": 8, "length_from": "data", "typed": False, "structs": [], "long_arrays": [],
             "inside": None, "data_type": {"name": "undefined8", "path": "/undefined8", "size": 8}}
    given = {"kind": "parameter", "index": 0}
    records = [state, function("1000", "low", None, None), function("2000", "mid", "1000", given),
               function("3000", "top", "2000", {"kind": "loaded", "from": {
                   "kind": "global", "offset": 0x9000, "steps": [], "anchor": 0x9000, "loop": False}})]
    records[1]["memory"]["accesses"] = [{"instruction": "1004", "kind": "write", "width": 4, "base": given, "offset": 8,
                                         "steps": [], "anchor": 0, "loop": False, "certain": True, "others": False}]
    [row] = [row for row in join(records) if row["function_name"] == "low"]
    assert (row["offset"], row["possible"], row["others"]) == (8, False, False)


def test_unions_in_unions_without_a_field_take_no_time():
    records = {"/u0": (8, [{"name": None, "offset": 0, "size": 8, "type": {"path": "/int"}}])}
    for depth in range(1, 45):
        records[f"/u{depth}"] = 8, [{"name": name, "offset": 0, "size": 8, "type": {"path": f"/u{depth - 1}"}}
                                    for name in "ab"]
    types = pointer_access._Types(records)
    assert not list(types.members("/u44", 0, 8)) and types.looked <= pointer_access.MAX_LOOKED + 45


def test_types_that_no_compiler_makes_are_left_out():
    def struct(inner, count=""):
        return 8, [{"name": "x", "offset": 0, "size": 8, "type": {"path": inner + count}}]
    records = {"/self": struct("/self"), "/array": struct("/array", "[2]"), "/a": struct("/b"), "/b": struct("/a"),
               "/digits": struct("/int", "[" + "9" * 6000 + "]"), "/good": struct("/int")}
    records.update({f"/n{depth}": struct(f"/n{depth - 1}" if depth else "/int") for depth in range(3000)})
    types = pointer_access._Types(records)
    assert types.known("/good") and types.known("/n10") and not types.known("/n2999")
    for kind in records:
        assert len(list(types.members(kind, 0, 8))) <= 1


def test_a_function_with_a_gap_gives_no_rows_and_no_failure():
    records = load("behind.jsonl")
    for item in records:
        if item["name"] == "by_name":
            item["status"] = "timed_out"
    assert not uses(join(records), "by_name")


def test_the_globals_come_first():
    with pytest.raises(ValueError):
        pointer_access.rows(global_access.Join())


def test_it_shows_that_it_goes_on():
    ticks = []
    join(load("behind.jsonl"), lambda *count: ticks.append(count))
    assert len(ticks) > 20
    counts = [count for count in ticks if count]
    total = counts[0][1]
    # Once through all functions.
    assert counts == [(at, total) for at in range(total)]


def test_a_loop_between_a_first_and_a_last_word_ends_there():
    def write(offset, steps=(), base="a", kind="write"):
        return {"offset": offset, "width": 8, "steps": list(steps), "base": base, "kind": kind}
    loop = write(1024, [8])
    assert pointer_access._filled(loop, [write(1016), loop, write(1112)]) == 96
    # Without the first word, or with no word after it, the end is not known.
    assert pointer_access._filled(loop, [loop, write(1112)]) is None
    assert pointer_access._filled(loop, [write(1016), loop]) is None
    assert pointer_access._filled(loop, [write(1016, base="b"), loop, write(1112)]) is None


@pytest.fixture(scope="module")
def traps():
    return join(load("traps.jsonl"))


def test_two_pointers_at_the_same_offset_are_not_a_list(traps):
    assert uses(traps, "set_size") == {("chain->next", "read", False), ("chain->next->next", "read", False),
                                       ("chain->next->next->size", "write", False)}


def test_two_functions_that_move_a_pointer_for_each_other_come_to_an_end(traps):
    rows = [row for row in traps if row["function_name"] in ("back", "back_other")]
    assert rows and len(rows) < 8 * pointer_access.MAX_TARGETS
    assert all(row["others"] for row in rows)


def test_a_copy_over_many_elements_gets_a_few_rows_and_one_for_the_rest(traps):
    rows = [row for row in traps if row["function_name"] == "clear_large" and row["access_kind"] == "write"]
    assert len(rows) == pointer_access.MAX_FIELDS + 1
    assert rows[1]["name"] == "large->items[0].id" and not rows[1]["possible"]
    assert rows[-1]["name"] is None and rows[-1]["possible"]
    assert rows[-1]["offset"] + rows[-1]["width"] == 1 << 20


@pytest.mark.parametrize("function,expected", [
    # Any register, not only the first.
    ("set_register", {(f"device->{name}", "write", True) for name in ("control", "status", "data", "line")}),
    ("set_whole", {(f"tagged->number.{name}", "write", True) for name in ("whole", "real", "half.low", "half.high")}),
    ("third_part", {("message->parts[3].count", "read", False)}),
    ("any_part", {("message->parts[*].count", "read", False)}),
    ("show_total", set()),
    ("set_second", {("queue->head", "read", False), ("queue->head->next", "read", False),
                    ("queue->head->next->value", "write", False)}),
    # The rows of the first element stand for all.
    ("sum", {("queue->head", "read", False), ("queue->head->next", "read", False),
             ("queue->head->value", "read", False)}),
    ("in_first", {("arrays->names[4]", "read", True), ("arrays->before[*]", "read", True)}),
    ("in_second", {("arrays->before[3]", "read", True), ("arrays->list[*]", "read", True)}),
    ("far_before", {("arrays->before[1]", "read", True), ("arrays->list[*]", "read", True)}),
    # The index could also mean the field after the array.
    ("in_table", {("tables->used", "read", True), ("tables->cells[*]", "read", True), ("tables->after", "read", True)}),
    ("third_item", {("items[2].count", "read", True)}),
    ("set_either", {("either->count", "write", True)}),
])
def test_what_is_easy_to_get_wrong(traps, function, expected):
    assert uses(traps, function) == expected


def test_a_global_that_a_pointer_can_have_is_only_possible():
    joined = global_access.Join()
    for item in load("traps.jsonl"):
        joined.add(item)
    [row] = [row for row in joined.rows() if row["function_name"] == "set_either" and row["global_name"] == "fixed"]
    assert row["possible"] and row["others"]


@pytest.mark.parametrize("name,size,more", [
    ("traps.jsonl", 8, set()),
    # Without types nothing says that this one means the first member.
    ("traps-32.jsonl", 4, {(-8, "read", (4,), False)})])
def test_a_place_before_the_pointer_has_a_negative_offset(name, size, more):
    rows = join(load(name), pointer_size=size)
    before = {(row["offset"], row["access_kind"], tuple(row["steps"]), row["possible"]) for row in rows
              if row["offset"] < 0 and not row["others"]}
    assert before == {(-4, "write", (), False), (-4, "read", (8,), False)} | more
    assert all(abs(row["offset"]) < 1 << 21 for row in rows)


def test_structs_in_structs_do_not_multiply():
    records = {"/s0": (4, [{"name": "n", "offset": 0, "size": 4, "type": {"path": "/int"}}])}
    for depth in range(1, 40):
        half = 4 << depth - 1
        records[f"/s{depth}"] = (2 * half, [{"name": name, "offset": at, "size": half,
                                             "type": {"path": f"/s{depth - 1}"}} for name, at in (("a", 0), ("b", half))])
    found = pointer_access._Types(records).members("/s39", 0, 4 << 39)
    assert [next(found)[0] for _ in range(100)] == list(range(0, 400, 4))


def test_members_without_a_name_count_as_work():
    unnamed = {"name": None, "offset": 0, "size": 8, "type": {"path": "/undefined8"}}
    many = {"name": "all", "offset": 0, "size": 8 << 24, "type": {"path": f"/one[{1 << 24}]"}}
    types = pointer_access._Types({"/one": (8, [unnamed]), "/many": (8 << 24, [many])})
    start = time.monotonic()
    assert list(types.members("/many", 0, 8 << 24)) == []
    assert time.monotonic() - start < 5 and types.looked > pointer_access.MAX_LOOKED


@pytest.mark.parametrize("function, expected", [
    ("defaults", {"settings->port", "settings->keep[2]"}),
    ("limit_to", {"settings->limit", "settings->keep[1]"}),
    ("main", {"settings->name", "settings->port", "settings->limit", *(f"settings->keep[{index}]" for index in range(4))}),
    ("before_and_after", {"state->mode", "state->count"}),
    ("after", {"made->mode", "made->count"}),
    # The other of the two is never saved.
    ("one_of_two", {"made->mode"}),
    ("push", {"state->entries->value", "state->entries->next"}),
    ("adopt", {"state->settings->port"}),
])
def test_memory_that_a_function_fills_and_saves_has_the_name_of_the_pointer(function, expected):
    # The pointers themselves are read from memory, so those rows are certain. The others are not.
    assert {name for name, kind, possible in uses(join(load("saved.jsonl")), function) if possible} == expected
    assert {kind for _, kind, _ in uses(join(load("saved.jsonl")), function)} - {"read"} == {"write"}


def test_filled_memory_has_the_same_places_without_types():
    def places(name):
        return {(row["pointer"]["address"], json.dumps([one["offset"] for one in row["way"]]), row["offset"],
                 row["function"]) for row in join(load(name))}
    typed, stripped = places("saved.jsonl"), places("saved-stripped.jsonl")
    # Without types, nothing says how far the struct in the frame of main goes.
    main = next(item["id"] for item in load("saved.jsonl") if item["name"] == "main")
    assert {place for place in stripped if place[3] != main} == {place for place in typed if place[3] != main}


def test_memory_saved_in_itself_ends():
    records = load("saved.jsonl")
    push = next(item for item in records if item["name"] == "push")
    [own] = [item for item in push["memory"]["addresses"] if item["use"] == "stored" and item["base"]["kind"] == "result"]
    own["to"].append({"kind": "result", "function": own["base"]["function"], "call": own["base"]["call"], "offset": 0,
                      "steps": [], "anchor": 0, "loop": False})
    assert uses(join(records), "push") >= {("state->entries->value", "write", True)}


def test_memory_linked_in_many_ways_is_named_in_a_moment():
    # Fourteen new structs, each with a pointer to all others, and one of them in the global.
    records = load("saved.jsonl")
    push = next(item for item in records if item["name"] == "push")
    [own] = [item for item in push["memory"]["addresses"] if item["use"] == "stored" and item["base"]["kind"] == "result"]
    near = {"steps": [], "loop": False}
    bases = [{**own["base"], "call": f"{number:08x}"} for number in range(14)]
    push["memory"]["addresses"] = [
        {**own, "base": bases[0]},
        *({**own, "base": base, "to": [{**other, **near, "offset": 8 * index, "anchor": 8 * index}
                                       for other in bases if other != base]} for index, base in enumerate(bases))]
    start = time.monotonic()
    assert join(records)
    assert time.monotonic() - start < 10


def test_saving_a_known_pointer_again_leaves_its_rows_certain():
    records = load("saved.jsonl")
    push = next(item for item in records if item["name"] == "push")
    # state->entries = fresh becomes made->... = state->entries: the value has a name already.
    before = uses(join(records), "push")
    [read] = [item for item in push["memory"]["accesses"] if item["kind"] == "read" and item["base"]["kind"] == "loaded"]
    [own] = [item for item in push["memory"]["addresses"] if item["use"] == "stored" and item["base"]["kind"] == "result"]
    push["memory"]["addresses"].append({**own, "base": read["base"], "offset": 0})
    assert {row for row in before if not row[2]} <= uses(join(records), "push")
