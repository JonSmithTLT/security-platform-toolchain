"""Score the p-code reader on recorded replies, and check that it says so where it cannot know."""

import copy
import json
import os
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

import pytest

from commands.ghidra_reader import pcode
from commands.ghidra_reader.pcode import Access, Address
from commands.ghidra_reader.wire import ProtocolError


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "tests/fixtures/reader-pcode"
FIELDS = json.loads((SAMPLES / "fields.json").read_text(encoding="utf-8"))
GS_KEY = json.loads((ROOT / "tests/fixtures/global-struct/access_key.json").read_text(encoding="utf-8"))
SPACES = {"const": "const", "reg": "register", "uniq": "unique", "ram": "ram", "stack": "stack",
          "var": "VARIABLE"}
LIBRARY = [(0x100000, 0x100fe3), (0x301df8, 0x302037), (0x302040, 0x48217f)]
GLOBAL, STACK, UNKNOWN = ("global",), ("stack",), ("unknown",)
P0, P1, P2, P3 = (("register", n) for n in range(4))


# Samples: one line for each operation. The README next to them has the format.

def varnode(text):
    space, offset, size = text.split(":")
    size, _, group = size.partition("g")
    return {"space": SPACES[space], "offset": offset, "size": int(size.rstrip("t")),
            "is_addrtied": size.endswith("t"), "merge_group": int(group or 0)}


def operation(line):
    site, text = line.split(" ", 1)
    output, found, text = text.rpartition(" = ")
    name, *inputs = text.split()
    return {"mnemonic": name, "seq": {"address": site}, "inputs": [varnode(text) for text in inputs],
            **({"output": varnode(output)} if found else {})}


def reply(text):
    blocks = []
    for line in filter(None, map(str.strip, text.splitlines())):
        if line.startswith("block "):
            _, start, stop = line.split()
            blocks.append({"start": {"address": start}, "stop": {"address": stop}, "pcodes": []})
        else:
            blocks[-1]["pcodes"].append(operation(line))
    return {"basic_blocks": blocks}


def sample(name):
    """{function: (reply, number of argument registers)}"""
    out = {}
    for part in (SAMPLES / (name + ".txt")).read_text(encoding="utf-8").split("function ")[1:]:
        head, body = part.split("\n", 1)
        function, _, registers = head.split()
        out[function] = reply(body), int(registers)
    return out


def library(function, name="px-o2"):
    recorded, registers = sample(name)[function]
    return pcode.read(recorded, LIBRARY, registers)


def read(text, registers=6):
    return pcode.read(reply(text), LIBRARY, registers)


def places(rows):
    return [(row.base, row.offset, row.certain) for row in rows]


# Scores against the answer keys

def overlap(at, base, offset, width, count):
    start, size, step, _ = at
    return any(start + base + i * step < offset + width and offset < start + base + i * step + size
               for i in range(count))


def through(case, everything, certain):
    """{(function, field): kinds} by the plan that uses this module.

    An offset from a pointer counts for a field when the function uses the type that it fits. For a
    field in a loop it has to be the first one. everything reads each function. Otherwise only the
    functions that use the field are read, and what direct references show is added, as recorded.
    certain leaves out the rows that the reader is not sure of.
    """
    data, name = FIELDS["cases"][case], case.split("-")[0]
    memory = [tuple(int(x, 16) for x in block.split("-")) for block in data["memory"]]
    results = {function: pcode.read(recorded, memory, registers)
               for function, (recorded, registers) in sample(case).items()}
    found = defaultdict(set)
    for field, spec in FIELDS["fields"][name].items():
        base, users, at = int(data["globals"][field.split(":")[0]], 16), data["users"], spec["at"]
        outer = users[spec["levels"][0][1]]
        if not everything:
            for function, kinds in data["direct"].get(field, {}).items():
                found[function, field] |= set(kinds)
        for function in results if everything else data["candidates"][field]:
            starts = [0] + [-start for start, kind in spec["levels"][1:]
                            if function in users[kind] and function not in outer]
            for row in results[function].accesses:
                if certain and not row.certain:
                    continue
                if row.base == GLOBAL:
                    hit = overlap(at, base, row.offset, row.width, at[3])
                else:
                    hit = row.offset is not None and any(overlap(at, start, row.offset, row.width, 1)
                                                         for start in starts)
                if hit:
                    found[function, field].add(row.kind)
            if any(row.base == GLOBAL and row.offset == base + at[0] and (row.certain or not certain)
                   for row in results[function].addresses):
                found[function, field].add("addr")
    return found


def kind_of(kinds):
    if {"read", "write"} <= kinds:
        return "rmw"
    return next((kind for kind in ("read", "write") if kind in kinds), "addr")


def score(case, everything=False, certain=False):
    found = through(case, everything, certain)
    if case.startswith("gs"):
        key = [(function, name + ":" + path, kind) for function, name, path, kind, _ in GS_KEY["rows"] if path]
    else:
        key = [(function, field, kind) for function, field, kind, _ in FIELDS["key"]["vf"]]
    missed, kinds = [], []
    for function, field, kind in key:
        got = found.get((function, field))
        if not got or kind_of(got) == "addr" != kind:
            missed.append(f"{function} {field}")
        elif kind_of(got) != kind and not (kind == "addr" and "addr" in got):
            kinds.append(f"{function} {field} {kind_of(got)}")
    right = {(function, field) for function, field, _ in key}
    extra = sorted(f"{function} {field}" for (function, field), got in found.items()
                   if (function, field) not in right and kind_of(got) != "addr")
    return len(key), missed, kinds, extra


# The compiler stores a bitfield, or part of a word, by reading the word first.
GS_KINDS = ["gs_set_secure g_cfg:net.primary.secure rmw", "gs_mod_mark g_mod:dirty rmw", "gs_mod_mark g_mod:phase rmw",
            "gs_apply g_cfg:channels[9].mode rmw", "gs_active_set_quota g_cfg:channels[1].quota rmw"]
# These helpers see only the address of one field. passed rows lead to them, see below.
GS_HELPERS = ["gs_add_u32 g_cfg:net.primary.timeout_ms", "gs_add_u32 g_cfg:rules[17].id",
              "gs_fill g_cfg:net.backup.host"]


@pytest.mark.parametrize("case", ["gs-o0", "gs-o2"])
def test_global_struct_fixture(case):
    total, missed, kinds, extra = score(case)
    assert (total, total - len(missed)) == (48, 44)
    assert sorted(missed) == sorted([*GS_HELPERS, "gs_add_u32 g_mod:generation"])
    assert sorted(kinds) == sorted(GS_KINDS)
    assert extra == []
    assert score(case, certain=True) == (total, missed, kinds, extra)


@pytest.mark.parametrize("case", ["gs-o0", "gs-o2"])
def test_global_struct_fixture_from_pcode_alone(case):
    total, missed, kinds, extra = score(case, everything=True)
    assert (total, total - len(missed)) == (48, 45)
    assert sorted(missed) == sorted(GS_HELPERS)
    assert sorted(kinds) == sorted(GS_KINDS)
    # The caller has to know the type behind a pointer. Offset 0 of a helper's argument fits any of them.
    assert extra == ["gs_add_u32 g_cfg:magic", "gs_apply g_mod:counters", "gs_apply g_mod:dirty",
                     "gs_apply g_mod:phase", "gs_checksum g_mod:generation", "gs_fill g_cfg:magic",
                     "gs_fill g_mod:generation", "main gs_cmds:[*].code"]
    assert score(case, everything=True, certain=True) == (total, missed, kinds, extra)


def test_second_fixture():
    total, missed, kinds, extra = score("vf-o2")
    assert (total, total - len(missed)) == (33, 30)
    assert missed == ["vp_move_prio vf_main:downlink.prio", "vp_copy_router vf_main:drops", "vp_bump vf_main:errors"]
    # The first is a copy between two objects of one type: see test_kinds_stay_apart. The second is a bitfield.
    assert kinds == ["vp_copy_uplink vf_main:uplink.bytes_out rmw", "vp_set_duplex vf_main:uplink.duplex rmw"]
    copied = {row for row in extra if row.startswith(("vp_copy_router ", "vp_copy_uplink "))}
    # The same member of another object of the type.
    assert sorted(set(extra) - copied) == ["vp_link_account vf_main:lanes[*].bytes_in",
                                           "vp_link_account vf_main:uplink.duplex", "vp_link_prio vf_main:uplink.prio"]
    assert score("vf-o2", certain=True) == (total, missed, kinds, extra)


def test_kinds_stay_apart():
    # *out = m->uplink. The score above joins both objects. The rows keep them apart.
    recorded, registers = sample("vf-o2")["vp_copy_uplink"]
    rows = pcode.read(recorded, [], registers).accesses
    assert {(row.kind, row.base) for row in rows} == {("read", P0), ("write", P1)}


@pytest.mark.parametrize("case", ["gs-o0", "gs-o2"])
def test_a_passed_address_leads_to_the_helper(case):
    """The fields that both scores miss. gs_tune passes their addresses, and the helpers' rows say the rest."""
    functions = sample(case)
    entry = {int(recorded["basic_blocks"][0]["start"]["address"], 16): name
             for name, (recorded, _) in functions.items()}
    found = defaultdict(set)
    for row in pcode.read(functions["gs_tune"][0], [(0x600000, 0x61ffff)], 0).addresses:
        assert (row.use, row.base, row.certain) == ("passed", GLOBAL, True)
        helper = entry[row.callee]
        for access in pcode.read(functions[helper][0], [], functions[helper][1]).accesses:
            assert access.base == ("register", row.argument)
            # The loop in gs_fill counts down to 1 and writes one byte before its index.
            assert (access.offset, access.varying) in ((0, False), (0, True), (-1, True))
            found[helper, row.offset].add(access.kind)
    bases = {name: int(address, 16) for name, address in FIELDS["cases"][case]["globals"].items()}
    assert {place: kind_of(kinds) for place, kinds in found.items()} == {
        (function, bases[name] + FIELDS["fields"]["gs"][name + ":" + path]["at"][0]): kind
        for function, name, path, kind, method in GS_KEY["rows"] if method == "field_addr"}


# A shared library at 0x100000. Its source is px_lib.c in the samples.

NEXT = ("loaded", (P0, 248))
ACCESSES = {        # (base, offset, width, kind, varying), all of them certain
    "px_add": [(P0, 0, 4, "read", False), (P0, 0, 4, "write", False)],
    "px_fill": [(P2, 4, 4, "read", False), (P1, 0, 4, "read", False), (P0, 0, 4, "write", False)],
    "px_take": [(GLOBAL, 0x302064, 4, "write", False)],
    "px_tune": [(P0, 4, 4, "write", False)],
    "px_late": [(P2, 0, 4, "write", False)],
    "px_pair": [(P0, 8, 4, "read", False), (P2, 0, 4, "write", False),
                (P1, 12, 4, "read", False), (P2, 4, 4, "write", False)],
    # A bitfield write reads and writes its unit.
    "px_set_depth": [(P0, 36, 2, "read", False), (P0, 36, 2, "write", False)],
    "px_copy_link": [(P0, 32, 4, "read", False), (P0, 36, 2, "read", False), (P0, 38, 2, "read", False),
                     (P0, 40, 8, "read", False), (P1, 0, 4, "write", False), (P1, 4, 2, "write", False),
                     (P1, 6, 2, "write", False), (P1, 8, 8, "write", False), (P0, 48, 8, "read", False),
                     (P1, 16, 8, "write", False)],
    "px_sum": [(P0, 68, 4, "read", True)],
    "px_store": [(P0, 24, 8, "write", False)],
    "px_store_global": [(GLOBAL, 0x482170, 8, "write", False)],
    "px_find": [],
    "px_state_bump": [(GLOBAL, 0x302064, 4, "read", False), (GLOBAL, 0x302064, 4, "write", False)],
    "px_state_pass": [],
    "px_state_link": [(GLOBAL, 0x302098, 4, "read", True)],
    "px_shared_total": [(GLOBAL, 0x482178, 8, "read", False), (("loaded", (GLOBAL, 0x482178)), 4, 4, "read", False)],
    "px_defaults_high": [(GLOBAL, 0x302044, 4, "read", False)],
    "px_tail": [(P0, 0x180100, 4, "read", False)],
    "px_reserve": [],
    # One of two fields. Both can be the one, and nothing else can.
    "px_choose": [(P0, 32, 4, "write", False), (P0, 8, 4, "write", False)],
    "px_switch": [(P0, 0x180100, 4, "read", False), (P0, 128, 4, "read", False), (P0, 88, 4, "read", False),
                  (P0, 248, 8, "write", False), (P0, 44, 4, "read", False), (P0, 8, 4, "write", False),
                  (P0, 4, 4, "read", False), (P0, 0, 4, "read", False)],
}
ADDRESSES = {       # (use, callee, argument, base, offset, certain)
    "px_tune": [("passed", 0x100920, 0, P0, 44, True)],
    "px_late": [("passed", 0x100940, 0, P0, 4, True), ("passed", 0x100940, 1, P1, 0, True),
                ("passed", 0x100940, 2, P0, 16, True)],
    # The last 16 bytes are two 8-byte values to the reader. Offset 0 can mean a plain value.
    "px_copy_link": [("stored", None, None, ("loaded", (P0, 40)), 0, True),
                     ("stored", None, None, ("loaded", (P0, 48)), 0, True)],
    "px_store": [("stored", None, None, P0, 104, True)],
    "px_store_global": [("stored", None, None, P0, 32, True)],
    "px_find": [("returned", None, None, P0, 40, True)],
    "px_state_pass": [("passed", 0x100920, 0, GLOBAL, 0x302070, True)],
    # px_take(0x100000) passes a number. It equals an address in the library, so it is not certain.
    "px_reserve": [("passed", 0x100930, 0, GLOBAL, 0x100000, False)],
    "px_switch": [("passed", 0x100920, 0, P0, 4, True)],
}


@pytest.mark.parametrize("function", ACCESSES)
def test_shared_library(function):
    result = library(function)
    assert [row[1:6] for row in result.accesses] == ACCESSES[function]
    assert all(row.certain for row in result.accesses)
    assert [row[1:6] + row[7:] for row in result.addresses] == ADDRESSES.get(function, [])


def test_a_loop_through_a_list():
    rows = library("px_chain").accesses
    site, = {row.base[1] for row in rows if row.base[0] == "loaded" and type(row.base[1]) is int}
    assert {(row.base, row.offset) for row in rows} == {
        (base, offset) for base in (P0, NEXT, ("loaded", site)) for offset in (0, 248)}
    assert all(row.kind == "read" and row.certain for row in rows)


def test_a_loop_over_an_array():
    # On the way back, the pointer is the loop's own, not the parameter that it started with.
    result = read("""
        block 100400 100404
        block 10041a 10041a
        10041a RETURN const:0:8
        block 100410 100418
        100410 reg:0:8 = MULTIEQUAL reg:38:8 reg:0:8
        100410 STORE const:1b1:4 reg:0:8 const:1:4
        100414 reg:0:8 = PTRSUB reg:0:8 const:18:8
        100418 CBRANCH ram:100410:8 reg:206:1""", 1)
    assert result.accesses == [Access(0x100410, P0, 0, 4, "write", True, True)]


def test_a_loop_that_starts_at_two_fields():
    # First one field, then another one, and no step between them.
    result = read("""
        block 100400 100404
        100400 reg:18:8 = PTRSUB reg:38:8 const:1c:8
        block 100406 10040c
        100406 reg:0:8 = MULTIEQUAL reg:18:8 uniq:200:8
        100406 STORE const:1b1:4 reg:0:8 reg:30:4
        100408 uniq:200:8 = PTRSUB reg:38:8 const:dc:8
        10040c CBRANCH ram:100406:8 reg:206:1
        block 100410 100410
        100410 RETURN const:0:8""", 1)
    assert result.accesses == [Access(0x100406, P0, offset, 4, "write", False, True) for offset in (220, 28)]


def fields_of_a_loop(offsets, step):
    """A loop that writes to one of some fields in each turn, and goes on from the pointer in step."""
    ways, at = [], 0x100406
    for n, offset in enumerate(offsets):
        ways += [f"block {at:x} {at + 4:x}", f"{at:x} reg:{0x100 + 8 * n:x}:8 = PTRSUB reg:18:8 const:{offset:x}:8",
                 f"{at + 4:x} CBRANCH ram:100600:8 reg:206:1"]
        at += 10
    ways[1:1] = ["100406 reg:18:8 = MULTIEQUAL reg:38:8 reg:18:8"]
    return read("\n".join([
        "block 100400 100404", *ways, "block 100600 10060a",
        "100600 reg:0:8 = MULTIEQUAL " + " ".join(f"reg:{0x100 + 8 * n:x}:8" for n in range(len(offsets))),
        "100600 STORE const:1b1:4 reg:0:8 reg:30:4", f"100604 reg:18:8 = PTRADD reg:{step}:8 const:1:8 const:200:8",
        "10060a CBRANCH ram:100406:8 reg:206:1", "block 100610 100610", "100610 RETURN const:0:8"]), 1).accesses


@pytest.mark.parametrize("step, certain", [
    ("18", True),       # from the item
    ("0", False),       # from the field. Two offsets come back, and they can be two steps or two fields.
])
def test_two_fields_in_a_loop(step, certain):
    assert fields_of_a_loop([28, 220], step) == [
        Access(0x100600, P0, offset, 4, "write", True, certain) for offset in (220, 28)]


def test_too_many_fields_in_a_loop():
    # The one row does not show all of the fields, so it is not certain.
    assert fields_of_a_loop(range(4, 40, 4), "0") == [Access(0x100600, P0, 12, 4, "write", True, False)]


def test_a_loop_needs_the_number_of_registers():
    # Ghidra kept the loop's end in the register of the third argument. The reply cannot tell them apart.
    recorded, registers = sample("px-o2")["px_sum"]
    assert registers == 1
    assert (P0, 68, False) in places(pcode.read(recorded, LIBRARY).accesses)


def test_one_name_for_two_arguments():
    # Without optimization, two different addresses went through one register. The reply names both
    # alike. The source passes +4 first and +16 third.
    passed = library("px_late", "px-o0").addresses
    for argument in (0, 2):
        assert places(row for row in passed if row.argument == argument) == [(P0, 16, False), (P0, 4, False)]
    assert places(row for row in passed if row.argument == 1) == [(P1, 0, True)]


def test_a_reply_as_ghidra_sent_it():
    recorded = json.loads((SAMPLES / "px_tune.json").read_text(encoding="utf-8"))
    before = copy.deepcopy(recorded)
    assert pcode.read(recorded, LIBRARY, 2) == library("px_tune") == (
        [Access(0x100a64, P0, 4, 4, "write", False, True)],
        [Address(0x100a5f, "passed", 0x100920, 0, P0, 44, False, True)], {})
    assert recorded == before
    sent = [op for block in recorded["basic_blocks"] for op in block["pcodes"]]
    short = [op for block in sample("px-o2")["px_tune"][0]["basic_blocks"] for op in block["pcodes"]]
    assert len(sent) == len(short)
    for op, line in zip(sent, short):
        assert (op["mnemonic"], op["seq"], len(op["inputs"])) == (line["mnemonic"], line["seq"], len(line["inputs"]))
        for node, text in zip([*op["inputs"], op.get("output") or {}], [*line["inputs"], line.get("output") or {}]):
            assert text.items() <= node.items()


# What the reader must not guess

def test_a_register_is_not_always_the_parameter_with_its_number():
    # struct span { long a, b; };
    # void span_two(struct span s, struct zone *z, struct meter *m) { z->target = s.a; m->total = s.b; }
    text = """
        block 100630 100636
        100630 uniq:8e00:8 = PTRSUB reg:10:8 const:4:8
        100630 reg:38:4 = SUBPIECE var:0:16 const:0:4
        100630 STORE const:1b1:4 uniq:8e00:8 reg:38:4
        100633 uniq:8e00:8 = PTRSUB reg:8:8 const:4:8
        100633 reg:30:4 = SUBPIECE var:0:16 const:8:4
        100633 STORE const:1b1:4 uniq:8e00:8 reg:30:4
        100636 RETURN const:0:8"""
    assert places(read(text, 4).accesses) == [(P2, 4, True), (P3, 4, True)]


@pytest.mark.parametrize("registers", [-1, 7, 2.0, "2", None])
def test_not_a_number_of_registers(registers):
    with pytest.raises(ValueError, match="^registers must be 0 to 6$"):
        read("block 100400 100400\n100400 RETURN const:0:8", registers)


def test_unknown_bases():
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = LOAD const:1b1:4 reg:0:8
        100404 STORE const:1b1:4 reg:18:8 reg:38:4
        100408 uniq:200:8 = FLOAT_ADD reg:38:8 reg:30:8
        10040c STORE const:1b1:4 uniq:200:8 reg:38:4
        100420 RETURN const:0:8""")
    assert [row[1:] for row in result.accesses] == [
        (UNKNOWN, None, 8, "read", False, False), (UNKNOWN, None, 4, "write", False, False),
        (UNKNOWN, None, 4, "write", False, False)]
    assert result.addresses == []


def test_plain_numbers():
    text = """
        block 100400 100420
        100400 uniq:100:4 = LOAD const:1b1:4 const:{0}:8
        100404 CALL ram:100500:8 const:{0}:8
        100420 RETURN const:0:8"""
    # An address in the program is one, also below 0x400000.
    inside = read(text.format("302064"))
    assert places(inside.accesses) == [(GLOBAL, 0x302064, True)]
    assert places(inside.addresses) == [(GLOBAL, 0x302064, False)]
    # A number that is no address in the program is neither an address nor an offset.
    outside = read(text.format("1c"))
    assert places(outside.accesses) == [(UNKNOWN, None, False)]
    assert outside.addresses == []


def test_an_address_or_an_unknown_value():
    text = """
        block 100400 100404
        100400 reg:18:8 = PTRSUB reg:38:8 const:10:8
        100404 CBRANCH ram:100410:8 reg:206:1
        block 100406 100406
        100406 reg:18:8 = {0}
        block 100410 100420
        100410 reg:18:8 = MULTIEQUAL reg:18:8 reg:18:8
        100410 CALL ram:100500:8 reg:18:8
        100420 RETURN const:0:8"""
    rows = read(text.format("INT_AND reg:30:8 const:fffffff0:8"), 2).addresses
    assert places(rows) == [(P0, 16, True), (UNKNOWN, None, False)]
    assert {row[:4] for row in rows} == {(0x100410, "passed", 0x100500, 0)}
    # A null pointer is a plain number, and so not an address.
    assert places(read(text.format("COPY const:0:8"), 2).addresses) == [(P0, 16, True)]
    # Nothing shows that a value that is only unknown is an address.
    only = read("""
        block 100400 100420
        100400 reg:18:8 = INT_AND reg:30:8 const:fffffff0:8
        100404 CALL ram:100500:8 reg:18:8
        100420 RETURN const:0:8""", 2)
    assert only.addresses == []


def test_a_sum_of_plain_numbers_looks_like_an_address():
    # take(n + 8); s->count = n + 8; return s->count + 8; the reply is the same as for pointers.
    result = read("""
        block 100400 100420
        100400 reg:18:8 = INT_ADD reg:30:8 const:8:8
        100404 CALL ram:100500:8 reg:18:8
        100408 STORE const:1b1:4 reg:38:8 reg:18:8
        10040c uniq:100:8 = LOAD const:1b1:4 reg:38:8
        100410 reg:0:8 = INT_ADD uniq:100:8 const:8:8
        100420 RETURN const:0:8 reg:0:8""", 2)
    assert [(row.use, row.base, row.offset, row.certain) for row in result.addresses] == [
        ("passed", P1, 8, True), ("stored", P1, 8, True), ("returned", ("loaded", (P0, 0)), 8, True)]


def test_a_table_in_an_untyped_sum():
    text = """
        block 100400 100420
        100400 uniq:100:8 = INT_MULT {0} const:18:8
        100400 uniq:200:8 = INT_ADD uniq:100:8 const:302098:8
        100400 uniq:300:4 = LOAD const:1b1:4 uniq:200:8
        100408 uniq:400:8 = INT_ADD reg:38:8 const:302098:8
        100408 uniq:500:4 = LOAD const:1b1:4 uniq:400:8
        100420 RETURN const:0:8"""
    rows = read(text.format("reg:30:8")).accesses
    assert places(rows[:1]) == [(GLOBAL, 0x302098, True)] and rows[0].varying
    # pointer + offset, or table + index
    assert places(rows[1:]) == [(GLOBAL, 0x302098, False), (P0, 0x302098, False)]


def test_an_older_value_can_still_be_meant():
    # Real case, shortened: Ghidra prints the first address again after the register has a second one.
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = PTRSUB reg:38:8 const:4:8
        100404 uniq:100:8 = PTRSUB reg:38:8 const:10:8
        100408 CALL ram:100500:8 uniq:100:8 uniq:100:8
        100420 RETURN const:0:8""", 1)
    assert places(result.addresses) == [(P0, 16, False), (P0, 4, False)] * 2


def test_what_follows_from_an_uncertain_value_is_uncertain():
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = PTRSUB reg:38:8 const:0:8
        100404 uniq:100:8 = PTRSUB reg:38:8 const:20:8
        100408 uniq:200:8 = INT_ADD uniq:100:8 const:4:8
        10040c uniq:300:8 = LOAD const:1b1:4 uniq:100:8
        100410 STORE const:1b1:4 uniq:200:8 const:1:4
        100414 STORE const:1b1:4 uniq:300:8 const:1:4
        100420 RETURN const:0:8""", 1)
    writes = [row for row in result.accesses if row.kind == "write"]
    assert places(writes) == [(P0, 36, False), (P0, 4, False),
                              (("loaded", (P0, 0)), 0, False), (("loaded", (P0, 32)), 0, False)]


def test_sums_of_two_values():
    text = """
        block 100400 100420
        100400 uniq:100:8 = {0} reg:30:8 const:fffffffffffffff0:8
        100404 uniq:200:8 = INT_ADD reg:38:8 uniq:100:8
        100408 STORE const:1b1:4 uniq:200:8 const:1:4
        100420 RETURN const:0:8"""
    # A product is an index. A rounded value can be a pointer. So can an address plus a number.
    assert places(read(text.format("INT_MULT")).accesses) == [(P0, 0, True)]
    assert places(read(text.format("INT_AND")).accesses) == [(P0, 0, False), (P1, 0, False), (UNKNOWN, None, False)]
    assert places(read(text.format("INT_ADD")).accesses) == [(P0, -16, False), (P1, -16, False)]


def test_how_far_apart_the_places_are():
    # memset of one element of an array, as gcc writes it: the first and the last word, then the words between them.
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = INT_MULT reg:30:8 const:140:8
        100404 uniq:200:8 = INT_ADD reg:38:8 uniq:100:8
        100408 STORE const:1b1:4 uniq:200:8 const:0:8
        10040c uniq:300:8 = INT_ADD uniq:200:8 const:8:8
        100410 uniq:300:8 = INT_AND uniq:300:8 const:fffffffffffffff8:8
        block 100421 100430
        100421 uniq:400:8 = MULTIEQUAL uniq:300:8 uniq:500:8
        100424 STORE const:1b1:4 uniq:400:8 const:0:8
        100428 uniq:500:8 = PTRADD uniq:400:8 const:1:8 const:8:8
        100430 CBRANCH ram:100421:8 reg:206:1
        block 100432 100432
        100432 RETURN const:0:8""", 2)
    assert places(result.accesses) == [(P0, 0, True), (P0, 8, False), (UNKNOWN, None, False)]
    assert result.steps == {(0x100408, P0, 0): 0x140, (0x100424, P0, 8): 8}


def test_an_index_can_hold_a_part_of_the_offset():
    # Real case: Ghidra writes slots[i].used, at 30, as (slots + 32) + (i * 104 - 2).
    recorded, registers = sample("tb-o2")["vault_compact"]
    rows = pcode.read(recorded, LIBRARY, registers).accesses
    slots = ("loaded", (P0, 48))
    assert [row[1:] for row in rows if row.base == slots] == [(slots, 30, 2, "read", True, True)]
    recorded, registers = sample("tb-o2")["vault_repair_index"]
    rows = pcode.read(recorded, LIBRARY, registers).accesses
    assert [row[1:] for row in rows if row.base == slots] == [
        (slots, 30, 2, "read", True, True), (slots, 24, 4, "read", True, True), (slots, 24, 4, "write", True, True)]


@pytest.mark.parametrize("fixed,expected", [(2, [(P0, 48, True)]), (1, [(P0, 24, False), (P0, 48, False)])])
def test_an_index_with_two_readings(fixed, expected):
    # Which value the index is makes no difference, as long as both have the same fixed part.
    rows = read(f"""
        block 100400 100420
        100400 uniq:100:8 = INT_ADD reg:30:8 const:2:8
        100404 uniq:100:8 = INT_ADD reg:18:8 const:{fixed}:8
        100408 uniq:200:8 = PTRADD reg:38:8 uniq:100:8 const:18:8
        10040c CALL ram:100500:8 uniq:100:8
        100410 STORE const:1b1:4 uniq:200:8 const:1:4
        100420 RETURN const:0:8""").accesses
    assert sorted(places(rows)) == expected and all(row.varying for row in rows)


def test_an_untyped_index():
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = INT_ADD reg:18:8 const:2:8
        100404 uniq:200:8 = INT_MULT uniq:100:8 const:18:8
        100408 uniq:300:8 = INT_ADD reg:38:8 uniq:200:8
        10040c STORE const:1b1:4 uniq:300:8 const:1:4
        100420 RETURN const:0:8""")
    assert [row[1:] for row in result.accesses] == [(P0, 48, 4, "write", True, True)]


def test_a_distance_is_no_address():
    # a - b can be a pointer less an index, or the distance of two pointers. It never leads to b.
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = INT_SUB reg:38:8 reg:30:8
        100404 CALL ram:100500:8 uniq:100:8
        100420 RETURN const:0:8""")
    assert places(result.addresses) == [(P0, 0, False)]


def test_a_value_with_one_reader_is_what_it_reads():
    # Nothing else reads the first address. Ghidra drops a value without a reader.
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = PTRSUB reg:38:8 const:4:8
        100404 STORE const:1b1:4 uniq:100:8 const:1:4
        100408 uniq:100:8 = PTRSUB reg:38:8 const:10:8
        10040c STORE const:1b1:4 uniq:100:8 const:1:4
        100420 RETURN const:0:8""", 1)
    assert places(result.accesses) == [(P0, 4, True), (P0, 16, True)]


def test_a_call_can_change_a_place():
    result = read("""
        block 100400 100420
        100400 stack:ffffffffffffffe8:8t = COPY reg:38:8
        100404 stack:ffffffffffffffe8:8t = INDIRECT stack:ffffffffffffffe8:8t const:5:4
        100404 reg:0:8 = CALL ram:100500:8 reg:30:8
        100408 uniq:100:4 = LOAD const:1b1:4 stack:ffffffffffffffe8:8t
        10040c uniq:200:4 = LOAD const:1b1:4 reg:0:8
        100420 RETURN const:0:8""")
    assert places(result.accesses) == [(P0, 0, False), (UNKNOWN, None, False),
                                       (("result", 0x100500, 0x100404), 0, True)]


@pytest.mark.parametrize("value, last, certain", [
    ("CALL ram:100200:8", "RETURN const:0:8", [True]),
    # The value is what the global already holds, so nothing is written.
    ("COPY ram:302064:8", "RETURN const:0:8", []),
    # The register holds both the new value and, later, a copy of the global.
    ("CALL ram:100200:8", "reg:0:8 = COPY ram:302064:8", [False]),
])
def test_a_write_to_a_global_in_a_join(value, last, certain):
    """if (test) global = value; Ghidra leaves out the write itself."""
    result = read(f"""
        block 100400 100404
        100404 CBRANCH ram:100410:8 reg:206:1
        block 100406 10040b
        100406 reg:0:8 = {value}
        block 100410 100420
        100410 ram:302064:8 = MULTIEQUAL ram:302064:8 reg:0:8
        100420 {last}""")
    assert [row for row in result.accesses if row.kind == "write"] == [
        Access(0x100410, GLOBAL, 0x302064, 8, "write", False, sure) for sure in certain]
    assert result.addresses == [
        Address(0x100410, "stored", None, None, ("result", 0x100200, 0x100406), 0, False, True) for _ in certain]


def test_one_way_into_a_join_writes_a_global():
    # if (value > global) global = value; one way brings a copy of the global, and the other one the new value.
    result = read("""
        block 100400 100404
        100400 uniq:100:4 = COPY ram:302064:4
        100404 CBRANCH ram:100410:8 reg:206:1
        block 100406 10040b
        100406 uniq:200:4 = COPY reg:38:4
        block 100410 100420
        100410 ram:302064:4 = MULTIEQUAL uniq:100:4 uniq:200:4
        100420 RETURN const:0:8""")
    assert result.accesses[-1] == Access(0x100410, GLOBAL, 0x302064, 4, "write", False, True)


def test_a_value_that_a_call_fills_in_a_loop_is_written():
    # while (next(&chunk)) if (chunk.kind) global = chunk.id; only the calls give the local variable a value, and
    # its operations lead to each other in a circle.
    result = read("""
        block 100400 100404
        100400 uniq:100:8 = COPY ram:302064:8
        100404 BRANCH ram:100410:8
        block 100410 100420
        100410 ram:302064:8 = MULTIEQUAL uniq:100:8 ram:302064:8 uniq:200:8
        100410 stack:ffffffffffffffe8:8t = MULTIEQUAL stack:ffffffffffffffe8:8t uniq:200:8
        100414 CALL ram:100200:8
        100414 stack:ffffffffffffffe8:8t = INDIRECT stack:ffffffffffffffe8:8t const:5:4
        100420 CBRANCH ram:100410:8 reg:206:1
        block 100424 100428
        100424 uniq:200:8 = COPY stack:ffffffffffffffe8:8t
        100428 BRANCH ram:100410:8""")
    assert places(row for row in result.accesses if row.kind == "write") == [(GLOBAL, 0x302064, True)]


@pytest.mark.parametrize("value, rows, addresses", [
    ("COPY reg:38:8", [(GLOBAL, 0x302064, True)], [(P0, 0, True)]),
    ("COPY const:1:8", [(GLOBAL, 0x302064, True)], []),
    ("COPY ram:302064:8", [], []),
    ("COPY ram:302070:8", [(GLOBAL, 0x302064, True)], [(("loaded", (GLOBAL, 0x302070)), 0, True)]),
])
def test_a_write_to_a_global_in_a_call(value, rows, addresses):
    result = read(f"""
        block 100400 100420
        100400 reg:18:8 = {value}
        100404 CALL ram:100200:8
        100404 ram:302064:8 = INDIRECT reg:18:8 const:1:4
        100404 ram:302098:4 = INDIRECT ram:302098:4 const:1:4
        100420 RETURN const:0:8""", 1)
    assert places(row for row in result.accesses if row.kind == "write") == rows
    assert places(result.addresses) == addresses and {row.site for row in result.addresses} <= {0x100404}


def test_memory_has_only_its_last_value():
    result = read("""
        block 100400 100420
        100400 stack:ffffffffffffffe8:8t = PTRSUB reg:38:8 const:8:8
        100404 stack:ffffffffffffffe8:8t = PTRSUB reg:38:8 const:20:8
        100408 CALL ram:100500:8 stack:ffffffffffffffe8:8t stack:ffffffffffffffe8:8t
        100420 RETURN const:0:8""", 1)
    assert places(result.addresses) == [(P0, 32, True)] * 2


def test_a_pointer_from_a_table_has_no_place():
    # b->links[i].watch: the row names the first element. The pointer can come from any of them.
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = INT_MULT reg:30:8 const:18:8
        100400 uniq:200:8 = INT_ADD reg:38:8 uniq:100:8
        100400 uniq:300:8 = INT_ADD uniq:200:8 const:50:8
        100400 uniq:400:8 = LOAD const:1b1:4 uniq:300:8
        100408 uniq:500:4 = LOAD const:1b1:4 uniq:400:8
        10040c uniq:600:8 = INT_SUB uniq:400:8 const:8:8
        10040c uniq:700:4 = LOAD const:1b1:4 uniq:600:8
        100420 RETURN const:0:8""")
    assert [row[1:6] for row in result.accesses] == [
        (P0, 80, 8, "read", True), (("loaded", 0x100400), 0, 4, "read", False),
        (("loaded", 0x100400), -8, 4, "read", False)]


def test_pointers_that_are_not_followed():
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = PTRSUB stack:8:8t const:4:8
        100400 STORE const:1b1:4 uniq:100:8 const:1:4
        100404 var:0:16 = CALL ram:100200:8
        100409 reg:18:8 = SUBPIECE var:0:16 const:8:4
        100409 STORE const:1b1:4 reg:18:8 const:1:4
        100410 stack:ffffffffffffffe8:8t = PTRSUB reg:38:8 const:10:8
        100420 RETURN const:0:8""")
    # A pointer that was passed on the stack, one of two that a call returned, and one kept in the own frame
    assert [(row.site, row.base) for row in result.accesses] == [(0x100400, UNKNOWN), (0x100409, UNKNOWN)]
    assert result.addresses == []


def test_own_frame_and_indirect_calls():
    result = read("""
        block 100400 100420
        100400 uniq:100:8 = PTRSUB reg:20:8 const:ffffffffffffffd8:8
        100404 reg:0:8 = CALLIND reg:38:8 uniq:100:8
        100408 ram:302170:8t = COPY reg:0:8
        100420 RETURN const:0:8 reg:0:8""")
    base = ("result", None, 0x100404)
    assert result.accesses == [Access(0x100408, GLOBAL, 0x302170, 8, "write", False, True)]
    assert result.addresses == [
        Address(0x100404, "passed", None, 0, STACK, -0x28, False, True),
        Address(0x100408, "stored", None, None, base, 0, False, True),
        Address(0x100420, "returned", None, None, base, 0, False, True)]


BRANCHES = """
        block 100400 100404
        100400 reg:18:8 = PTRSUB reg:38:8 const:8:8
        100404 CBRANCH ram:{target}:8 reg:206:1
        block 100406 100408
        100406 reg:18:8 = PTRSUB reg:38:8 const:20:8
        100408 BRANCH ram:{target}:8
        block 100410 100420
        {join}
        100410 STORE const:1b1:4 reg:18:8 const:1:4
        100420 RETURN const:0:8"""


@pytest.mark.parametrize("target", ["100410", "10040c"])
def test_a_join_has_both_values(target):
    # Ghidra leaves out an instruction that does nothing. So a branch can lead a little before a block.
    rows = read(BRANCHES.format(target=target, join="100410 reg:18:8 = MULTIEQUAL reg:18:8 reg:18:8"), 1).accesses
    assert places(rows) == [(P0, 32, True), (P0, 8, True)]


def test_a_lost_edge_leaves_all_values():
    # The branch leads to a block that the reply does not have. So any value can arrive.
    rows = read(BRANCHES.format(target="100500", join=""), 1).accesses
    assert places(rows) == [(P0, 32, False), (P0, 8, False)]


@pytest.mark.parametrize("last,start,certain", [
    ("CBRANCH ram:100440:8 reg:206:1", "100406", True), ("CBRANCH ram:100440:8 reg:206:1", "10040b", False),
    # A jump to a place that is near takes two bytes, any other six.
    ("CBRANCH ram:100440:8 reg:206:1", "10040a", False), ("CBRANCH ram:100540:8 reg:206:1", "10040a", True),
    ("CBRANCH ram:100440:8 reg:206:1", "100418", False), ("CALL ram:100600:8", "100413", True),
    ("CALL ram:100600:8", "100418", False),
])
def test_a_gap_is_no_edge(last, start, certain):
    # A longer gap can be padding, but the next block can also belong to another way in.
    rows = read(f"""
        block 100400 100404
        100400 reg:18:8 = PTRSUB reg:38:8 const:8:8
        100404 {last}
        block {start} 100430
        {start} STORE const:1b1:4 reg:18:8 const:1:4
        100430 RETURN const:0:8
        block 100440 100448
        100440 reg:18:8 = PTRSUB reg:38:8 const:20:8
        100444 CALL ram:100500:8 reg:18:8
        100448 RETURN const:0:8""", 1).accesses
    assert places(rows) == ([(P0, 8, True)] if certain else [(P0, 32, False), (P0, 8, False)])


@pytest.mark.parametrize("target,stop,expected", [
    ("100420", "10041e", [(P0, 32, True)]), ("100420", "100414", [(P0, 32, True)]),
    ("10041e", "100414", [(P0, 32, False), (P0, 8, False)]),
])
def test_a_block_that_does_not_run_on(target, stop, expected):
    # Real case, shortened: the block before the last one goes elsewhere, and Ghidra dropped its jump. With a
    # way from there, the last block would read the first address, and nothing would read the second one.
    rows = read(f"""
        block 100400 100404
        100400 reg:18:8 = PTRSUB reg:38:8 const:8:8
        100404 CBRANCH ram:100410:1 reg:206:1
        block 100406 10040a
        100406 reg:18:8 = PTRSUB reg:38:8 const:20:8
        10040a BRANCH ram:{target}:1
        block 100410 {stop}
        100410 STORE const:1b1:4 reg:18:8 const:1:4
        block 100420 100428
        100420 STORE const:1b1:4 reg:18:8 const:2:4
        100428 RETURN const:0:8""", 1).accesses
    assert places(rows) == [(P0, 8, True), *expected]


@pytest.mark.parametrize("end,certain", [("100440", True), ("10041c", False), ("100500", False)])
def test_cases_of_a_switch(end, certain):
    # The switch leads to what nothing else reaches, unless an edge is in doubt: that one can lead there too.
    rows = read(f"""
        block 100400 100404
        100400 reg:18:8 = PTRSUB reg:38:8 const:8:8
        100404 BRANCHIND reg:0:8
        block 100410 100414
        100410 reg:18:8 = PTRSUB reg:38:8 const:20:8
        100410 CALL ram:100600:8 reg:18:8
        100414 BRANCH ram:{end}:8
        block 100420 100424
        100420 STORE const:1b1:4 reg:18:8 const:1:4
        100424 BRANCH ram:100440:8
        block 100440 100440
        100440 RETURN const:0:8""", 1).accesses
    assert places(rows) == ([(P0, 8, True)] if certain else [(P0, 32, False), (P0, 8, False)])


def test_a_way_without_a_value():
    # Nothing that is known sets the register on the way past the second block.
    text = BRANCHES.format(target="100410", join="100410 reg:18:8 = MULTIEQUAL reg:18:8 reg:18:8")
    rows = read(text.replace("100400 reg:18:8 = PTRSUB reg:38:8 const:8:8", ""), 1).accesses
    assert places(rows) == [(P0, 32, True), (UNKNOWN, None, False)]


def test_a_join_with_too_many_ways_in():
    # A join has one input for each way in. Two edges for one input: at least one of them is wrong.
    rows = read(BRANCHES.format(target="100410", join="100410 reg:28:8 = MULTIEQUAL reg:28:8"), 1).accesses
    assert places(rows) == [(P0, 32, False), (P0, 8, False)]


def test_a_part_that_nothing_leads_to():
    # The last block sets the place, and the only way into the second block is from there.
    rows = read("""
        block 100400 100404
        100400 stack:ffffffffffffffe8:8t = PTRSUB reg:38:8 const:20:8
        100404 RETURN const:0:8
        block 100410 100418
        100410 STORE const:1b1:4 stack:ffffffffffffffe8:8t const:1:4
        100418 RETURN const:0:8
        block 100440 100444
        100440 stack:ffffffffffffffe8:8t = PTRSUB reg:38:8 const:8:8
        100444 BRANCH ram:100410:8""", 1).accesses
    assert places(rows) == [(P0, 8, True)]


def test_copies_of_the_last_block():
    # One copy is for the branch and one for the way past it. The reply does not say which.
    copied = "block 100410 100410\n100410 RETURN const:0:8 reg:18:8\n"
    text = BRANCHES.format(target="100410", join="").split("block 100410")[0]
    assert places(read(text + copied * 2, 1).addresses) == [(P0, 32, False), (P0, 8, False)]


def test_inputs_of_a_join_that_fit_both_ways():
    # Either (8, 40) or (32, 16) is right.
    rows = read("""
        block 100400 100404
        100400 reg:18:8 = PTRSUB reg:38:8 const:8:8
        100402 reg:28:8 = PTRSUB reg:38:8 const:10:8
        100404 CBRANCH ram:100410:8 reg:206:1
        block 100406 10040c
        100406 reg:18:8 = PTRSUB reg:38:8 const:20:8
        100408 reg:28:8 = PTRSUB reg:38:8 const:28:8
        10040c BRANCH ram:100410:8
        block 100410 100420
        100410 reg:0:8 = MULTIEQUAL reg:18:8 reg:28:8
        100414 STORE const:1b1:4 reg:0:8 const:1:4
        100420 RETURN const:0:8""", 1).accesses
    assert sorted(places(rows)) == [(P0, 8, False), (P0, 16, False), (P0, 32, False), (P0, 40, False)]


def test_a_join_that_keeps_its_value():
    # Real case, shortened: a pointer is chosen before a loop, and another one moves inside it. The second
    # join keeps its own value on the way back. The first one has the value that is loaded there.
    rows = read("""
        block 100400 100404
        100400 uniq:100:8 = LOAD const:1b1:4 reg:38:8
        100404 uniq:300:8 = COPY reg:30:8
        100404 CBRANCH ram:100410:1 reg:206:1
        block 100406 10040a
        100406 uniq:100:8 = LOAD const:1b1:4 reg:10:8
        10040a BRANCH ram:100410:1
        block 100410 100412
        100410 stack:10:8t = MULTIEQUAL uniq:100:8 uniq:100:8 uniq:100:8
        100410 stack:20:8t = MULTIEQUAL uniq:300:8 uniq:100:8 stack:20:8t
        100412 CBRANCH ram:100430:1 reg:206:1
        block 100414 10041c
        100414 STORE const:1b1:4 stack:20:8t const:1:4
        100418 uniq:100:8 = LOAD const:1b1:4 stack:10:8t
        10041c BRANCH ram:100410:1
        block 100430 100430
        100430 RETURN const:0:8""", 3).accesses
    found = places(row for row in rows if row.kind == "write")
    assert {(P1, 0, False), (("loaded", (P2, 0)), 0, False)} <= set(found)
    assert not any(certain for *_, certain in found)


def test_two_ways_that_take_one_input():
    # The pointer is not set on the way past the second block. The older result in the register is not it.
    rows = read("""
        block 100400 100406
        100400 reg:0:8 = CALL ram:100500:8 reg:30:8
        100404 STORE const:1b1:4 reg:0:8 const:1:4
        100406 CBRANCH ram:10040d:1 reg:206:1
        block 100408 100408
        100408 reg:0:8 = CALL ram:100500:8 reg:38:8
        block 10040d 100418
        10040d stack:ffffffffffffffe8:8t = MULTIEQUAL stack:ffffffffffffffe8:8t reg:0:8
        100414 STORE const:1b1:4 stack:ffffffffffffffe8:8t const:1:4
        100418 RETURN const:0:8""").accesses
    first, second = (("result", 0x100500, site) for site in (0x100400, 0x100408))
    assert places(rows) == [(first, 0, True), (first, 0, False), (second, 0, False), (UNKNOWN, None, False)]


def test_a_read_elsewhere_can_take_a_value():
    # Nothing known leads to the second block. It may be what reads one of the two values.
    rows = read("""
        block 100400 100410
        100400 reg:18:8 = PTRSUB reg:38:8 const:8:8
        100404 reg:18:8 = PTRSUB reg:38:8 const:20:8
        100408 STORE const:1b1:4 reg:18:8 const:1:4
        100410 RETURN const:0:8
        block 100480 100490
        100480 STORE const:1b1:4 reg:18:8 const:1:4
        100490 RETURN const:0:8""", 1).accesses
    assert places(rows) == [(P0, 32, False), (P0, 8, False)] * 2


def test_too_many_readings_are_unknown():
    rows = "".join(f"\n{0x100400 + n:x} uniq:100:8 = PTRSUB reg:38:8 const:{n + 1}:8" for n in range(9))
    result = read(f"block 100400 100420{rows}\n100418 uniq:200:8 = INT_ADD uniq:100:8 uniq:100:8"
                  "\n10041c STORE const:1b1:4 uniq:100:8 const:1:4\n100420 RETURN const:0:8", 1)
    assert (UNKNOWN, None, False) in places(result.accesses)
    assert not any(row.certain for row in result.accesses)


@pytest.mark.parametrize("count", [8, 9])
def test_too_many_places_are_unknown(count):
    lines = []
    for n in range(count):
        at = 0x100400 + 8 * n
        lines += [f"block {at:x} {at + 2:x}", f"{at:x} reg:{0x100 + 8 * n:x}:8 = CALL ram:100200:8",
                  f"{at + 2:x} CBRANCH ram:100600:8 reg:206:1"]
    lines += ["block 100600 100604", "100600 reg:18:8 = MULTIEQUAL " + " ".join(
        f"reg:{0x100 + 8 * n:x}:8" for n in range(count)), "100604 STORE const:1b1:4 reg:18:8 const:1:4"]
    rows = places(read("\n".join(lines)).accesses)
    assert rows == ([(("result", 0x100200, 0x100400 + 8 * n), 0, True) for n in range(count)] if count == 8
                    else [(UNKNOWN, None, False)])


# Replies that are not whole, or hostile

GOOD = "block 100400 100404\n100400 uniq:100:4 = LOAD const:1b1:4 reg:38:8\n100404 RETURN const:0:8"


def invalid(recorded):
    with pytest.raises(ProtocolError, match="^INVALID_PCODE$"):
        pcode.read(recorded, LIBRARY)


@pytest.mark.parametrize("recorded", [
    None, [], "Function not found", {}, {"error": "failed"}, {"basic_blocks": []}, {"basic_blocks": {}},
    {"basic_blocks": [None]}, {**reply(GOOD), "basic_blocks_error": "stopped"},
])
def test_not_a_whole_reply(recorded):
    invalid(recorded)


@pytest.mark.parametrize("change", [
    lambda block, op: block.pop("start"), lambda block, op: block.update(stop={}),
    lambda block, op: block.update(stop={"address": "ram:100404"}), lambda block, op: block.update(pcodes=None),
    lambda block, op: block.update(pcodes=[[]]), lambda block, op: op.pop("mnemonic"),
    lambda block, op: op.update(mnemonic=5), lambda block, op: op.pop("seq"), lambda block, op: op.update(inputs=[]),
    lambda block, op: op.update(inputs=["reg:38:8"] * 2), lambda block, op: op.update(output=[]),
])
def test_a_broken_part(change):
    recorded = reply(GOOD)
    assert places(pcode.read(recorded, LIBRARY).accesses) == [(P0, 0, True)]
    block = recorded["basic_blocks"][0]
    change(block, block["pcodes"][0])
    invalid(recorded)


@pytest.mark.parametrize("key,value", [
    ("size", -1), ("size", True), ("size", 8.0), ("size", 1 << 40), ("size", None), ("space", None), ("offset", 256),
    ("offset", ""), ("offset", "0x10"), ("offset", "-1"), ("offset", "1" * 17), ("offset", "10\n"),
    ("offset", "\u0661"), ("merge_group", None), ("is_addrtied", 0),
])
def test_a_broken_varnode(key, value):
    recorded = reply(GOOD)
    recorded["basic_blocks"][0]["pcodes"][0]["output"][key] = value
    invalid(recorded)


def test_a_long_chain_does_not_recurse():
    count = 20_000
    adds = [f"{0x100400 + n:x} reg:38:8 = PTRSUB reg:38:8 const:8:8" for n in range(count)]
    loads = [f"{0x110000 + n:x} reg:30:8 = LOAD const:1b1:4 reg:30:8" for n in range(count)]
    result = read("\n".join(["block 100400 120000", *adds, "10ffff STORE const:1b1:4 reg:38:8 const:0:4", *loads,
                             "120000 RETURN const:0:8"]), 2)
    writes = [row for row in result.accesses if row.kind == "write"]
    assert places(writes) == [(P0, 8 * count, True)]
    assert len(result.accesses) == count + 1


def test_a_long_loop_ends_soon():
    count = 55_000
    recorded = reply("\n".join([
        "block 100400 100400", "100400 reg:18:8 = COPY reg:38:8", "block 100401 200000",
        f"100401 uniq:0:8 = MULTIEQUAL reg:18:8 uniq:{8 * count:x}:8",
        *(f"{0x100402 + n:x} uniq:{8 * n + 8:x}:8 = PTRSUB uniq:{8 * n:x}:8 const:8:8" for n in range(count)),
        f"1ffff0 STORE const:1b1:4 uniq:{8 * count:x}:8 const:0:4", "200000 CBRANCH ram:100401:8 reg:206:1",
        "block 200006 200006", "200006 RETURN const:0:8"]))
    started = time.monotonic()
    assert pcode.read(recorded, LIBRARY, 1).accesses == [Access(0x1ffff0, P0, 8 * count, 4, "write", True, True)]
    assert time.monotonic() - started < 10      # about a second


def one_register(count):
    """Every operation may use any of the values before it."""
    return ["block 100000 1fffff",
            *(f"{0x100000 + n:x} reg:{8 * (n * 7 % 6):x}:8 = INT_ADD reg:{8 * (n * 5 % 6):x}:8 reg:{8 * (n % 6):x}:8"
              for n in range(count))]


def jumps(count):
    """Every block may jump to a far one, and all of them join two values."""
    lines = []
    for n in range(count):
        at = 0x100000 + 8 * n
        lines += [f"block {at:x} {at + 2:x}", f"{at:x} reg:38:8 = MULTIEQUAL reg:38:8 reg:30:8",
                  f"{at + 2:x} CBRANCH ram:{0x100000 + 8 * (count - 1 - n):x}:8 reg:206:1"]
    return lines


def wide(count):
    """Many ways lead into one block with many joins."""
    lines, end = [], 0x100000 + 16 * count
    for n in range(count):
        at = 0x100000 + 16 * n
        lines += [f"block {at:x} {at + 4:x}", f"{at:x} reg:38:8 = INT_ADD reg:38:8 const:8:8",
                  f"{at + 4:x} CBRANCH ram:{end:x}:8 reg:206:1"]
    return [*lines, f"block {end:x} {end:x}",
            *[f"{end:x} reg:38:8 = MULTIEQUAL" + " reg:38:8" * count] * (200_000 // count)]


def folded(count):
    """Many calls that each may hold a write to a global, all with a value from one join with many inputs."""
    return ["block 100000 1fffff", "100000 reg:0:4 = MULTIEQUAL" + " reg:8:4" * 20_000,
            *["100000 ram:302064:4 = INDIRECT reg:0:4 const:1:4"] * count]


@pytest.mark.parametrize("make,count", [(one_register, 50_000), (jumps, 25_000), (wide, 200), (wide, 5_000),
                                        (folded, 3_000)])
def test_a_hostile_reply_ends_soon(make, count):
    recorded = reply("\n".join(make(count)))
    started = time.monotonic()
    with pytest.raises(ProtocolError, match="^PCODE_TOO_LARGE$"):
        pcode.read(recorded, LIBRARY)
    assert time.monotonic() - started < 30      # a few seconds, also on a slow host


def test_too_many_operations_or_blocks():
    block = reply(GOOD)["basic_blocks"][0]
    for recorded in ({"basic_blocks": [{**block, "pcodes": block["pcodes"][:1] * (pcode.MAX_OPS + 1)}]},
                     {"basic_blocks": [{**block, "pcodes": []}] * (pcode.MAX_OPS + 1)}):
        with pytest.raises(ProtocolError, match="^PCODE_TOO_LARGE$"):
            pcode.read(recorded, LIBRARY)


def test_too_many_inputs_are_not_read():
    recorded = reply(GOOD)
    recorded["basic_blocks"][0]["pcodes"][0]["inputs"] = [None] * (pcode.MAX_WORK + 1)
    with pytest.raises(ProtocolError, match="^PCODE_TOO_LARGE$"):
        pcode.read(recorded, LIBRARY)


def test_the_order_is_always_the_same():
    script = (f"import sys\nsys.path[:0] = {[str(ROOT), str(ROOT / 'tests')]}\nimport test_reader_pcode as t\n"
              "for name in ('gs-o2', 'vf-o2', 'px-o2', 'px-o0'):\n"
              "    for recorded, _ in t.sample(name).values(): print(t.pcode.read(recorded, t.LIBRARY))\n")
    outputs = {subprocess.run([sys.executable, "-c", script], check=True, capture_output=True,
                              env={**os.environ, "PYTHONHASHSEED": seed}).stdout for seed in ("0", "1", "2")}
    assert len(outputs) == 1 and len(outputs.pop()) > 10_000
