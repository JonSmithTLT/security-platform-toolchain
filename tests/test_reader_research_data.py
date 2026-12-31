"""find_global, find_field, find_type, find_number, read_data and field_accesses.

The replies come from tests/fixtures/global-struct, built with -O2 and read through the pinned bridge. Its
hand-written access_key.json says which function touches which field. tests/fixtures/reader-field-replies.json
keeps the parts of the replies that the tools use, with the p-code as in tests/fixtures/reader-pcode/README.md.
Small made programs stand in for what that program lacks.
"""

import json
import re
import struct
from posixpath import basename
from pathlib import Path

import pytest

from commands.ghidra_reader import research, research_data, research_fields
from test_reader_pcode import reply as pcode_reply
from test_reader_research import running
from test_reader_research_find import REVISION, ask, code, made, opened, pages
from test_reader_research_limits import block, function, no_endless_call  # noqa: F401
from test_reader_research_read import Ghidra, gaps, listing, program


ROOT = Path(__file__).parents[1]
RECORDED = json.loads((ROOT / "tests/fixtures/reader-field-replies.json").read_bytes())
KEY = json.loads((ROOT / "tests/fixtures/global-struct/access_key.json").read_bytes())["rows"]
FLAGS = ("is_register", "is_constant", "is_unique", "is_addrtied", "is_hash", "is_persistent")


def recorded():
    facts = {address: row for address, row in RECORDED["facts"].items()}
    result = made([{**function(name, int(address, 16)), "is_thunk": thunk, "size": facts.get(address, [0, 16])[1]}
                   for name, address, thunk in RECORDED["functions"]], base=0x400000, segments=[
        {**block(name, int(start, 16), size, readable, initialized), "executable": executable}
        for name, start, size, readable, executable, initialized in RECORDED["segments"]])
    result.data_items = [dict(zip(("label", "address", "size", "type", "block"), row)) for row in RECORDED["items"]]
    result.types = [dict(zip(("name", "kind", "category", "size", "path"), row)) for row in RECORDED["types"]]
    result.layouts = {name: (RECORDED["sizes"][name], fields) for name, fields in RECORDED["layouts"].items()}
    result.enums = {"gs_level": (4, {"GS_LEVEL_OFF": 0, "GS_LEVEL_LOW": 3, "GS_LEVEL_MID": 7, "GS_LEVEL_HIGH": 12})}
    result.pointers = [(int(place, 16), int(target, 16), kind) for place, target, kind, _ in RECORDED["references"]]
    result.users, result.pcode, result.about = RECORDED["users"], RECORDED["pcode"], facts
    result.parts, result.notes, result.memory, result.strings = {}, {}, {}, []
    return result


class Typed(Ghidra):
    """Also answers for types, saved bytes and p-code."""

    def links(self, program):
        facts = self.programs[program]
        yield from ((item.at, *ref) for rows in facts.parts.values() for item in rows for ref in item.refs)
        yield from (row if len(row) == 3 else (*row, "DATA") for row in facts.pointers)

    def about(self, program, address, fields):
        facts = getattr(self.programs[program], "about", {}).get(f"{int(address, 16):08x}")
        if facts is None:
            return super().about(program, address, fields)
        name, size, signature, end, parameters = facts
        known = {"signature": signature, "body_start": f"{int(address, 16):08x}", "body_end": end, "comments": [],
                 "parameters": [{"ordinal": at, "name": one[0], "type": one[1], "storage": one[2]}
                                for at, one in enumerate(parameters)]}
        return {"name": name, "size": size, "address": f"{int(address, 16):08x}", "revision": REVISION,
                **{key: known[key] for key in fields.split(",") if key in known}}

    def answer_find_data_types(self, program, offset, limit):
        return self.paged("data_types", self.programs[program].types, program, offset, limit)

    def answer_get_struct_layout(self, program, struct_name):
        size, fields = self.programs[program].layouts[struct_name]
        return self.answer(program, "get_struct_layout") or {
            "program": basename(program), "name": struct_name, "size": size, "alignment": 8, "fields": [
                {"offset": at, "size": width, "type": kind, "name": name} for at, width, kind, name in fields]}

    def answer_get_enum_values(self, program, enum_name):
        size, members = self.programs[program].enums[enum_name]
        return {"program": basename(program), "name": enum_name, "size": size, "values": [
            {"name": name, "value": value, "hex": f"0x{value & 0xffffffffffffffff:X}"} for name, value in members.items()]}

    def answer_get_type_size(self, program, type_name):
        item = next(item for item in self.programs[program].types if item["name"] == type_name)
        return {"program": basename(program), "type_name": type_name, "size": item["size"], "alignment": 4,
                "path": item["path"]}

    def answer_find_type_users(self, program, type_name, timeout_seconds, field=None):
        places = self.programs[program].users.get(f"{type_name}|{field or ''}", [])
        rows = [{"name": self.around(program, int(place, 16))["name"], "address": place} for place in places]
        return {"program": basename(program), "type_name": type_name, "type_path": "/" + type_name, "functions": rows,
                "count": len(rows), "total_functions": len(rows), "total_refs": len(rows), "truncated": False,
                "timed_out": False, "timeout_seconds": timeout_seconds, "elapsed_ms": 1,
                **({"field": field} if field else {})}

    def answer_get_function_pcode(self, program, function, granularity):
        reply = pcode_reply("\n".join(self.programs[program].pcode[f"{int(function, 16):08x}"]))
        codes = {"flags": dict.fromkeys(FLAGS, False)}
        for one in (one for part in reply["basic_blocks"] for one in part["pcodes"]):
            one["opcode"] = 1
            for node in [*one["inputs"], *([one["output"]] if "output" in one else [])]:
                node.update({**codes["flags"], **node})
        name = self.around(program, int(function, 16))["name"]
        return self.answer(program, "get_function_pcode") or {
            "program": basename(program), "name": name, "address": f"{int(function, 16):08x}",
            "resolved_function": {"name": name, "address": f"{int(function, 16):08x}"}, **reply}

    def answer_read_memory(self, program, address, length):
        at = int(address, 16)
        start, saved = next(((start, saved) for start, saved in self.programs[program].memory.items()
                             if start <= at < start + len(saved)), (at, b""))
        data = saved[at - start:at - start + length]
        return {"program": basename(program), "address": address[2:], "length": len(data), "data": list(data),
                "hex": data.hex()}

    def answer_search_byte_patterns(self, program, pattern):
        rows = [{"address": f"{start + at:08x}"} for start, saved in self.programs[program].memory.items()
                for at in range(len(saved)) if saved.startswith(bytes.fromhex(pattern), at)]
        return rows or [{"note": "No matches found"}]


def session(monkeypatch, work, **programs):
    lab = Typed(**(programs or {"gs": recorded()}))
    monkeypatch.setattr(research, "clock", lab.clock)

    async def run(reader, _):
        handles = await opened(reader, lab)
        first = next(iter(handles.values()))

        async def go(tool, **arguments):
            many = tool in ("find_global", "find_field", "find_type")
            return await ask(reader, tool, **{**({"program_ids": [first]} if many else {"program_id": first}), **arguments})
        go.reader, go.first, go.handles = reader, first, handles
        await work(go, lab)
    running(run, lab)


def paths():
    """The fields of the key that a path can name, with who touches them how."""
    found = {}
    for user, item, path, kind, _ in KEY:
        if path:
            text = re.sub(r"\.?\[\*\]", "[]", f"{item}.{path}")
            found.setdefault(text, {}).setdefault(user, set()).add(kind)
    return found


# field_accesses.

def test_every_access_of_the_key_is_found_with_its_kind(monkeypatch):
    async def work(go, lab):
        total, methods = 0, set()
        for path, users in paths().items():
            record = await go("field_accesses", field=path)
            rows = {}
            for row in record["rows"]:
                rows.setdefault(row["function"], set()).add(row["kind"])
                methods.add(row["method"])
            for user, kinds in users.items():
                total += len(kinds)
                assert user in rows, (path, user)
                for kind in kinds:
                    # A write to a bit field also reads the byte that it is in. A returned address is an escape.
                    bits = ":" in record["searched"][0]["type"]
                    same = {"write": {"write", "rmw"} if bits else {"write"}, "addr": {"addr", "escape"}}.get(kind, {kind})
                    assert rows[user] & same, (path, user, kind, rows[user])
            # What is listed beside the key is another view of the same bytes, or marked as not sure.
            for row in record["rows"]:
                if row["function"] not in users and not row.get("possible"):
                    assert "bind_addr" in path or "peers[" in path, (path, row)
            assert ("accesses", "pointer_accesses_not_complete") in gaps(record)
        assert total == 48 and methods == {"direct", "global-alias", "type", "join"}
    session(monkeypatch, work)


def test_a_helper_that_gets_the_address_is_followed(monkeypatch):
    async def work(go, lab):
        record = await go("field_accesses", field="g_cfg.net.primary.timeout_ms")
        rows = {(row["function"], row["kind"], row["method"], row.get("passed_to")) for row in record["rows"]}
        assert ("gs_tune", "addr", "direct", "gs_add_u32") in rows and ("gs_add_u32", "rmw", "join", None) in rows
        # The same helper also gets other addresses. Only this field has this row.
        other = await go("field_accesses", field="g_cfg.net.backup.timeout_ms")
        assert "gs_add_u32" not in {row["function"] for row in other["rows"]}
    session(monkeypatch, work)


def test_the_kinds_can_be_filtered_and_the_rest_is_counted(monkeypatch):
    async def work(go, lab):
        whole = await go("field_accesses", field="g_cfg.net.backup.port")
        writes = await go("field_accesses", field="g_cfg.net.backup.port", kind="write")
        assert {row["kind"] for row in writes["rows"]} <= {"write", "rmw"}
        left = writes["searched"][0].get("left_out", {}).get("other_kinds", 0)
        assert left > 0 and len(writes["rows"]) + left == len(whole["rows"])
    session(monkeypatch, work)


def test_no_function_whose_c_names_the_field_is_left_out(monkeypatch):
    async def work(go, lab):
        (program,), unknown = lab.programs.values(), 0
        for key, places in program.users.items():
            name, field = key.split("|")
            if not field or not places or name not in program.layouts:
                continue
            for place in (f"{name}.{field}", *(path for path in paths() if path.endswith(f".{field}"))):
                record = await go("field_accesses", field=place)
                if place.startswith(name) and ":" not in record["searched"][0].get("type", ":"):
                    assert {f"function:{int(one, 16):08x}" for one in places} <= {row["function_id"] for row in record["rows"]}, place
                writes = await go("field_accesses", field=place, kind="write")
                for row in record["rows"]:
                    if row["kind"] == "unknown":
                        # It can be a write too.
                        assert row in writes["rows"]
                        unknown += 1
                        assert row["sites"] == [] and row["possible"] and row["method"] == "type"
                        assert not [one for one in record["rows"] if one is not row and one["function"] == row["function"]]
        assert unknown
    session(monkeypatch, work)


def test_a_bit_field_says_that_users_can_be_missing(monkeypatch):
    async def work(go, lab):
        (program,) = lab.programs.values()
        width, fields = program.layouts["gs_endpoint"]
        program.layouts = {**program.layouts, "gs_endpoint": (width, [
            (at, size, "uint:3" if name == "port" else kind, name) for at, size, kind, name in fields])}
        record = await go("field_accesses", field="gs_endpoint.port")
        assert "unknown" not in record["searched"][0]["kinds"]
        assert [gap for gap in record["unknown"] if "which of them use a bit field" in gap.get("subject", "")]
    session(monkeypatch, work)


def test_a_stopped_search_says_that_any_function_can_be_missing(monkeypatch):
    async def work(go, lab):
        whole = lab.answer_find_type_users
        monkeypatch.setattr(lab, "answer_find_type_users", lambda *args, **more: {**whole(*args, **more), "timed_out": True})
        for _ in range(2):
            record = await go("field_accesses", field="gs_endpoint.port")
            gap, = (gap for gap in record["unknown"] if gap["reason"] == "timed_out")
            assert "gs_endpoint.port stopped after 20 seconds, and each function that has no row" in gap["subject"]
    session(monkeypatch, work)


def test_what_one_function_touches(monkeypatch):
    async def work(go, lab):
        record = await go("field_accesses", function="gs_apply")
        assert {(row["path"], row["kind"]) for row in record["rows"]} >= {
            ("gs_big_config.net.backup.port", "write"), ("gs_big_config.net.backup.timeout_ms", "rmw"),
            ("gs_big_config.flags", "read"), ("gs_big_config.rules[3].prio", "write")}
        record = await go("field_accesses", function="gs_rule_weight_sum")
        assert [(row["path"], row["kind"]) for row in record["rows"]] == [("g_cfg.rules[].weight", "read")]
    session(monkeypatch, work)


@pytest.mark.parametrize("given, named", [
    ({}, None), ({"field": "g_cfg.magic", "function": "main"}, None),
    ({"field": "g_cfg.magic", "length": 4}, "length"), ({"function": "main", "length": 4}, "length"),
    ({"field": "g_cfg->390", "length": 4}, "field"), ({"field": "g_cfg->0x8", "length": 0}, "length"),
    ({"function": "global:5000"}, "function")])
def test_field_accesses_refuses_what_it_cannot_mean(given, named, monkeypatch):
    async def work(go, lab):
        result = await go.reader.dispatch("field_accesses", {"program_id": go.first, **given})
        assert result["error"]["code"] == "INVALID_ARGUMENTS"
        assert result["error"].get("argument") == named
    session(monkeypatch, work)


def test_a_field_that_does_not_exist_is_not_an_unused_one(monkeypatch):
    async def work(go, lab):
        record = await go("field_accesses", field="g_cfg.net.nope")
        assert record["rows"] == [] and record["answer"] == "unknown" and gaps(record) == {("field", "lookup_failed")}
        record = await go("field_accesses", field="nothing.at_all")
        assert record["searched"][0]["not_found"] == ["nothing.at_all"]
        # The members of a union are not in the reply, so the answer is about all of its bytes.
        record = await go("field_accesses", field="g_cfg.net.bind_addr.v4")
        assert record["searched"][0]["path"] == "g_cfg.net.bind_addr" and ("union_members", "not_reported_by_bridge") in gaps(record)
    session(monkeypatch, work)


def pair(globals_, **rest):
    """Two functions that get a pointer to a struct node, which `globals_` hold."""
    result = program([("touch", 0x2000, 16, "2000 RET"), ("other", 0x2100, 16, "2100 RET")], segments=[
        code(".text", 0x2000, 0x1000), block(".data", 0x5000, 0x1000)],
        data=[(name, 0x5000 + 0x100 * at, size, kind) for at, (name, size, kind) in enumerate(globals_)])
    result.types = [{"name": name, "kind": kind, "category": "/", "size": size, "path": "/" + name} for name, kind, size in (
        ("node", "struct", 16), ("hub", "struct", 40), ("node_t", "typedef", 16), ("int", "primitive", 4))]
    result.layouts = {"node": (16, [(0, 8, "node *", "next"), (8, 4, "int", "count")]),
                      "hub": (40, [(0, 16, "node", "left"), (16, 16, "node_t", "right"), (32, 4, "int", "id")])}
    result.users = {"node|count": ["00002000"]}
    result.about = {"00002000": ["touch", 16, "void touch(node * n)", "0000200f", [["n", "node *", "RDI:8"]]]}
    result.pcode = {"00002000": ["block 00002000 00002008",
                                 "00002000 uniq:100:8 = INT_ADD reg:38:8 const:8:8",
                                 "00002000 uniq:200:4 = LOAD const:1:8 uniq:100:8",
                                 "00002008 RETURN const:0:8 uniq:200:4"]}
    result.memory, result.enums = {}, {}
    for key, value in rest.items():
        setattr(result, key, value)
    return result


def test_a_pointer_is_the_one_global_of_its_type_or_one_of_several(monkeypatch):
    async def one(go, lab):
        row, = (await go("field_accesses", field="g_node.count"))["rows"]
        assert (row["path"], row["kind"], row["method"]) == ("g_node.count", "read", "type")
        # The struct can also be on the heap.
        assert (row["possible"], row["could_be"], row["could_be_total"]) == (True, ["g_node"], 1)
    session(monkeypatch, one, app=pair([("g_node", 16, "node")]))

    async def several(go, lab):
        # The other two are in the hub, one of them under the name of a typedef.
        row, = (await go("field_accesses", field="g_hub.right.count"))["rows"]
        assert row["possible"] is True and row["could_be_total"] == 3
        assert row["could_be"] == ["g_node", "g_hub.left", "g_hub.right"]
        # For the type itself every one of them counts.
        row, = (await go("field_accesses", field="node.count"))["rows"]
        assert "possible" not in row
    session(monkeypatch, several, app=pair([("g_node", 16, "node"), ("g_hub", 40, "hub")]))


def test_field_accesses_that_ran_out_of_time_go_on(monkeypatch):
    async def work(go, lab):
        lab.slow["/v2/gs", "get_function_pcode"] = 8
        found = await pages(go.reader, "field_accesses", program_id=go.first, field="g_cfg.magic")
        assert len(found) > 1 and ("basic_blocks", "time_budget") in gaps(found[0])
        lab.slow.clear()
        assert found[-1]["rows"] == (await go("field_accesses", field="g_cfg.magic"))["rows"]
    session(monkeypatch, work)


@pytest.mark.parametrize("dims, at, width, expected", [
    ((), 8, 4, True), ((), 12, 4, False), ((), 7, 1, False), ((), 0, 16, True), (((16, 4),), 40, 4, True),
    (((16, 4),), 72, 4, False), (((16, 4),), 36, 4, False), (((64, 2), (16, 4)), 64 + 24, 1, True), (((0, 4),), 8, 4, False)])
def test_bytes_touch_a_field_in_any_of_its_elements(dims, at, width, expected):
    assert research_fields._hits(8, dims, 4, at, width) is expected


# find_global and find_field.

def test_globals_are_found_by_name_and_by_type(monkeypatch):
    async def work(go, lab):
        record = await go("find_global")
        assert [row["name"] for row in record["rows"]][:3] == ["g_cfg", "gs_cmds", "g_mod"]
        assert record["rows"][0] == {"program": "gs", "id": "global:00407040", "name": "g_cfg", "type": "gs_big_config",
                                     "size": 67712, "block": ".data"}
        assert [row["name"] for row in (await go("find_global", type="gs_cmd"))["rows"]] == ["gs_cmds"]
        assert [row["name"] for row in (await go("find_global", query="ACTIVE"))["rows"]] == ["gs_active"]
        assert ("globals", "undefined_addresses_not_listed") in gaps(record)
    session(monkeypatch, work)


def test_a_field_is_found_with_its_whole_path(monkeypatch):
    async def work(go, lab):
        rows = (await go("find_field", query="timeout_ms"))["rows"]
        assert [(row["path"], row["offset"], row.get("elements")) for row in rows] == [
            ("g_cfg.net.primary.timeout_ms", 52, None), ("g_cfg.net.backup.timeout_ms", 108, None),
            ("g_cfg.net.peers[].timeout_ms", 164, 8)]
        assert {(row["struct"], row["struct_offset"]) for row in rows} == {("gs_endpoint", 44)}
        for query in ("backup.timeout_ms", "net.backup.timeout_ms", "g_cfg->net.backup.timeout_ms"):
            assert [row["address"] for row in (await go("find_field", query=query))["rows"]] == ["004070ac"]
        row, = (await go("find_field", query="quot"))["rows"]
        assert (row["path"], row["method"]) == ("g_cfg.channels[].quota", "contains")
        # Each path is one that field_accesses takes.
        for row in rows:
            assert (await go("field_accesses", field=row["path"]))["searched"][0]["address"] == row["address"]
    session(monkeypatch, work)


def test_a_typedef_leads_to_its_struct_only_when_there_is_no_doubt():
    def kinds(*rows):
        return research_data.Types([{"name": name, "kind": kind, "size": size, "path": "/" + name} for name, kind, size in rows])
    types = kinds(("link", "struct", 24), ("link_t", "typedef", 24), ("_IO_FILE", "struct", 216), ("FILE", "typedef", 216),
                  ("pool_s", "struct", 8), ("pool_t", "typedef", 16))
    assert types.struct("link_t") == "link" and types.struct("link") == "link"
    # Another name, or another size, can be another type.
    assert types.struct("FILE") is None and types.struct("pool_t") is None and types.struct("absent") is None


# find_type.

def test_a_number_is_named_by_an_enum_and_back(monkeypatch):
    async def work(go, lab):
        row, = (await go("find_type", value="7"))["rows"]
        assert row["name"] == "gs_level" and row["members"] == [{"name": "GS_LEVEL_MID", "value": 7, "hex": "0x7"}]
        assert (await go("find_type", query="gs_level_high"))["rows"][0]["members"][0]["value"] == 12
        assert (await go("find_type", query="gs_level"))["rows"][0]["member_total"] == 4
        assert (await go("find_type", value="8"))["answer"] == "none"
        row, = (await go("find_type", query="gs_big_config"))["rows"]
        assert (row["kind"], row["size"], row["globals"]) == ("struct", 67712, ["g_cfg"])
        result = await go.reader.dispatch("find_type", {"program_ids": [go.first]})
        assert result["error"]["code"] == "INVALID_ARGUMENTS"
    session(monkeypatch, work)


@pytest.mark.parametrize("size, value, number, same", [
    (4, -5, 0xFFFFFFFB, True), (4, -5, -5, True), (4, 0xFFFFFFFB, -5, True), (8, -5, 0xFFFFFFFB, False), (1, 7, 7, True),
    (1, 7, 0x107, False)])
def test_a_value_is_compared_at_the_width_of_the_enum(size, value, number, same):
    assert research_data._same({"size": size}, value, number) is same


def test_flags_are_named_together_only_if_they_make_the_whole_value():
    members = [{"name": name, "value": value} for name, value in (("READ", 1), ("WRITE", 2), ("ALL", 7))]

    def named(number):
        return [one["name"] for one in research_data._with_value({"size": 4}, members, number)]
    assert named(3) == ["READ", "WRITE"] and named(7) == ["ALL"] and named(5) == []


# find_number.

def test_a_number_is_found_in_every_form_and_place(monkeypatch):
    lines = """
        2000 MOV EAX, 0x1f90
        2005 MOV ECX, 0x901f
        200a MOV EDX, dword ptr [RDI + 0x1f90]
        2010 MOV ESI, 0xffffe070
        2015 LEA RAX, [RCX*0x8 + 0x51f90]
        201a RET"""
    app = pair([("limits", 16, "node")], memory={0x5000: struct.pack("<QIHH", 0, 0x1F90, 0x1F90, 0x5555)})
    app.functions[0]["size"], app.parts[0x2000] = 0x20, listing(lines)

    async def work(go, lab):
        record = await go("find_number", value="8080")
        assert [(row["address"], row["kind"], row["encoding"]) for row in record["rows"]] == [
            ("00002000", "immediate", "value"), ("0000200a", "displacement", "value"), ("00002010", "immediate", "negated"),
            ("00002005", "immediate", "swapped_16"), ("00005008", "data", "value")]
        assert record["rows"][0]["function"] == "touch" and record["rows"][-1]["path"] == "limits.count"
        # The two bytes at 0x500c are only looked for when the question is about data.
        assert ("data", "not_searched") in gaps(record)
        record = await go("find_number", value="0x1f90", scope="data")
        assert [row["address"] for row in record["rows"]] == ["00005008", "0000500c"] and record["unknown"] == []
        assert (await go("find_number", value="0x1f90", function="other"))["rows"] == []
    lab_scan = Typed.answer_search_instructions

    def whole(self, program, limit, operand_pattern, function=None):
        if function is not None:
            return lab_scan(self, program, function, limit, operand_pattern=operand_pattern)
        reply = lab_scan(self, program, "0x2000", limit, operand_pattern=operand_pattern)
        del reply["resolved_function"]
        return {**reply, "scope": "program"}
    monkeypatch.setattr(Typed, "answer_search_instructions", whole)
    session(monkeypatch, work, app=app)


@pytest.mark.parametrize("operands, use", [
    ("EAX, 0x27", "immediate"), ("EAX, dword ptr [RBP + 0x27]", "displacement"), ("EAX, dword ptr [RBP + -0x27]", "displacement"),
    ("EAX, dword ptr [0x00000027]", "address"), ("EAX, dword ptr [RAX*0x27]", None), ("EAX, 0x270", None), ("0x127", None)])
def test_how_an_instruction_holds_a_number(operands, use):
    assert (research_data._uses(operands.lower(), 0x27) or (None,))[0] == use


# read_data.

def test_saved_values_are_shown_by_their_type(monkeypatch):
    saved = struct.pack("<QiIhBBQ6s2xd", 0x3000, -5, 0x2C, 7, 0b10110101, 1, 0x2100, b"abc", 1.5)
    app = pair([("table", 48, "mix[1]")], memory={0x5000: saved, 0x3000: b"north\0"}, enums={"mode": (4, {"FAST": 0x2C})})
    app.types += [{"name": name, "kind": kind, "category": "/", "size": size, "path": "/" + name}
                  for name, kind, size in (("mix", "struct", 48), ("mode", "enum", 4), ("hook_fn", "typedef", 8))]
    app.layouts["mix"] = (48, [
        (0, 8, "char *", "name"), (8, 4, "int", "code"), (12, 4, "mode", "how"), (16, 2, "ushort", "port"),
        (18, 1, "uchar:3", "low"), (18, 1, "uchar:5", "high"), (19, 1, "bool", "on"), (20, 8, "hook_fn", "hook"),
        (28, 6, "char[6]", "tag"), (36, 8, "double", "ratio")])
    app.segments.append(block(".rodata", 0x3000, 0x100))
    app.data_items.append({"block": ".rodata", "address": "00003000", "label": "s_north", "type": "string", "size": 6})

    async def work(go, lab):
        record = await go("read_data", target="table")
        assert {row["path"].partition(".")[2]: row["value"] for row in record["rows"]} == {
            "name": "0x3000", "code": "-5", "how": "44 (FAST)", "port": "7", "low": "5", "high": "22 (0x16)"[:2],
            "on": "true", "hook": "0x2100", "tag": "abc", "ratio": "1.5"}
        rows = {row["path"]: row for row in record["rows"]}
        assert rows["table[0].name"]["to"] == {"id": "string:00003000", "text": "north"}
        assert rows["table[0].hook"]["to"] == {"id": "function:00002100", "name": "other"}
        row, = (await go("read_data", target="table[0].code"))["rows"]
        assert row["value"] == "-5"
        row, = (await go("read_data", target="0x5008"))["rows"]
        assert (row["path"], row["value"]) == ("table[0].code", "-5")
        row, = (await go("read_data", target="0x5008", length=4))["rows"]
        assert row["value"] == "fbffffff"
    session(monkeypatch, work, app=app)


def test_bytes_that_are_only_blanks_are_shown(monkeypatch):
    app = pair([("table", 48, "char[48]")], memory={0x5000: b" " * 48})

    async def work(go, lab):
        row, = (await go("read_data", target="0x5000", length=4))["rows"]
        assert (row["value"], row["text"]) == ("20202020", "    ")
    session(monkeypatch, work, app=app)


def test_pointers_are_shown_also_if_there_was_no_time_to_follow_them(monkeypatch):
    app = pair([("table", 16, "char *[2]"), ("s1", 6, "string"), ("s2", 6, "string")],
               memory={0x5000: struct.pack("<QQ", 0x5100, 0x5200), 0x5100: b"hello\0", 0x5200: b"world\0"})

    async def work(go, lab):
        lab.slow["/v2/app", "read_memory"] = 21
        first = await go("read_data", target="table")
        assert [row["value"] for row in first["rows"]] == ["0x5100", "0x5200"] and gaps(first) == {("data", "time_budget")}
        lab.slow.clear()
        whole = await go("read_data", target="table")
        assert [row["to"]["text"] for row in whole["rows"]] == ["hello", "world"]
    session(monkeypatch, work, app=app)


def test_bytes_at_the_end_of_the_address_space_are_shown(monkeypatch):
    app = pair([], memory={(1 << 64) - 256: b"\1" * 256})
    app.segments.append(block(".top", (1 << 64) - 256, 256))

    async def work(go, lab):
        row, = (await go("read_data", target="0xffffffffffffff00", length=512))["rows"]
        assert row["value"] == "01" * 256
    session(monkeypatch, work, app=app)


def test_data_that_is_not_in_the_file_is_not_zero(monkeypatch):
    async def work(go, lab):
        record = await go("read_data", target="g_mod")
        assert record["rows"] == [] and gaps(record) == {("data", "uninitialized")}
        record = await go("read_data", target="gs_net.mtu")
        assert record["rows"] == [] and gaps(record) == {("data", "not_read")}
        assert (await go("read_data", target="absent"))["searched"][0]["not_found"] == ["absent"]
        assert gaps(await go("read_data", target="g_cfg.rules[512].id")) == {("field", "target_not_reported")}
    session(monkeypatch, work)
