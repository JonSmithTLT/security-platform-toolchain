"""read_function, calls, references and find_string, on two made programs that a small model of Ghidra answers for.

The model derives every reply from one list of instructions, so the callers and the callees of a function agree
as they do in Ghidra. The replies have the exact shapes that the pinned bridge sends: Lab.read() decodes them.
.github/ci/qualify-reader.sh asks the same tools about compiled programs in the real image.
"""

import hashlib
import re
from posixpath import basename
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import research, research_read
from commands.ghidra_reader.config import ReaderError
from test_reader_research import running
from test_reader_research_find import REVISION, Shelf, ask, code, made, opened, pages, sent
from test_reader_research_limits import block, function, no_endless_call  # noqa: F401


LOGGED = "job %d failed on %s: retry later"


def listing(text):
    """Read lines such as: 2004 CALL 0x00001010 -> 1010 UNCONDITIONAL_CALL"""
    rows = []
    for line in text.strip().splitlines():
        body, _, target = line.strip().partition(" -> ")
        place, mnemonic, *operands = body.split(" ", 2)
        refs = [tuple(part.split()) for part in target.split(", ")] if target else []
        rows.append(SimpleNamespace(at=int(place, 16), mnemonic=mnemonic, operands=" ".join(operands),
                                    refs=[(int(to, 16), kind) for to, kind in refs]))
    return rows


def program(functions, *, data=(), pointers=(), strings=(), raw=b"", **rest):
    """One program. A function is (name, start, size, listing, changes to its row)."""
    rows, parts = [], {}
    for name, start, size, text, *more in functions:
        rows.append({**function(name, start, **(more[0] if more else {})), "size": size})
        parts[start] = listing(text)
    result = made(rows, **rest)
    result.parts, result.pointers, result.raw, result.notes = parts, list(pointers), raw, {}
    result.data_items = [{"block": ".data", "address": f"{start:08x}", "label": label, "type": kind, "size": size}
                         for label, start, size, kind in data]
    result.strings = [{"address": f"{start:08x}", "value": text, "encoding": "ascii"} for start, text in strings]
    return result


THUNK = {"is_thunk": True}


def app(**changes):
    return program([
        ("send", 0x1010, 6, "1010 JMP qword ptr [0x00004000] -> 6000 COMPUTED_CALL_TERMINATOR", THUNK),
        ("main", 0x2000, 0x40, """
            2000 PUSH RBP
            2004 CALL 0x00002100 -> 2100 UNCONDITIONAL_CALL
            2009 LEA RDI, [0x5000] -> 5000 DATA
            2010 CALL 0x00002100 -> 2100 UNCONDITIONAL_CALL
            2015 RET"""),
        ("work", 0x2100, 0x40, """
            2100 MOV EAX, dword ptr [0x00005010] -> 5010 READ
            2106 MOV dword ptr [0x00005014], EAX -> 5014 WRITE
            2110 LEA RSI, [0x3000] -> 3000 PARAM
            2118 CALL 0x00001010 -> 1010 UNCONDITIONAL_CALL
            2120 CALL qword ptr [RAX*0x8 + 0x5000] -> 2200 COMPUTED_CALL
            2128 JA 0x00002300 -> 2300 CONDITIONAL_JUMP
            2130 RET"""),
        ("on_open", 0x2200, 0x20, "2200 JMP 0x00002280 -> 2280 UNCONDITIONAL_JUMP"),
        ("on_close", 0x2240, 0x20, "2240 RET"),
        ("finish", 0x2280, 0x20, """
            2280 JMP qword ptr [RAX*0x8 + 0x3100] -> 2288 COMPUTED_JUMP, 2290 COMPUTED_JUMP
            2288 RET
            2290 RET"""),
        ("work.cold", 0x2300, 0x10, "2300 CALL 0x00001010 -> 1010 UNCONDITIONAL_CALL"),
        # Ghidra keeps a function without code for each import.
        ("send", 0x6000, 1, ""),
    ], **{"segments": [
        code(".plt", 0x1000, 0x100), code(".text", 0x2000, 0x1000), block(".rodata", 0x3000, 0x700),
        block(".eh_frame", 0x3800, 0x100), block(".got", 0x4000, 0x100), block(".data", 0x5000, 0x100),
        block("EXTERNAL", 0x6000, 0x100, initialized=False)],
        "imports": ["send"], "calls": {}, "strings": [(0x3000, LOGGED), (0x3020, "failed"), (0x3040, "closed doors")],
        # The table of handlers, the slot of the stub, and what the unwind table says about main.
        "pointers": [(0x5000, 0x2200), (0x5008, 0x2240), (0x4000, 0x6000), (0x3810, 0x2000)],
        "data": [("handlers", 0x5000, 16, "pointer[2]"), ("state", 0x5010, 8, "state_t")], **changes})


def library():
    return program([
        ("send", 0x101000, 0x20, "101000 CALL 0x00101100 -> 101100 UNCONDITIONAL_CALL"),
        ("flush", 0x101100, 0x20, "101100 RET"),
    ], exports=[("send", 0x101000)], raw=b"\0magic-7\0", segments=[
        code(".text", 0x101000, 0x1000), block(".rodata", 0x103000, 0x100)])


class Ghidra(Shelf):
    """Answers each route from the instructions of the program."""

    # What the file exports has a reference from no instruction.
    exported = frozenset({"0x2000"})

    def around(self, program, place):
        for row in self.programs[program].functions:
            start = int(row["address"], 16)
            if start <= place < start + row["size"]:
                return row

    def links(self, program):
        """Every reference as (from, to, type)."""
        facts = self.programs[program]
        yield from ((item.at, *ref) for rows in facts.parts.values() for item in rows for ref in item.refs)
        yield from ((place, target, "DATA") for place, target in facts.pointers)

    def reference(self, program, place, kind):
        user = self.around(program, place)
        return {"from_address": f"{place:08x}", "type": kind, **({"from_function": user["name"]} if user else {})}

    def answer_get_xrefs_to(self, program, addresses):
        found = {address: [] for address in addresses.split(",")}
        for place, target, kind in self.links(program):
            if f"0x{target:x}" in found:
                found[f"0x{target:x}"].append(self.reference(program, place, kind))
        for entry in self.exported & found.keys():
            found[entry].append({"from_address": "Entry Point", "type": "EXTERNAL"})
        return self.answer(program, "get_xrefs_to") or {
            "program": basename(program), "references_by_address": found, "count": len(found)}

    def answer_get_xrefs_from(self, program, address, offset, limit):
        rows = []
        for place, target, kind in self.links(program):
            if place == int(address, 16):
                known = next((row["name"] for row in self.programs[program].functions
                              if int(row["address"], 16) == target), None)
                rows.append(f"To {target:08x}" + (f" to function {known}" if known else "") + f" [{kind}]")
        return self.paged("references", rows, program, offset, limit)

    def answer_search_instructions(self, program, function, limit, mnemonic="", operand_pattern=""):
        parts = self.programs[program].parts[int(function, 16)]
        rows = [{"address": {"address": f"{item.at:08x}"}, "mnemonic": item.mnemonic, "operands": item.operands,
                 "length": 1, "bytes": "90"} for item in parts
                if mnemonic in ("", item.mnemonic) and operand_pattern in item.operands]
        name = self.around(program, int(function, 16))["name"]
        return self.answer(program, "search_instructions") or {
            "program": basename(program), "matches": rows, "match_count": len(rows), "instructions_scanned": len(parts),
            "truncated": False, "scope": f"function:{name}", "mnemonic_filter": mnemonic,
            "operand_filter": operand_pattern, "resolved_function": {"name": name, "address": function[2:]}}

    def about(self, program, address, fields):
        row = self.around(program, int(address, 16))
        if row is None:
            return {"error": f"Function not found: '{address}' (no function at or containing that address, or by name)"}
        start, size = int(row["address"], 16), row["size"]
        note = self.programs[program].notes.get(row["name"], {})
        body = note.get("body") or [f"  line_{number}();" for number in range(note.get("lines", 3))]
        known = {"signature": f"void {row['name']}(int a)", "body_start": row["address"],
                 "body_end": f"{note.get('end', start + size - 1):08x}", "comments": note.get("comments", []),
                 "parameters": [{"ordinal": 0, "name": "a", "type": "int", "storage": "EDI:4"}],
                 "locals": [{"name": "n", "type": "long", "is_phantom": False, "in_decompiled_code": True}],
                 "decompiled_code": "\n".join([f"void {row['name']}(int a)", "{", *body, "}"])}
        asked = [field for field in fields.split(",") if field in known]
        if "decompiled_code" in asked and note.get("late"):
            # Ghidra passed its time limit for this function.
            return {"name": row["name"], "size": size, "address": row["address"], "language_id": "x86:LE:64:default",
                    "variant": "default", "revision": {**REVISION, "decompiled": False}, "decompile_failed": True,
                    "decompile_error": f"Exception while decompiling {row['address']}: process: timeout",
                    **{key: known[key] for key in asked if key != "decompiled_code"}}
        compiled = {"language_id": "x86:LE:64:default", "variant": "default"} if "decompiled_code" in asked else {}
        return {"name": row["name"], "size": size, "address": row["address"], **compiled,
                "revision": {**REVISION, "decompiled": bool(compiled)}, **{key: known[key] for key in asked},
                **({"plate_comment": note["plate"]} if "plate" in note and "plate_comment" in fields else {})}

    def answer_get_functions(self, program, fields, include_disasm, include_call_context=False, functions=None, function=None):
        if function is not None:
            row, parts = self.about(program, function, ""), self.programs[program].parts[int(function, 16)]
            return {**row, "program": basename(program), "resolved_function": {
                "name": row["name"], "address": row["address"]}, "disassembly": [
                    {"address": f"{item.at:08x}", "mnemonic": item.mnemonic, "operands": item.operands} for item in parts]}
        found = {address: self.about(program, address, fields) for address in functions.split(",")}
        return self.answer(program, "get_functions") or {
            "program": basename(program), "functions": found, "requested": len(found),
            "count": sum("error" not in row for row in found.values())}

    def answer_disassemble_function(self, program, address):
        parts, row = self.programs[program].parts[int(address, 16)], self.around(program, int(address, 16))
        return {"program": basename(program), "resolved_function": {"name": row["name"], "address": row["address"]},
                "count": len(parts), "instructions": [
                    {"address": f"{item.at:08x}", "instruction": f"{item.mnemonic} {item.operands}".strip()}
                    for item in parts]}

    def answer_search_strings(self, program, offset, limit, **_):
        rows = self.programs[program].strings
        return self.answer(program, "search_strings") or {
            "program": basename(program), "matches": rows[offset:offset + limit], "total": len(rows), "offset": offset,
            "limit": limit}

    def answer_search_byte_patterns(self, program, pattern):
        at = self.programs[program].raw.find(bytes.fromhex(pattern))
        return [{"address": f"{0x103000 + at:08x}"}] if at >= 0 else [{"note": "No matches found"}]


def ghidra(monkeypatch, **programs):
    lab = Ghidra(**programs)
    monkeypatch.setattr(research, "clock", lab.clock)
    return lab


def session(monkeypatch, work, **programs):
    """Open the programs, and give `work` a function that asks one tool about the first of them."""
    lab = ghidra(monkeypatch, **(programs or {"app": app()}))

    async def run(reader, _):
        handles = await opened(reader, lab)
        first = next(iter(handles.values()))

        async def go(tool, **arguments):
            key, value = ("program_ids", [first]) if tool == "find_string" else ("program_id", first)
            return await ask(reader, tool, **{key: value, **arguments})
        await work(go, lab, SimpleNamespace(reader=reader, handles=handles, first=first))
    running(run, lab)


def edges(record, up=False):
    """The far end of each edge, with its kind and the way there."""
    key = "caller" if up else "callee"
    return {(row["depth"], row.get(key), row["kind"], row.get("via")) for row in record["rows"]}


def gaps(record):
    return {(gap["fact"], gap["reason"]) for gap in record["unknown"]}


# calls.

def test_callees_are_every_way_out_of_a_function(monkeypatch):
    async def work(go, lab, _):
        record = await go("calls", function="work", direction="callees", detail="full")
        assert edges(record) == {(1, "send", "call", None), (1, "on_open", "indirect", None),
                                 (1, "work.cold", "split_part", None)}
        chosen, = [row for row in record["rows"] if row["kind"] == "indirect"]
        assert chosen["instruction"] == "CALL qword ptr [RAX*0x8 + 0x5000]" and chosen["sites"] == ["00002120"]
        # The table holds on_close too, which Ghidra did not name.
        assert gaps(record) == {("callee", "library_not_open"), ("callee", "indirect_target")}
        outside, = [row for row in record["rows"] if row["callee"] == "send"]
        assert outside["is_import"] is True and "callee_id" not in outside
    session(monkeypatch, work)


def test_a_jump_to_another_function_is_a_call_and_a_switch_is_not(monkeypatch):
    async def work(go, lab, _):
        assert edges(await go("calls", function="on_open", direction="callees")) == {(1, "finish", "tail_call", None)}
        record = await go("calls", function="finish", direction="callees")
        assert record["rows"] == [] and record["unknown"] == []
        assert edges(await go("calls", function="finish", direction="callers", max_depth=1), up=True) == {
            (1, "on_open", "tail_call", None)}
    session(monkeypatch, work)


def test_callers_go_up_to_the_top_and_show_every_place(monkeypatch):
    async def work(go, lab, _):
        record = await go("calls", function="work.cold", direction="callers", detail="full")
        assert edges(record, up=True) == {(1, "work", "split_part", None), (2, "main", "call", None)}
        twice, = [row for row in record["rows"] if row["caller"] == "main"]
        assert twice["sites"] == ["00002004", "00002010"] and twice["site_count"] == 2
        # The entry point and the unwind table are no callers of main.
        assert record["searched"][0]["edges"] == {"split_part": 1, "call": 1} and record["unknown"] == []
        short = await go("calls", function="work.cold", direction="callers", max_depth=1)
        assert short["searched"][0]["not_followed"] == 1 and len(short["rows"]) == 1
    session(monkeypatch, work)


def test_a_function_in_a_table_can_have_callers_that_are_not_known(monkeypatch):
    async def work(go, lab, _):
        record = await go("calls", function="on_close", direction="callers")
        row, = record["rows"]
        assert row["kind"] == "address_taken" and row["block"] == ".data" and row["sites"] == ["00005008"]
        assert "caller" not in row and gaps(record) == {("callers", "indirect_target")}
    session(monkeypatch, work)


def test_calls_go_through_the_stub_into_the_other_program_and_back(monkeypatch):
    async def work(go, lab, at):
        record = await go("calls", function="work.cold", direction="callees", max_depth=3)
        assert [(row["program"], row["callee"], row.get("callee_program"), row.get("via")) for row in record["rows"]] == [
            ("app", "send", "liba.so", "import"), ("liba.so", "flush", None, None)]
        assert record["unknown"] == [] and {item["program"] for item in record["searched"]} == {"app", "liba.so"}
        back = await go("calls", program_id=at.handles["liba.so"], function="flush", direction="callers", max_depth=2)
        assert [(row["program"], row["caller"], row["depth"], row.get("via")) for row in back["rows"]] == [
            ("liba.so", "send", 1, None), ("app", "work", 2, "import"), ("app", "work.cold", 2, "import")]
    session(monkeypatch, work, app=app(), liba_so=library())


def test_reach_keeps_only_the_ways_to_the_goal(monkeypatch):
    async def work(go, lab, _):
        down = await go("calls", function="main", direction="callees", max_depth=4, reach="finish")
        assert edges(down) == {(1, "work", "call", None), (2, "on_open", "indirect", None),
                               (3, "finish", "tail_call", None)}
        up = await go("calls", function="work", direction="callers", reach="on_close")
        assert up["rows"] == []
    session(monkeypatch, work)


def test_a_call_that_reads_too_long_offers_the_call_that_goes_on(monkeypatch):
    async def work(go, lab, at):
        lab.slow["/v2/app", "search_instructions"] = 6
        first = await go("calls", function="main", direction="callees", max_depth=4)
        assert first["unknown"] and "more" in first
        arguments, rounds = first["more"]["next"]["arguments"], 0
        while True:
            last, rounds = await ask(at.reader, "calls", **arguments), rounds + 1
            assert rounds < 20
            if "more" not in last:
                break
            arguments = last["more"]["next"]["arguments"]
        lab.slow.clear()
        whole = await go("calls", function="main", direction="callees", max_depth=4)
        assert edges(whole) == edges(last) and {gap["reason"] for gap in last["unknown"]} == {
            "library_not_open", "indirect_target"}
    session(monkeypatch, work)


def test_a_wide_graph_stops_at_a_limit_and_says_so(monkeypatch):
    many = research_read.NODES + 5
    calls = "\n".join(f"{0x2000 + 5 * n:x} CALL 0x{0x10000 + 16 * n:08x} -> {0x10000 + 16 * n:x} UNCONDITIONAL_CALL"
                      for n in range(many))
    wide = program([("hub", 0x2000, 0x1000, calls), *(
        (f"leaf_{n}", 0x10000 + 16 * n, 16, f"{0x10000 + 16 * n:x} RET") for n in range(many))],
        segments=[code(".text", 0x1000, 0x20000)])

    async def work(go, lab, at):
        found = await pages(at.reader, "calls", program_id=at.first, function="hub", direction="callees")
        assert sum(len(record["rows"]) for record in found) == many
        assert ("calls", "match_limit") in gaps(found[0])
    session(monkeypatch, work, wide=wide)


# How a caller names a function.

def test_a_name_means_the_function_and_not_its_stub_and_an_address_the_function_around_it(monkeypatch):
    both = program([("helper", 0x2000, 16, "2000 RET"),
                    ("helper", 0x2100, 6, "2100 JMP 0x00002000 -> 2000 UNCONDITIONAL_JUMP", THUNK),
                    ("twice", 0x2200, 16, "2200 RET"), ("twice", 0x2300, 16, "2300 RET")],
                   segments=[code(".text", 0x2000, 0x1000)])

    async def work(go, lab, _):
        def shown(record):
            return [row["id"] for row in record["rows"]]
        assert shown(await go("read_function", functions=["helper"], sections=["c"])) == ["function:00002000"]
        assert shown(await go("read_function", functions=["0x2205"], sections=["c"])) == ["function:00002200"]
        record = await go("read_function", functions=["twice"])
        assert record["rows"] == [] and gaps(record) == {("function", "ambiguous_name")}
        assert [item["id"] for item in record["candidates"]] == ["function:00002200", "function:00002300"]
        record = await go("read_function", functions=["nothing", "helper"], sections=["c"])
        assert record["searched"][0]["not_found"] == ["nothing"] and len(record["rows"]) == 1
    session(monkeypatch, work, both=both)


def test_an_import_has_no_code_here_but_has_callers(monkeypatch):
    bare = app()
    # Without a stub, as with -fno-plt.
    bare.functions = [row for row in bare.functions if row["address"] != "00001010"]
    bare.parts[0x2100][3] = listing("2118 CALL qword ptr [0x00004000] -> 6000 COMPUTED_CALL")[0]

    async def work(go, lab, _):
        record = await go("read_function", functions=["send"])
        assert record["rows"] == [] and gaps(record) == {("function", "external_library")}
        record = await go("calls", function="send", direction="callers", max_depth=1)
        assert (1, "work", "call", None) in edges(record, up=True)
        assert (1, "send", "call", None) in edges(await go("calls", function="work", direction="callees"))
    session(monkeypatch, work, app=bare)


# read_function.

def test_each_level_and_section_of_a_function(monkeypatch):
    noted = app()
    noted.notes["work"] = dict(plate="Does the work.", comments=[
        {"address": "00002106", "relative_offset": 6, "kind": "EOL", "text": "store"}])

    async def work(go, lab, _):
        brief, = (await go("read_function", functions=["work"], detail="brief"))["rows"]
        assert brief == {"program": "app", "id": "function:00002100", "name": "work", "signature": "void work(int a)",
                         "size": 64, "comment": "Does the work."}
        standard, = (await go("read_function", functions=["work"]))["rows"]
        assert standard["c"]["text"].splitlines()[0] == "void work(int a)" and standard["c"]["total"] == 6
        assert [item["name"] for item in standard["callers"]] == ["main"] and standard["caller_total"] == 1
        assert [item["name"] for item in standard["callees"]] == ["send", "on_open", "work.cold"]
        assert "disassembly" not in standard
        full, = (await go("read_function", functions=["work"], detail="full"))["rows"]
        assert full["body_sha256"] == hashlib.sha256(bytes(64)).hexdigest()
        assert full["disassembly"]["total"] == 7 and full["disassembly"]["text"].splitlines()[-1] == "00002130 RET"
        assert full["comments"] == [{"address": "00002106", "kind": "EOL", "text": "store"}]
        assert {item["name"] for item in full["variables"]} == {"a", "n"}
    session(monkeypatch, work, app=noted)


def test_a_list_that_is_cut_says_so(monkeypatch):
    # 25 functions call the function log twelve times each, and all use one text.
    calls = ["{0:x} LEA RDI, [0x3000] -> 3000 PARAM"] + [f"{{{at}:x}} CALL 0x00002000 -> 2000 UNCONDITIONAL_CALL" for at in range(1, 13)]
    busy = program([("log", 0x2000, 0x10, "2000 RET"), *(
        (f"user_{n:02}", start := 0x2100 + 0x40 * n, 0x40, "\n".join(calls).format(*range(start, start + 13)))
        for n in range(25))], segments=[code(".text", 0x2000, 0x1000), block(".rodata", 0x3000, 0x100)],
        strings=[(0x3000, "closed doors")])

    def cut(record):
        return [gap["subject"] for gap in record["unknown"] if gap["reason"] == "list_shortened"]

    async def work(go, lab, _):
        record = await go("read_function", functions=["log"])
        assert len(record["rows"][0]["callers"]) == 10 and record["rows"][0]["caller_total"] == 25
        assert gaps(record) == {("callers", "list_shortened")} and cut(record) == ["log: 10 of 25"]
        record = await go("read_function", functions=["log"], detail="full")
        assert len(record["rows"][0]["callers"]) == 25 and cut(record) == []
        record = await go("find_string", query="closed")
        assert len(record["rows"][0]["users"]) == 5 and cut(record) == ["string:00003000: 5 of 25"]
        record = await go("find_string", query="closed", detail="full")
        assert len(record["rows"][0]["users"]) == 25 and cut(record) == []
        record = await go("calls", function="user_03", direction="callees")
        assert len(record["rows"][0]["sites"]) == 5 and record["rows"][0]["site_count"] == 12
        assert cut(record) == ["user_03 to log: 5 of 12"]
        record = await go("calls", function="user_03", direction="callees", detail="full")
        assert len(record["rows"][0]["sites"]) == 12 and cut(record) == []
    session(monkeypatch, work, app=busy)


def test_c_that_nobody_can_trust_comes_with_a_warning(monkeypatch):
    app_ = app()
    app_.notes.update(work={"late": True}, main={"body": [
        "  /* WARNING: Bad instruction - Truncating control flow here */", "  halt_baddata();"]})

    async def work(go, lab, _):
        # One such function must not take the others with it.
        late, cut, whole = (await go("read_function", functions=["work", "main", "finish"]))["rows"]
        assert late["c_warning"].startswith("Ghidra gave no C") and "c" not in late and late["callee_total"] == 3
        assert "could not read as instructions" in cut["c_warning"] and "halt_baddata" in cut["c"]["text"]
        assert "c_warning" not in whole and whole["c"]["total"] == 6
        record = await go("read_function", functions=["work"])
        assert ("decompiled_code", "timed_out") in gaps(record)
        listed, = (await go("read_function", functions=["work"], sections=["disassembly"]))["rows"]
        assert "c_warning" not in listed and listed["disassembly"]["total"] == 7
    session(monkeypatch, work, app=app_)


def test_match_and_around_show_only_the_lines_that_were_asked_for(monkeypatch):
    long = app()
    long.notes["work"] = {"lines": 1000}

    async def work(go, lab, at):
        row, = (await go("read_function", functions=["work"], match="line_500(", context=1))["rows"]
        assert row["c_matches"] == 1 and row["c"]["text"] == "502:   line_499();\n503:   line_500();\n504:   line_501();"
        # The address points into the middle of an instruction.
        row, = (await go("read_function", functions=["work"], around="0x2119", context=1))["rows"]
        assert [line.split()[0] for line in row["disassembly"]["text"].splitlines()] == ["00002110", "00002118", "00002120"]
        row, = (await go("read_function", functions=["work"], around="0x9000"))["rows"]
        assert "disassembly" not in row
        # A long function comes in pages that together are the whole text.
        found = await pages(at.reader, "read_function", program_id=at.first, functions=["work"], sections=["c"])
        text = "\n".join(record["rows"][0]["c"]["text"] for record in found)
        assert len(found) > 1 and len(text.splitlines()) == 1003 and text.count("line_") == 1000
        assert all(record["rows"][0]["name"] == "work" for record in found)
    session(monkeypatch, work, app=long)


def test_a_function_in_several_parts_has_exact_instructions_and_no_hash(monkeypatch):
    split = app()
    split.notes["work"] = {"end": 0x2F00}

    async def work(go, lab, _):
        record = await go("read_function", functions=["work"], detail="full")
        assert ("body_sha256", "split_body") in gaps(record) and "body_sha256" not in record["rows"][0]
        assert record["rows"][0]["disassembly"]["total"] == 7 and not sent(lab, "disassemble_function")
    session(monkeypatch, work, app=split)


# references.

def test_references_cover_the_item_and_say_what_each_place_does(monkeypatch):
    async def work(go, lab, _):
        record = await go("references", target="state")
        assert [(row["from"], row["kind"], row.get("offset"), row["function"]) for row in record["rows"]] == [
            ("00002100", "read", None, "work"), ("00002106", "write", 4, "work")]
        about, = record["searched"]
        assert (about["name"], about["type"], about["length"], about["kinds"]) == ("state", "state_t", 8, {"read": 1, "write": 1})
        # An address inside the item means the item, unless a length is given.
        assert (await go("references", target="0x5014"))["rows"] == record["rows"]
        assert [row["from"] for row in (await go("references", target="0x5014", length=4))["rows"]] == ["00002106"]
        brief = await go("references", target="state", detail="brief")
        assert [(row["function"], row["kind"], row["count"]) for row in brief["rows"]] == [("work", "read", 1), ("work", "write", 1)]
    session(monkeypatch, work)


def test_a_reference_from_a_table_names_the_table_and_the_slot(monkeypatch):
    async def work(go, lab, _):
        row, = (await go("references", target="on_close"))["rows"]
        assert (row["kind"], row["block"], row["item"], row["item_offset"]) == ("address", ".data", "handlers", 8)
        record = await go("references", target="main")
        assert record["rows"] == [] and record["searched"][0]["left_out"] == {"entry_and_unwind_tables": 2}
        shown, = (await go("references", target="main", detail="full"))["rows"]
        assert shown["block"] == ".eh_frame"
        assert (await go("references", target="absent"))["searched"][0]["not_found"] == ["absent"]
    session(monkeypatch, work)


# find_string.

def test_a_log_line_finds_its_format_and_the_function_that_prints_it(monkeypatch):
    async def work(go, lab, _):
        record = await go("find_string", query="job 41 failed on disk: retry later", mode="line")
        row, = record["rows"]
        assert row["text"] == LOGGED and [user["name"] for user in row["users"]] == ["work"] and row["user_total"] == 1
        # "failed" is in the line too, and explains much less of it.
        assert record["searched"] == [{"program": "app", "strings": 3, "matches": 1, "left_out": {"weaker_matches": 1}}]
        # No format fits, so the words decide, and the row says so.
        row, = (await go("find_string", query="every door is closed", mode="line"))["rows"]
        assert (row["text"], row["method"], row["users"]) == ("closed doors", "words", [])
    session(monkeypatch, work)


def test_the_modes_of_find_string(monkeypatch):
    async def work(go, lab, _):
        def texts(record):
            return [row["text"] for row in record["rows"]]
        assert texts(await go("find_string", query="failed")) == [LOGGED, "failed"]
        assert texts(await go("find_string", query="FAILED")) == []
        assert texts(await go("find_string", query="FAILED", ignore_case=True)) == [LOGGED, "failed"]
        assert texts(await go("find_string", query="closed doors", mode="exact")) == ["closed doors"]
        brief = await go("find_string", query="closed", detail="brief")
        assert "users" not in brief["rows"][0]
    session(monkeypatch, work)


def test_a_text_that_ghidra_did_not_mark_is_found_in_the_bytes(monkeypatch):
    async def work(go, lab, _):
        row, = (await go("find_string", query="magic-7"))["rows"]
        assert row == {"program": "liba.so", "address": "00103001", "text": "magic-7", "method": "raw_bytes",
                       "user_total": 0, "users": []}
        # A short text would be found by chance, so that search is not made, and the answer says so.
        assert gaps(await go("find_string", query="mag")) == {("raw_bytes", "not_searched")}
    session(monkeypatch, work, liba_so=library())


def test_the_next_page_of_strings_comes_also_if_the_bytes_were_not_searched_in_time(monkeypatch):
    many = app(strings=[(0x3000 + 16 * n, f"closed door {n}") for n in range(research_read.ROWS + 5)])

    async def work(go, lab, at):
        lab.slow["/v2/app", "search_strings"] = 60
        first = await go("find_string", query="closed door", detail="brief")
        assert ("matches", "time_budget") in gaps(first)
        lab.slow.clear()
        second = await ask(at.reader, "find_string", **first["more"]["next"]["arguments"])
        assert len(first["rows"]) + len(second["rows"]) == research_read.ROWS + 5
        assert ("raw_bytes", "time_budget") in gaps(second)
    session(monkeypatch, work, app=many)


@pytest.mark.parametrize("text, line, fits", [
    ("job %d failed: %s", "job 7 failed: disk", True), ("%s: %-8.3lf of %zu%% done", "disk: 1.5 of 9% done", True),
    ("job %d failed: %s", "failed: job 7", False), ("{} of {name} loaded", "3 of 9 loaded", True),
    ("%d%s", "7 apples", False), ("ok", "ok", False)])
def test_a_format_fits_a_line_only_with_its_fixed_parts_in_order(text, line, fits):
    assert bool(research_read._fixed(text, line)) is fits


def test_every_search_of_a_format_takes_linear_time():
    assert research_read._fixed("a%s" * 20000 + "b", "a" * 100000) == 0


def test_a_failed_read_is_never_an_empty_answer(monkeypatch):
    async def work(go, lab, at):
        lab.broken["/v2/app", "get_xrefs_to"] = "java.lang.RuntimeException"
        result = await at.reader.dispatch("references", {"program_id": at.first, "target": "state"})
        assert result["error"]["code"] == "UPSTREAM_FAILED" and result["records"] == []
        # A walk keeps what it has and says what is missing.
        record = await go("calls", function="work", direction="callers")
        assert record["rows"] == [] and record["unknown"]
        lab.broken.clear()
        assert (await go("references", target="state"))["rows"]
    session(monkeypatch, work)


def test_nothing_but_plain_addresses_is_sent(monkeypatch):
    async def work(go, lab, _):
        await go("read_function", functions=["work", "main"], detail="full")
        await go("calls", function="main", direction="callees", max_depth=8)
        await go("find_string", query="failed")
        for route, given in lab.sent:
            for key in {"function", "functions", "address", "addresses"} & given.keys():
                assert re.fullmatch("0x[0-9a-f]+(,0x[0-9a-f]+)*", given[key]), (route, given[key])
    session(monkeypatch, work)


@pytest.mark.parametrize("name", ["", " ", "a\x00b", "\n"])
def test_a_name_that_no_function_can_have_is_an_input_error(name):
    for tool, key in (("read_function", "functions"), ("calls", "function"), ("references", "target")):
        arguments = {"program_id": "0" * 32, key: [name] if key == "functions" else name}
        if tool == "calls":
            arguments["direction"] = "callers"
        with pytest.raises(ReaderError, match="^INVALID_ARGUMENTS$"):
            research.validate(tool, arguments)
