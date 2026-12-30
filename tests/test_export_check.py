"""Whether the C of a function can be trusted, and what a check of a whole export says. Each case has a known right answer."""

import hashlib
import json
import sqlite3
import struct
import subprocess
import sys
import time
from pathlib import Path

import answers
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commands import search_index  # noqa: E402
from commands.ghidra_reader import check_page, eh_frame, export_check, trust  # noqa: E402

FORMAT = "spt.ghidra-verbose/1-draft"
WORK = "\nint work(int a)\n\n{\n  int b;\n  \n  b = helper(a);\n  return b + 1;\n}\n\n"


def c(body, declarations="  int b;\n  \n"):
    return f"\nvoid work(void)\n\n{{\n{declarations}{body}}}\n\n"


def record(code=WORK, *, name="work", at=0x101000, count=60, calls=("helper",), **changes):
    """A function of `count` NOPs with a call to each name in the first lines."""
    lines = [{"address": f"{at + number:08x}", "bytes": "90", "text": "NOP"} for number in range(count)]
    called = []
    for number, target in enumerate(calls):
        lines[number + 1]["text"] = f"CALL 0x{0x102000 + 64 * number:08x}"
        called.append({"call_site": lines[number + 1]["address"], "target": f"{0x102000 + 64 * number:08x}", "name": target, "external": False})
    entry = f"{at:08x}"
    return dict({
        "format": FORMAT, "kind": "function", "id": f"function:{entry}", "name": name, "status": "complete", "address": entry, "entry": entry,
        "qualified_name": name, "namespace": "Global", "signature": f"int {name}(int a)", "is_external": False, "external": None,
        "thunk_target": None, "no_return": False, "body": [{"start": entry, "end": f"{at + count - 1:08x}"}], "body_size": count,
        "instruction_count": count, "disassembly": lines, "callees": called, "callers": [], "strings": [], "constants": [],
        "data_references": [], "parameters": [], "locals": [], "return_type": None, "tags": [],
        "memory": {"status": "complete", "accesses": [], "addresses": []},
        "comments": {"function": None, "repeatable": None, "listing": []},
        "decompiled": {"c": code, "signature": "int work(int a);", "error": None}}, **changes)


def removed(first, count, at=0x101000):
    return "".join(f"/* WARNING: Removing unreachable block (ram,0x{at + number:08x}) */\n" for number in range(first, first + count))


@pytest.mark.parametrize("code, changes, grade, reasons", [
    (WORK, {}, "good", ()),
    (None, {}, "none", ("no_c",)),
    ("  \n", {}, "none", ("no_c",)),
    # The one that nobody notices: C without an error that says nothing.
    (c("  return;\n"), {}, "unusable", ("blank", "lost_calls")),
    (c("  return 0;\n", ""), {"calls": ()} | {"count": 60}, "unusable", ("blank",)),
    # A short function can really do nothing.
    (c("  return;\n", ""), {"calls": (), "count": 5}, "good", ()),
    (c("                    /* WARNING: Bad instruction - Truncating control flow here */\n  halt_baddata();\n"), {}, "unusable",
     ("blank", "bad_instructions", "lost_calls")),
    (c("  helper(1);\n                    /* WARNING: Bad instruction - Truncating control flow here */\n  halt_baddata();\n"), {},
     "partial", ("bad_instructions",)),
    # A text and a comment of the program itself that look like Ghidra's words are neither.
    (c('  helper("halt_baddata() /* WARNING: Bad instruction - Truncating */");\n'), {}, "good", ()),
    (c("  /* WARNING: Bad instruction - Truncating control flow here */\n  helper(1);\n"), {"comments": {
        "function": None, "repeatable": None,
        "listing": [{"address": "00101000", "type": "PRE", "text": "WARNING: Bad instruction - Truncating control flow here"}]}}, "good", ()),
    (c("  other();\n"), {}, "partial", ("lost_calls",)),
])
def test_the_c_of_one_function_is_judged(code, changes, grade, reasons):
    found = trust.check(record(code, **changes))
    assert (found.grade, set(found.reasons)) == (grade, set(reasons))


def test_removed_code_counts_by_how_much_it_is():
    jumps = record(calls=(), count=100)
    jumps["disassembly"][9]["text"] = "JZ 0x0010105a"   # So 10 to 89 is one block.
    jumps["decompiled"]["c"] = removed(10, 1) + c("  g_state = 1;\n")
    found = trust.check(jumps)
    assert found.grade == "unusable" and found.reasons == ("removed_code",) and found.lost == 0.8


def test_functions_of_other_libraries_are_not_judged():
    assert trust.check(record(None, is_external=True, disassembly=[])) is None
    assert trust.check(record(None, disassembly=[], thunk_target="EXTERNAL:00000001")) is None


@pytest.mark.parametrize("changes, words", [
    ({"decompiled": {"c": c("  return;\n"), "signature": "", "error": None}}, ["Don't rely", "blank", "Another export gives the same C"]),
    ({"decompiled": {"c": None, "signature": None, "error": "x"}}, ["no C", "--fill-gaps"]),
    ({"decompiled": {"c": None, "signature": None, "error": "x", "tried": ["no_types"]}}, ["no C", "already tried"]),
    ({"status": "timed_out", "limit_seconds": 120.0}, ["ran out after 120 s", "does not mean that the function is empty", "--fill-gaps"]),
    ({"status": "error"}, ["failed", "--fill-gaps"]),
])
def test_whoever_asks_is_told_why_and_what_to_do(changes, words):
    told = trust.told(record(**changes))
    assert all(word in told["text"] + told["try_again"] for word in words)
    assert ("disassembly" in told["still_usable"]) == ("status" not in changes)


def test_good_c_has_no_warning():
    assert trust.told(record()) is None and trust.told({"kind": "string", "status": "timed_out"}) is None


@pytest.mark.parametrize("text, size, expected", [
    (WORK, 500, None), ("", 500, "no C"), (None, 500, "no C"), (c("  return;\n"), 500, "blank"), (c("  return;\n"), 57, None),
    (c("  helper(1);\n  halt_baddata();\n"), 500, "could not read as instructions")])
def test_the_c_alone_shows_the_worst(text, size, expected):
    found = trust.in_text(text, size, [])
    assert found is None if expected is None else expected in found


# The check of a whole export

def table(address, entries):
    """The bytes of an .eh_frame with 32-bit places relative to themselves, as GCC writes it. An entry is (start, length, framed)."""
    group = b"\0\0\0\0" + b"\x01zR\0" + bytes([1, 0x78, 0x10, 1, 0x1B]) + bytes([0x0C, 7, 8, 0x90, 1, 0, 0])
    data = len(group).to_bytes(4, "little") + group
    for start, length, framed in entries:
        rules = bytes([0x0E, 0x20, 0, 0, 0, 0, 0]) if framed else bytes([0x44, 0x0E, 0x10, 0, 0, 0, 0])
        at = len(data)
        body = (at + 4).to_bytes(4, "little") + (start - address - at - 8).to_bytes(4, "little", signed=True) + length.to_bytes(4, "little") + b"\0" + rules
        data += len(body).to_bytes(4, "little") + body
    return data + b"\0\0\0\0"


def catching(address, entries, pads, tables):
    """As table(), but with the place of a table of what is caught, for the functions in pads. Returns those tables too."""
    group = b"\0\0\0\0" + b"\x01zLR\0" + bytes([1, 0x78, 0x10, 2, 0x1B, 0x1B]) + bytes([0x0C, 7, 8, 0x90, 1])
    data, caught = len(group).to_bytes(4, "little") + group, b""
    for start, length, framed in entries:
        at, where = len(data), 0
        if start in pads:
            where = tables + len(caught) - (address + at + 17)
            # A call in the first 8 bytes with no pad, and then one call for each pad.
            sites = bytes([0, 8, 0, 0]) + b"".join(bytes([8, 8]) + leb(pad) + b"\1" for pad in pads[start])
            caught += b"\xff\xff\x01" + leb(len(sites)) + sites
        rules = bytes([0x0E, 0x20, 0]) if framed else bytes([0x44, 0x0E, 0x10])
        body = (at + 4).to_bytes(4, "little") + (start - address - at - 8).to_bytes(4, "little", signed=True) + length.to_bytes(4, "little") \
            + b"\x04" + where.to_bytes(4, "little", signed=True) + rules
        data += len(body).to_bytes(4, "little") + body
    return data + b"\0\0\0\0", caught


def leb(number):
    return bytes([number & 0x7F | 0x80, number >> 7])


def write(folder, functions, entries=(), *, state=None, others=(), pads=None):
    """A small finished export. Its code is one block at 00101000 where 0x90 fills the space between functions."""
    code = bytearray(b"\x90" * 0x3000)
    # Each call also stands in the function that it calls.
    functions = [dict(row) for row in functions]
    for row in functions:
        if row["status"] == "complete" and "callers" in row:
            row["callers"] = [{"call_site": call["call_site"], "function": other["entry"], "name": other["name"]}
                              for other in functions if other["status"] == "complete" for call in other["callees"] if call["target"] == row["entry"]]
    for start, length, _ in entries:
        if start >= 0x101000 + len(code):
            continue
        code[start - 0x101000:start - 0x101000 + length] = b"\x55" * length
    frame = table(0x200000, entries)
    blocks = [(".text", 0x101000, bytes(code), True), (".eh_frame", 0x200000, frame, False)]
    if pads:
        frame, caught = catching(0x200000, entries, pads, 0x210000)
        blocks[1:] = [(".eh_frame", 0x200000, frame, False), (".gcc_except_table", 0x210000, caught, False)]
    memory = [{"format": FORMAT, "kind": "memory", "id": f"memory:{at + place:08x}", "name": name, "status": "complete", "block": name,
               "address": f"{at + place:08x}", "bytes_hex": data[place:place + 4096].hex(), "length": len(data[place:place + 4096])}
              for name, at, data, _ in blocks for place in range(0, len(data), 4096)]
    records = {"memory": memory, "function": functions, **{kind: [row for row in others if row["kind"] == kind]
                                                         for kind in ("data_type", "string", "global", "global_fields")}}
    (folder / "records").mkdir(parents=True)
    parts, counts = [], {}
    for kind, rows in records.items():
        data = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
        path = f"records/{kind}-00001.jsonl"
        (folder / path).write_bytes(data)
        parts.append({"path": path, "kind": kind, "records": len(rows), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        counts[kind] = {"total": len(rows), **{name: sum(row["status"] == name for row in rows) for name in ("complete", "timed_out", "error")}}
    manifest = {"format": FORMAT, "state": "complete", "kinds": list(records), "counts": counts, "parts": parts, "derived": [],
                "program": {"file_name": "sample", "sha256": "a" * 64, "language": "x86:LE:64:default", "format": "ELF", "analyzed": True,
                            "memory_blocks": [{"name": name, "start": f"{at:08x}", "end": f"{at + len(data) - 1:08x}", "initialized": True,
                                               "execute": run, "write": False, "read": True, "loaded": True} for name, at, data, run in blocks]},
                **(state or {})}
    (folder / "manifest.json").write_text(json.dumps(manifest))
    return folder


HELPER = record("\nint helper(int a)\n\n{\n  return a * 2;\n}\n\n", name="helper", at=0x102000, count=16, calls=())
WHOLE = [(0x101000, 60, False), (0x102000, 16, False)]


def test_an_export_without_a_gap_never_says_that_all_is_there(tmp_path):
    report = export_check.check(write(tmp_path / "e", [record(), HELPER], WHOLE))
    assert report["verdict"] == "nothing_found" and report["findings"] == [] and report["damage"]["count"] == 0
    assert "No gap found in what this check can see" in report["headline"] and "omplete" not in report["headline"]
    assert report["code"]["by_grade"]["good"] == {"functions": 2, "bytes": 76, "percent_of_code": 100.0} and report["cannot_know"]


def codes(report):
    return {item["code"] for item in report["findings"]}


@pytest.mark.parametrize("functions, entries, found, grade", [
    # The biggest function ran out of time: one of two by number, 98% by weight.
    ([{"format": FORMAT, "kind": "function", "id": "function:00101000", "name": "work", "status": "timed_out", "stage": "decompile",
       "limit_seconds": 5}, HELPER], [(0x101000, 1000, False), WHOLE[1]], "functions_timed_out", "timed_out"),
    ([record(c("  return;\n")), HELPER], WHOLE, "functions_unusable", "unusable"),
    ([record(None), HELPER], WHOLE, "functions_none", "none"),
    # Its C reads well, but the function is four times as long.
    ([record(), HELPER], [(0x101000, 240, False), WHOLE[1]], "functions_unusable", "unusable"),
    ([record(), HELPER], [*WHOLE, (0x103000, 80, False)], "functions_without_record", None),
])
def test_what_is_missing_is_found(tmp_path, functions, entries, found, grade):
    report = export_check.check(write(tmp_path / "e", functions, entries))
    assert found in codes(report) and report["verdict"] == "gaps" and "100" not in report["headline"]
    if grade:
        worst = report["code"]["largest_with_problems"][0]
        assert (worst["name"], worst["grade"]) == ("work", grade)
        assert report["code"]["by_grade"][grade]["percent_of_code"] > 75


def test_code_after_a_call_that_wrongly_never_returns(tmp_path):
    stops = dict(HELPER, no_return=True)
    work = record(count=2, calls=("helper",))   # Nothing after the call is in the body.
    report = export_check.check(write(tmp_path / "e", [work, stops], [(0x101000, 60, False), WHOLE[1]]))
    entry, = [row for row in report["code"]["largest_with_problems"] if row["name"] == "work"]
    assert entry["reasons"][0] == "cut_after_call" and entry["after_call_of"] == "helper" and entry["missing_bytes"] == 58
    # One that really never returns has nothing after it that runs.
    really = dict(stops, decompiled={"c": "\nvoid helper(void)\n\n{\n  abort();\n}\n\n", "signature": "", "error": None})
    report = export_check.check(write(tmp_path / "f", [work, really], [(0x101000, 60, False), WHOLE[1]]))
    assert report["code"]["largest_with_problems"] == []


def test_a_function_inside_another_is_told_from_a_part_that_was_moved(tmp_path):
    work = record(count=200)
    entries = [(0x101000, 96, False), (0x101060, 64, False), (0x1010A0, 40, True), WHOLE[1]]
    found = export_check.check(write(tmp_path / "e", [work, HELPER], entries))["code"]["found_by_table"]
    assert found["swallowed"] == {"count": 1, "first": [{"address": "00101060", "bytes": 64, "inside": "work"}]}
    assert found["part_of_another"] == 1


def change(folder, name, edit):
    path = folder / name
    path.write_bytes(edit(path.read_bytes()))


@pytest.mark.parametrize("damage, what", [
    (lambda e: change(e, "records/function-00001.jsonl", lambda data: data.replace(b"helper(a)", b"helper(b)", 1)), "part_changed"),
    (lambda e: change(e, "records/function-00001.jsonl", lambda data: data[:-40]), "part_changed"),
    (lambda e: (e / "records/function-00001.jsonl").unlink(), "part_unreadable"),
    (lambda e: change(e, "records/function-00001.jsonl", lambda data: data + data.splitlines(True)[0]), "record_twice"),
    (lambda e: change(e, "manifest.json", lambda data: data.replace(b'"total": 2', b'"total": 3')), "count_differs"),
    (lambda e: (e / "records/extra-00001.jsonl").write_text("{}"), "file_not_in_manifest"),
])
def test_a_damaged_export_is_said_first(tmp_path, damage, what):
    folder = write(tmp_path / "e", [record(), HELPER], WHOLE)
    damage(folder)
    report = export_check.check(folder)
    assert what in {item["what"] for item in report["damage"]["first"]}
    assert report["verdict"] == "damaged" and report["headline"].startswith("This export is damaged.")


def test_a_field_is_counted_by_why_it_is_empty(tmp_path):
    late = {"format": FORMAT, "kind": "function", "id": "function:00103000", "name": "late", "status": "error", "stage": "body",
            "error": {"type": "X", "message": None}}
    broken = {key: value for key, value in dict(HELPER, id="function:00102000").items() if key != "constants"}
    report = export_check.check(write(tmp_path / "e", [record(), broken, late], WHOLE))
    fields = report["fields"]["function"]
    assert fields["strings"] == {"empty": 2, "filled": 0, "does_not_apply": 0, "null_without_reason": 0, "failed": 1, "not_exported": 0}
    assert fields["constants"]["not_exported"] == 1 and fields["decompiled.error"]["does_not_apply"] == 2
    assert fields["decompiled.c"]["filled"] == 2


def test_an_unfinished_export_says_so(tmp_path):
    folder = write(tmp_path / "e", [record(), HELPER], WHOLE)
    data = json.loads((folder / "manifest.json").read_text())
    data.update(export_format=FORMAT, format="spt.ghidra-verbose-checkpoint/1-draft", totals={"function": 9, "memory": 4})
    (folder / "checkpoint.json").write_text(json.dumps(data))
    (folder / "manifest.json").unlink()
    report = export_check.check(folder)
    assert report["verdict"] == "unfinished" and report["next"][0]["code"] == "resume"


@pytest.mark.parametrize("content, code", [(None, "EXPORT_UNKNOWN"), ("{", "EXPORT_INVALID"), ('{"format": "other"}', "EXPORT_INVALID")])
def test_what_is_no_export_is_refused(tmp_path, content, code):
    if content is not None:
        (tmp_path / "manifest.json").write_text(content)
    with pytest.raises(export_check.CheckError) as caught:
        export_check.check(tmp_path)
    assert caught.value.code == code


def test_eh_frame_gives_starts_lengths_and_moved_parts():
    entries = [(0x101000, 96, False), (0x1010A0, 40, True)]
    assert eh_frame.functions(table(0x200000, entries), 0x200000) == (entries, 0)
    found, unread = eh_frame.functions(table(0x200000, entries)[:-20], 0x200000)
    assert found == entries[:1] and unread == 1


def test_the_command_prints_json_for_programs_and_a_page_for_people(tmp_path):
    folder = write(tmp_path / "e", [record(c("  return;\n")), HELPER], WHOLE)
    done = subprocess.run([sys.executable, "-m", "commands.ghidra_reader.check_page", str(folder)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    reply = answers.check(json.loads(done.stdout))
    assert done.returncode == 0 and reply["status"] == "partial" and reply["data"]["verdict"] == "gaps" and "findings" not in reply["data"]
    found = export_check.check(folder)["findings"]
    assert [(gap["code"].lower(), gap["level"], gap["count"], gap["message"]) for gap in reply["gaps"]] == [
        (item["code"], item["level"], item["count"], item["text"]) for item in found]
    for words in ("HAS GAPS", "blank", "work", "What this check can't see"):
        assert words in done.stderr
    done = subprocess.run([sys.executable, "-m", "commands.ghidra_reader.check_page", str(tmp_path)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert done.returncode == 1 and answers.check(json.loads(done.stdout))["error"]["code"] == "EXPORT_UNKNOWN"


def test_a_search_tells_whoever_finds_the_function(tmp_path):
    """The case that started this: the export says that all is there, and the answer about one function is blank."""
    name = "station_report"
    cut = record(name="cut_one", at=0x103000, count=30)
    folder = write(tmp_path / "e", [record(c("  return;\n"), name=name), HELPER, cut], [*WHOLE, (0x103000, 400, False)], state={
        "created": "2026-01-01T00:00:00Z", "decompile_errors": [], "tools": {"ghidra": "12.2"}})
    data = json.loads((folder / "manifest.json").read_text())
    data["program"] |= {"name": "sample", "compiler": "gcc", "analysis_timed_out": False}
    (folder / "manifest.json").write_text(json.dumps(data))
    index = tmp_path / "index.sqlite"
    search_index.add(index, folder)
    for query, grade, words in ((name, "unusable", "blank"), ("cut_one", "unusable", "goes on after the place"), ("helper", None, "")):
        hit = next(hit for hit in search_index.search(index, query)["hits"] if hit["name"] == query)
        assert hit.get("trust", {}).get("grade") == grade
        for options in ({}, {"brief": True}, {"field": "decompiled.c"}):
            reply = search_index.evidence(index, hit["evidence"], **options)
            assert ("trust" in reply) == (grade is not None)
            if grade:
                assert words in reply["trust"]["text"] and reply["trust"]["still_usable"] and reply["trust"]["try_again"]
                assert list(reply).index("trust") < list(reply).index("record")
    status, = search_index.collections(index)
    assert status["check"]["verdict"] == "gaps" and "100" not in status["check"]["headline"]


def test_a_folder_of_documents_says_what_it_did_not_give(tmp_path):
    from commands import search_files

    folder = tmp_path / "docs"
    folder.mkdir()
    (folder / "good.md").write_text("# Pump\n\nThe pump stops.\n")
    (folder / "manual.pdf").write_bytes(b"%PDF")
    (folder / "page.html").write_text("<html><head><script>load()</script></head><body><div id=root></div></body></html>")
    (folder / "raw.txt").write_bytes(b"a\0b")
    source = search_files.Documents(folder)
    listed, details = source.list()
    search_index.add_files(tmp_path / "index.sqlite", details, source.digest, listed, source.read)
    status, = search_index.collections(tmp_path / "index.sqlite")
    assert status["missing"]["not_understood"] == ["page.html: no text in it", "raw.txt: not readable as text"]
    assert status["check"] == {"verdict": "gaps", "headline": "This collection has gaps. 1 of 4 files can be searched.", "findings": [
        "2 files that gave no text.", "1 file of kinds that search does not read: .pdf 1."]}


def test_the_page_works_in_a_terminal_too(tmp_path, monkeypatch, capsys):
    late = {"format": FORMAT, "kind": "function", "id": "function:00103000", "name": "late\x1b[31m", "status": "timed_out",
            "stage": "decompile", "limit_seconds": 5}
    folder = write(tmp_path / "e", [record(c("  return;\n")), HELPER, late], [*WHOLE, (0x103000, 3000, False)])
    (folder / "project").mkdir()
    monkeypatch.setattr(check_page.sys.modules["terminal_ui"], "styled", lambda stream=None: True)
    monkeypatch.delenv("NO_COLOR", raising=False)
    report = export_check.check(folder)
    report["next"].append({"code": "fill_gaps", "text": "Fill it.", "arguments": ["export-verbose", "--fill-gaps"]})
    check_page.page(report)
    seen = capsys.readouterr().err
    # A name from the program cannot change the colors of the terminal.
    assert "\x1b[" in seen and "late\x1b[31m" not in seen and "the time ran out after 5 s" in seen
    assert "--fill-gaps" in seen and "Look at these functions in Ghidra" in seen


def one(report, code):
    return next((item["count"] for item in report["findings"] if item["code"] == code), 0)


def edited(folder, **changes):
    data = json.loads((folder / "manifest.json").read_text())
    data.update(changes)
    (folder / "manifest.json").write_text(json.dumps(data))
    return folder


def test_a_damaged_table_of_functions_is_said(tmp_path):
    # The letters of the group have no end, which is how an entry can lead outside itself.
    data = (12).to_bytes(4, "little") + b"\0\0\0\0\x01zRPLSzz"
    assert eh_frame.functions(data, 0x200000) == ([], 1)
    # A number that never ends.
    data = (40).to_bytes(4, "little") + b"\0\0\0\0\x01zR\0" + b"\xff" * 32
    assert eh_frame.functions(data, 0x200000)[1] == 1
    # The mark of a long entry, without its length. The first entry and a later one, which was once read forever.
    whole = table(0x200000, WHOLE)
    assert eh_frame.functions(b"\xff" * 4, 0x200000) == ([], 1)
    assert eh_frame.functions(whole[:-4] + b"\xff" * 11, 0x200000) == (WHOLE, 1)
    folder = write(tmp_path / "e", [record(), HELPER], WHOLE)
    change(folder, "records/memory-00001.jsonl", lambda text: text.replace(whole.hex().encode(), whole[:-20].hex().encode()))
    report = export_check.check(folder)
    assert one(report, "table_unread") == 1 and any(".eh_frame" in line for line in report["cannot_know"])


def test_large_filling_needs_no_memory():
    # Python's own share of the memory is small. ru_maxrss would also count the process that started this one.
    script = ("import resource; resource.setrlimit(resource.RLIMIT_AS, (600 << 20, 600 << 20)); from commands.ghidra_reader.export_check import FILLING; "
              "assert FILLING.fullmatch(b'\\x90' * 12_000_000)")
    subprocess.run([sys.executable, "-c", script], cwd=ROOT, timeout=60, check=True)   # It took 2.8 GB.


def test_a_large_place_that_no_function_has_can_be_read(tmp_path):
    check = export_check.Check(write(tmp_path / "e", [record(), HELPER], WHOLE))
    # A gigabyte of code comes in records of 4,096 bytes, far more than calls can stand in each other.
    check.memory[".text"] = [(0x101000 + 4096 * number, b"\x90" * 4096) for number in range(3000)]
    assert check.only_filling(0x101000, 0x101000 + 3000 * 4096)
    assert len(check.bytes_at(0x101800, 0x104000)) == 0x2800 and not check.only_filling(0x101000, 0x101001 + 3000 * 4096)


def test_a_cut_function_without_return_does_not_excuse_its_caller(tmp_path):
    work = record(count=2, calls=("helper",))
    # Its own C ends where Ghidra stopped to read it. That is no proof that it never returns.
    stopped = dict(HELPER, no_return=True, decompiled={"c": c(
        "  g_state = 1;\n                    /* WARNING: Bad instruction - Truncating control flow here */\n  halt_baddata();\n"), "signature": "", "error": None})
    report = export_check.check(write(tmp_path / "e", [work, stopped], [(0x101000, 60, False), WHOLE[1]]))
    assert "cut_after_call" in report["code"]["reasons"]
    # The same if only the table shows that it goes on.
    short = dict(HELPER, no_return=True, decompiled={"c": "\nvoid helper(void)\n\n{\n  g_state = 1;\n}\n\n", "signature": "", "error": None})
    report = export_check.check(write(tmp_path / "f", [work, short], [(0x101000, 60, False), (0x102000, 17, False)]))
    assert "cut_after_call" in report["code"]["reasons"]


def test_an_unfinished_export_is_not_blamed_for_what_is_still_to_come(tmp_path):
    folder = write(tmp_path / "e", [record(), HELPER], [*WHOLE, (0x103000, 80, False)])
    data = json.loads((folder / "manifest.json").read_text())
    data.update(export_format=FORMAT, format="spt.ghidra-verbose-checkpoint/1-draft", totals={"function": 9, "memory": 4})
    (folder / "checkpoint.json").write_text(json.dumps(data))
    (folder / "manifest.json").unlink()
    report = export_check.check(folder)
    assert "7 items are not written yet" in report["findings"][0]["text"] and report["not_written"] == 7
    assert not codes(report) & {"functions_without_record", "references_broken", "loose_code"}, codes(report)


def test_a_function_in_a_space_of_its_own_is_judged(tmp_path):
    overlay = dict(record(c("  return;\n"), name="hidden"), id="function:ov::00101000", address="ov::00101000", entry="ov::00101000",
                   body=[{"start": "ov::00101000", "end": "ov::0010103b"}])
    report = export_check.check(write(tmp_path / "e", [record(), HELPER, overlay], WHOLE))
    assert report["code"]["of_other_libraries"] == 0 and one(report, "functions_unusable") == 1
    assert any("address spaces of their own" in line for line in report["cannot_know"])


LATE = {"format": FORMAT, "kind": "function", "id": "function:00103000", "name": "late", "status": "timed_out", "stage": "decompile", "limit_seconds": 5}


def test_a_failed_function_of_unknown_size_leaves_no_share(tmp_path):
    report = export_check.check(write(tmp_path / "e", [record(), HELPER, LATE], WHOLE))
    assert report["code"]["of_unknown_size"] == 1 and "%" not in report["headline"]
    assert report["code"]["by_grade"]["good"]["percent_of_code"] is None


def test_an_entry_of_the_table_that_could_be_part_of_a_failed_function_is_said(tmp_path):
    report = export_check.check(write(tmp_path / "e", [record(), HELPER, LATE], [*WHOLE, (0x103000, 80, False), (0x103800, 90, False)]))
    assert one(report, "functions_unclear") == 1 and one(report, "functions_without_record") == 0


def test_half_of_a_short_function_removed_is_told():
    short = record(calls=(), count=6)
    short["disassembly"][1]["text"] = "JZ 0x00101006"
    short["decompiled"]["c"] = removed(2, 1) + c("  g_state = 1;\n")
    found = trust.check(short)
    assert found.grade == "unusable" and found.lost > 0.5 and found.reasons == ("removed_code",)


def test_a_helper_that_ghidra_replaces_is_no_lost_call():
    comment = "/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */\n"
    assert trust.check(record(comment + WORK, calls=("helper", "__x86.get_pc_thunk.bx"))).ok
    assert "lost_calls" in trust.check(record(comment + WORK, calls=("helper", "other"))).reasons


def test_a_few_bytes_too_early_are_counted(tmp_path):
    report = export_check.check(write(tmp_path / "e", [record(), HELPER], [(0x101000, 72, False), WHOLE[1]]))
    assert one(report, "functions_slightly_short") == 1 and report["verdict"] == "doubts"
    assert report["code"]["by_grade"]["good"]["functions"] == 2


def test_c_that_goes_on_where_the_record_stops_is_not_called_cut(tmp_path):
    folder = write(tmp_path / "e", [record(), HELPER], [(0x101000, 240, False), WHOLE[1]])
    check = export_check.Check(folder)
    judged = check.cut
    entries = []
    check.cut = lambda entry, start, length, gaps, *rest: (entry.update(beyond=list(range(start + 60, start + length, 1))),
                                                             entries.append(entry), judged(entry, start, length, gaps, *rest))
    report = check.report()
    assert entries[0]["grade"] == "good" and one(report, "listings_cut") == 1 and one(report, "functions_partial") == 0
    assert report["code"]["by_grade"]["good"]["percent_of_code"] == 100.0 and "100" not in report["headline"]


def elf(kind=2, sections=(2,), size=60):
    """The bytes of a small ELF program with one function, work at 101000, in each table of symbols."""
    names = b"\0work\0"
    symbols = b"\0" * 24 + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0x1000, size)
    base = 64 + 56
    rows = [(0,) * 10] + [(0, one_, 0, 0, base, len(symbols), len(sections) + 1, 0, 0, 24) for one_ in sections]
    rows.append((0, 3, 0, 0, base + len(symbols), len(names), 0, 0, 0, 0))
    head = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", kind, 62, 1, 0, 64, base + len(symbols) + len(names), 0, 64, 56, 1, 64, len(rows), 0)
    return head + struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0x2000, 0x2000, 4096) + symbols + names + b"".join(struct.pack("<IIQQQQIIQQ", *row) for row in rows)


def with_program(tmp_path, data, *functions, entries=WHOLE):
    (tmp_path / "program").write_bytes(data)
    folder = write(tmp_path / "e", list(functions) or [record(), HELPER], entries)
    about = json.loads((folder / "manifest.json").read_text())["program"]
    edited(folder, program=dict(about, sha256=hashlib.sha256(data).hexdigest(), image_base="00100000"))
    return folder, tmp_path / "program"


@pytest.mark.parametrize("path, warned", [("/DWARF/a.h/s", True), ("/a.h/s", False), (None, True)])
def test_with_debug_data_the_report_says_that_parameters_can_be_shifted(tmp_path, path, warned):
    folder = write(tmp_path / "e", [record()], others=[STRUCT | {"id": f"data_type:{path}", "path": path}] if path else [])
    if not path:  # Without the types, nobody can tell whether there was debug data.
        kinds = json.loads((folder / "manifest.json").read_text())["kinds"]
        edited(folder, kinds=[kind for kind in kinds if kind != "data_type"])
    report = export_check.check(folder)
    assert any("shift them all by one" in line for line in report["cannot_know"]) == warned, report["cannot_know"]


@pytest.mark.parametrize("data, source, caveat", [
    (elf(), True, False),
    (elf(sections=(11,)), True, True),      # Only the names for other programs: most functions are not in it.
    (elf(kind=1), False, True),             # An object file: its addresses count from its sections.
    (b"MZ" + b"\0" * 200, False, True),
])
def test_the_symbols_of_the_program_count_only_as_far_as_it_has_them(tmp_path, data, source, caveat):
    report = export_check.check(*with_program(tmp_path, data))
    assert ("symbol_table" in report["code"]["found_by_table"]["sources"]) == source
    assert any("Whether Ghidra missed functions" in line for line in report["cannot_know"]) == caveat, report["cannot_know"]


def test_another_or_a_broken_program_is_refused_with_a_reason(tmp_path):
    folder, program = with_program(tmp_path, elf()[:300])
    with pytest.raises(export_check.CheckError) as caught:
        export_check.check(folder, program)
    assert caught.value.code == "PROGRAM_UNREADABLE"
    program.write_bytes(elf())
    with pytest.raises(export_check.CheckError) as caught:
        export_check.check(folder, program)
    assert caught.value.code == "PROGRAM_DIFFERS"
    done = subprocess.run([sys.executable, "-m", "commands.ghidra_reader.check_page", str(folder), "--program", str(program)],
                          cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert done.returncode == 1 and json.loads(done.stdout)["error"]["code"] == "PROGRAM_DIFFERS" and "Traceback" not in done.stderr


@pytest.mark.parametrize("changes", [
    {"kinds": "function"}, {"kinds": ["function", "new"]}, {"counts": []}, {"counts": {"function": 3}}, {"parts": ["x"]},
    {"program": []}, {"parts": 5}, {"program": {"memory_blocks": [{"start": 1}]}},
])
def test_a_list_of_another_shape_is_refused(tmp_path, changes):
    with pytest.raises(export_check.CheckError) as caught:
        export_check.check(edited(write(tmp_path / "e", [record(), HELPER], WHOLE), **changes))
    assert caught.value.code == "EXPORT_INVALID"


def test_only_files_of_the_export_are_read(tmp_path):
    folder = write(tmp_path / "e", [record(), HELPER], WHOLE)
    parts = json.loads((folder / "manifest.json").read_text())["parts"]
    outside = tmp_path / "function-00001.jsonl"
    (folder / parts[1]["path"]).rename(outside)
    for path in ("../function-00001.jsonl", str(outside)):
        report = export_check.check(edited(folder, parts=[parts[0], dict(parts[1], path=path), *parts[2:]]))
        assert "part_unreadable" in {item["what"] for item in report["damage"]["first"]}
    (folder / parts[1]["path"]).symlink_to(outside)
    report = export_check.check(edited(folder, parts=parts))
    assert "part_unreadable" in {item["what"] for item in report["damage"]["first"]}


def test_hostile_text_is_read_in_no_time():
    started = time.process_time()
    long = 200_000
    assert export_check.plain_type("/a" + "[1]" * long + "x") and export_check.plain_type("/t" + " *8[3]" * 3 + "\n") == "/t"
    assert export_check.plain_type("/t" + "[1]" * 5000) == "/t"
    trust.check(record(c("  " + " " * long + "x;\n" + "(" * long + "\n")))
    ranges = export_check.Ranges((2 * number, 2 * number + 1) for number in range(long))
    assert all(ranges.outside(2 * number, 2 * number + 2) == [(2 * number + 1, 2 * number + 2)] for number in range(long))
    assert time.process_time() - started < 20


def searchable(folder):
    data = json.loads((folder / "manifest.json").read_text())
    return edited(folder, created="2026-01-01T00:00:00Z", decompile_errors=[], tools={"ghidra": "12.2"},
                  program=dict(data["program"], name="sample", compiler="gcc", analysis_timed_out=False))


def test_a_search_for_an_address_tells_of_a_function_that_ghidra_has_not(tmp_path):
    index = tmp_path / "index.sqlite"
    # 101060 is a part of work, and nothing is known of 103000.
    search_index.add(index, searchable(write(tmp_path / "e", [record(count=200), HELPER], [
        (0x101000, 96, False), (0x101060, 64, False), WHOLE[1], (0x103000, 80, False)])))
    hit, *_ = search_index.search(index, "0x101070")["hits"]
    assert hit["name"] == "work" and "00101060" in hit["trust"]["text"] and "no record of their own" in hit["trust"]["text"]
    for place in ("0x103000", "0x103040"):
        reply = search_index.search(index, place)
        assert [(row["address"], row["bytes"]) for row in reply["not_found_by_ghidra"]] == [("00103000", 80)]
    for place in ("0x103050", "0x102000", "helper"):
        assert "not_found_by_ghidra" not in search_index.search(index, place)


def test_a_program_that_was_not_checked_says_so_until_it_is(tmp_path, monkeypatch):
    index, folder = tmp_path / "index.sqlite", searchable(write(tmp_path / "e", [record(), HELPER], WHOLE))

    def fails(_folder):
        raise ValueError

    with monkeypatch.context() as patch:
        patch.setattr(export_check, "for_search", fails)
        search_index.add(index, folder)
    hit, = [hit for hit in search_index.search(index, "helper")["hits"] if hit["name"] == "helper"]
    assert "not checked as a whole" in search_index.evidence(index, hit["evidence"])["not_checked"]
    assert search_index.collections(index)[0]["check"]["verdict"] == "not_checked"
    # An index from before this check has no word about it at all.
    with sqlite3.connect(index) as db:
        details = json.loads(db.execute("SELECT details FROM program").fetchone()[0])
        del details["check"]
        db.execute("UPDATE program SET details = ?", (json.dumps(details),))
        db.execute("DROP TABLE doubt")
    assert "not_checked" in search_index.evidence(index, hit["evidence"])
    search_index.add(index, folder)
    assert "not_checked" not in search_index.evidence(index, hit["evidence"])
    assert search_index.collections(index)[0]["check"]["verdict"] == "nothing_found"


@pytest.mark.parametrize("terminal", [True, False])
def test_a_stop_of_the_check_is_told_as_one(tmp_path, monkeypatch, capsys, terminal):
    def stop(args):
        raise KeyboardInterrupt
    monkeypatch.setattr(check_page, "execute", stop)
    monkeypatch.setattr(check_page.sys.stdout, "isatty", lambda: terminal)
    assert check_page.run(None) == 1
    shown = capsys.readouterr()
    assert (shown.out == "" and "nothing changed" in shown.err) if terminal else json.loads(shown.out)["error"]["code"] == "STOPPED"


def test_names_cannot_control_the_terminal(tmp_path, monkeypatch, capsys):
    folder = write(tmp_path / "e", [record(c("  return;\n"), name="bad\x1b]0;x\x07\x9b31m"), HELPER, dict(LATE, name="late\x1b[2J")], WHOLE)
    monkeypatch.setattr(check_page.sys.modules["terminal_ui"], "styled", lambda stream=None: False)
    check_page.page(export_check.check(folder))
    seen = capsys.readouterr().err
    assert "bad" in seen and not set(seen) & {"\x1b", "\x07", "\x9b"}


def test_the_advice_names_the_command_only_for_what_it_takes():
    from commands.ghidra_reader import gaps, verbose_export

    late, none, blank = dict(LATE), record(None), record(c("  return;\n"))
    hurried, poor, tried = (record(c("  return;\n"), id=f"function:{name}") for name in ("hurried", "poor", "tried"))
    hurried["decompiled"] |= {"tried": ["keep_unreachable"], "way": None, "limit_seconds": 60}
    poor["decompiled"] |= {"tried": ["keep_unreachable"], "way": None, "out_of_memory": True}
    tried["decompiled"] |= {"tried": ["keep_unreachable"], "way": None}
    manifest = {"timeouts": [late], "errors": [], "decompile_errors": [none], "untrusted_c": [
        {"id": row["id"], "name": row["name"], **verbose_export.untrusted(row)} for row in (blank, hurried, poor, tried)]}
    taken = {key for _, key in gaps.listed(manifest)}
    # blank has the same id as none, so its own answer is looked at below.
    assert taken == {late["id"], none["id"], hurried["id"], poor["id"]}
    assert ["--fill-gaps" in trust.told(row)["try_again"] for row in (late, none, hurried, poor, tried, blank)] == [True] * 4 + [False] * 2
    assert "already tried other ways" in trust.told(tried)["try_again"]
    # The manifest lists text without a word as unusable C, and not as a function without C.
    assert "--fill-gaps" not in trust.told(record("  \n"))["try_again"]


def test_a_repair_that_did_not_end_is_named(tmp_path):
    ended = {"timed_out": False, "seconds": 1, "finished": "2026-01-01T00:00:00Z"}
    report = export_check.check(write(tmp_path / "e", [record(), HELPER], WHOLE, state={
        "analysis": {**ended, "repair": {"state": "done", "seconds": 1, "open_jumps": 9, "repaired": 2, "not_looked_at": 4}}}))
    assert one(report, "switches_not_looked_at") == 4 and report["verdict"] == "doubts"
    report = export_check.check(write(tmp_path / "f", [record(), HELPER], WHOLE, state={
        "analysis": {**ended, "repair": {"state": "failed", "seconds": 1}}}))
    assert one(report, "not_repaired") == 1 and report["verdict"] == "gaps"
    report = export_check.check(write(tmp_path / "g", [record(), HELPER], WHOLE, state={
        "analysis": {**ended, "repair": {"state": "done", "seconds": 1, "changes": "cut"}}}))
    assert one(report, "changes_not_analyzed") == 1


def test_c_with_kept_code_is_not_called_incomplete():
    kept = record()
    kept["decompiled"] |= {"tried": ["keep_unreachable"], "way": "keep_unreachable"}
    told = trust.told(kept)
    assert told["grade"] == "partial" and told["text"].startswith("Check the conditions in this C")
    kept["decompiled"]["c"] = "/* WARNING: Unable to track spacebase fully for stack */\n" + WORK
    assert trust.told(kept)["text"].startswith("Check the conditions in this C")


def test_a_condition_that_the_c_lost_is_said():
    """libcrypto's b2i_PVK_bio_ex: the C passes 0 where the code passes 6, 0x74 or 0."""
    work = record(removed(20, 1) + WORK)
    work["disassembly"][19]["text"] = "MOV EAX,0x74"
    work["disassembly"][20]["text"] = "CMOVZ ESI,EAX"
    assert trust.check(work)[:2] == ("good", ("removed_little",))
    work["disassembly"][20]["text"] = "PSLLDQ XMM0,0x4"
    assert trust.check(work)[:2] == ("good", ())


def test_a_function_without_its_uses_of_memory_is_named_everywhere(tmp_path):
    from commands.ghidra_reader import gaps, verbose_export
    work = record(memory={"status": "error", "accesses": [], "addresses": []})
    work["decompiled"] |= {"limit_seconds": 60}
    found = verbose_export.untrusted(work)
    assert (found["grade"], found["reasons"]) == ("partial", ["no_memory_uses"]) and gaps._poor(found)
    told = trust.told(work)
    assert "--fill-gaps" in told["try_again"] and "reads and writes" in told["text"] and "not the whole function" not in told["text"]
    report = export_check.check(write(tmp_path / "e", [work, HELPER], WHOLE))
    assert report["code"]["reasons"] == {"no_memory_uses": 1} and one(report, "functions_partial") == 1


def test_an_older_export_that_lost_uses_without_saying_so_is_seen(tmp_path):
    """SPT before 2.0 wrote an empty list as complete for a function that uses a pointer to a bit field of a union."""
    none = {"status": "complete", "accesses": [], "addresses": [], "open_arguments": [], "open_result": False, "tables": [], "unknown_bases": 0}
    code = WORK.replace("return ", "s->low = 1;\n  return ", 1)
    old = record(code, memory=none)
    assert trust.check(old)[:2] == ("partial", ("no_memory_uses",))
    told = trust.told(old)
    assert "reads and writes" in told["text"] and told["try_again"].endswith("export the program again.")
    report = export_check.check(write(tmp_path / "e", [old, HELPER], WHOLE))
    assert report["code"]["reasons"] == {"no_memory_uses": 1} and one(report, "functions_partial") == 1
    # What an older SPT kept about this function in an index lacks the reason.
    kept = trust.told(old, {"grade": "good", "reasons": ["removed_little"], "lost": 0.01})
    assert (kept["grade"], kept["reasons"], kept["try_again"]) == ("partial", ["removed_little", "no_memory_uses"], told["try_again"])
    assert "reads and writes" in kept["text"] and "seems whole" not in kept["text"]
    assert trust.told(old, {"grade": "unusable", "reasons": ["blank"], "lost": 1.0})["grade"] == "unusable"
    late = {**old, "decompiled": {**old["decompiled"], "limit_seconds": 60}}
    assert trust.told(late)["try_again"] == told["try_again"]
    # One use of any kind shows that they were looked for, and an arrow in a text or a comment is none.
    for name, value in (("accesses", [{}]), ("addresses", [{}]), ("open_arguments", [{}]), ("open_result", True), ("tables", [{}]), ("unknown_bases", 1)):
        assert "no_memory_uses" not in trust.check(record(code, memory=none | {name: value})).reasons
    assert "no_memory_uses" not in trust.check(record(code.replace("s->low", "low", 1) + '/* a->b */ "c->d"', memory=none)).reasons


def test_c_that_was_made_without_types_is_said(tmp_path):
    bare = record()
    bare["decompiled"] |= {"tried": ["no_types"], "way": "no_types"}
    assert trust.check(bare)[:2] == ("partial", ("no_types",)) and trust.usable_c(bare)
    told = trust.told(bare)
    assert "names of fields and types are missing" in told["text"] and "not the whole function" not in told["text"]
    assert "disassembly" in told["still_usable"] and "still have their types" in told["try_again"]
    assert "param_1 + 0x18" in told["try_again"] and "source" in told["try_again"]
    # An index of an older SPT has no reason for it.
    kept = trust.told(bare, {"grade": "good", "reasons": ["removed_little"], "lost": 0.01})
    assert (kept["grade"], kept["reasons"], kept["try_again"]) == ("partial", ["removed_little", "no_types"], told["try_again"])
    alone = trust.told(bare, {"grade": "good", "reasons": ["after_no_return"], "lost": 0.0, "behind_calls": 8, "behind_from": "00101040"})
    assert alone["reasons"] == ["no_types"] and alone["try_again"] == told["try_again"] and "8 bytes after calls" in alone["text"]
    other = trust.told(bare, {"grade": "good", "reasons": ["holds_another"], "lost": 0.0, "holds": ["00101020"]})
    assert other["try_again"].startswith("Create the other functions") and other["try_again"].endswith(told["try_again"])
    report = export_check.check(write(tmp_path / "e", [bare, HELPER], WHOLE))
    assert report["code"]["reasons"] == {"no_types": 1} and one(report, "functions_partial") == 1
    # It was tried, but another way gave the C, or this is the first C.
    for way in (None, "larger_limits"):
        assert trust.check(record() | {"decompiled": {**bare["decompiled"], "way": way}})[:2] == ("good", ())


def test_the_advice_for_a_cut_function_is_about_the_cut():
    cut = record()
    cut["decompiled"] |= {"tried": ["no_types"], "way": "no_types", "limit_seconds": 60}
    found = {"grade": "unusable", "reasons": ["cut_short"], "missing_from": "00102000", "missing_bytes": 500}
    assert "disassemble from 00102000" in trust.told(cut, found)["try_again"]
    assert "No Return off the function die" in trust.told(cut, {**found, "after_call_of": "die"})["try_again"]
    # The current SPT does not try to keep so little either.
    small = record(removed(6, 1) + c("  g_state = 1;\n"), calls=(), count=13)
    small["disassembly"][5]["text"] = "JZ 0x00101001"
    assert trust.check(small).grade == "unusable" and "Another export gives the same C" in trust.told(small)["try_again"]


def test_an_older_export_that_left_code_out_can_be_made_again():
    older = record(removed(10, 1) + c("  g_state = 1;\n"), calls=(), count=60)
    older["disassembly"][9]["text"] = "JZ 0x00101001"
    assert trust.check(older).grade == "unusable" and "Export the program again" in trust.told(older)["try_again"]


def of_another_library(name):
    """What the record of a function of another library says."""
    return {"qualified_name": f"<EXTERNAL>::{name}", "external": {"address": None, "label": name, "library": "<EXTERNAL>", "original_name": None}}


DIES = dict(HELPER, no_return=True, decompiled={"c": "\nvoid helper(void)\n\n{\n  abort();\n}\n\n", "signature": "", "error": None})


@pytest.mark.parametrize("left, start, jump, excused", [
    (98, b"\x55", False, True),
    (98, b"\x55", True, False),      # A jump that Ghidra could not follow can lead there.
    (98, b"\x90", False, False),     # Filling comes before code with another way in.
    (200, b"\x55", False, False),    # So much never stands there for nothing.
])
def test_code_after_a_call_that_never_returns(tmp_path, left, start, jump, excused):
    text = WORK.replace("{\n", "{\n  /* WARNING: Could not recover jumptable at 0x00101000. Too many branches */\n", 1) if jump else WORK
    work = record(text, count=200, calls=())
    work["disassembly"][199]["text"] = "CALL 0x00102000"
    work["callees"] = [{"call_site": work["disassembly"][199]["address"], "target": "00102000", "name": "helper", "external": False}]
    folder = write(tmp_path / "e", [work, DIES], [(0x101000, 200 + left, False), WHOLE[1]])
    old = b"\x55" * (200 + left)
    change(folder, "records/memory-00001.jsonl", lambda data: data.replace(old.hex().encode(), (old[:200] + start + old[201:]).hex().encode()))
    parts = json.loads((folder / "manifest.json").read_text())["parts"]
    data = (folder / parts[0]["path"]).read_bytes()
    edited(folder, parts=[dict(parts[0], sha256=hashlib.sha256(data).hexdigest()), *parts[1:]])
    report = export_check.check(folder)
    assert report["damage"]["count"] == 0
    assert report["code"]["reasons"].get("cut_after_call", 0) == (not excused)
    # Nobody can prove that it never runs, so it is said in any case.
    assert any("seem never to return" in line for line in report["cannot_know"]) == excused


@pytest.mark.parametrize("warning, reason", [
    ("Could not recover jumptable at 0x00101000. Too many branches", "lost_jump"),
    ("Instruction at (ram,0x00101010) overlaps instruction at (ram,0x0010100f)", "overlapping_code"),
    ("Unable to track spacebase fully for stack", "stack_unclear"),
])
def test_a_doubt_of_ghidra_itself_is_said(tmp_path, warning, reason):
    work = record(WORK.replace("{\n", "{\n  /* WARNING: " + warning + " */\n", 1))
    folder = searchable(write(tmp_path / "e", [work, HELPER]))   # No table of functions.
    report = export_check.check(folder)
    assert one(report, "functions_with_a_note") == 1 and report["verdict"] == "doubts"
    assert report["code"]["reasons"] == {reason: 1} and report["code"]["by_grade"]["good"]["functions"] == 2
    search_index.add(tmp_path / "i", folder)
    hit = next(hit for hit in search_index.search(tmp_path / "i", "work")["hits"] if hit["name"] == "work")
    assert hit["trust"]["grade"] == "good" and trust.REASONS[reason] in hit["trust"]["text"]
    # The table shows that all of the function is there. Then the jump leads to another function.
    report = export_check.check(write(tmp_path / "f", [work, HELPER], WHOLE))
    assert one(report, "functions_with_a_note") == (reason != "lost_jump")


def test_a_cut_part_and_a_few_lost_bytes_are_told_for_the_function(tmp_path):
    work = dict(record(count=60), body=[{"start": "00101000", "end": "0010103b"}, {"start": "00101103", "end": "00101120"}])
    folder = write(tmp_path / "e", [work, HELPER], [*WHOLE, (0x101103, 50, True)])
    report = export_check.check(folder)
    assert one(report, "parts_cut") == 1
    told = export_check.for_search(folder)[1]["function:00101000"]
    assert (told["grade"], told["reasons"], told["missing_bytes"], told["missing_from"]) == ("partial", ["part_cut"], 20, "00101121")
    folder = write(tmp_path / "f", [record(), HELPER], [(0x101000, 72, False), WHOLE[1]])
    assert export_check.check(folder)["code"]["found_by_table"]["slightly_short"]["first"] == [
        {"address": "00101000", "name": "work", "missing_bytes": 12, "missing_from": "0010103c"}]
    assert export_check.for_search(folder)[1]["function:00101000"]["reasons"] == ["slightly_short"]


def test_one_place_that_the_c_knows_does_not_stand_for_all(tmp_path):
    def with_places(folder, places):
        work = record()
        work["memory"]["accesses"] = [{"instruction": f"{0x101000 + place:08x}"} for place in places]
        return export_check.check(write(folder, [work, HELPER], [(0x101000, 1000, False), WHOLE[1]]))["code"]["reasons"]

    assert "cut_short" in with_places(tmp_path / "e", [61])
    assert "cut_short" in with_places(tmp_path / "g", [200]) and "cut_short" in with_places(tmp_path / "h", [61, 990])
    assert "listing_cut" in with_places(tmp_path / "f", range(61, 1000, 100))


def test_an_export_without_functions_is_no_good_export(tmp_path):
    assert one(export_check.check(write(tmp_path / "e", [])), "no_functions") == 1


def test_code_whose_bytes_are_not_there_is_said(tmp_path):
    folder = write(tmp_path / "e", [record(), HELPER])
    program = json.loads((folder / "manifest.json").read_text())["program"]
    more = dict(program["memory_blocks"][0], name=".more", start="00300000", end="003000ff")
    report = export_check.check(edited(folder, program=dict(program, memory_blocks=[*program["memory_blocks"], more])))
    assert one(report, "code_without_bytes") == 256


@pytest.mark.parametrize("count, gone, reasons", [
    (60, 5, ("removed_little",)), (1000, 9, ("removed_little",)), (20_000, 150, ("removed_code",)),
    (60, 7, ("removed_code",)), (14, 5, ("removed_code",))])
def test_what_is_left_out_is_said_also_if_it_is_little(count, gone, reasons):
    work = record(calls=(), count=count)
    work["disassembly"][9 if count > 14 else 8]["text"] = f"JZ 0x{0x101000 + min(count, 9 + gone):08x}"
    work["decompiled"]["c"] = removed(10 if count > 14 else 9, 1) + c("  g_state = 1;\n")
    found = trust.check(work)
    assert found.reasons == reasons and found.ok == (reasons != ("removed_code",))


def test_an_empty_endless_loop_is_blank():
    loop = c("  do {\n                    /* WARNING: Do nothing block with infinite loop */\n  } while( true );\n")
    assert trust.check(record(loop, count=500, calls=())).reasons == ("blank",)
    assert trust.check(record(loop, count=5, calls=())).ok


@pytest.mark.parametrize("change_", [
    {"id": "function"}, {"id": 5}, {"id": ["function:00103000"]}, {"name": 5}, {"limit_seconds": "long"}, {"limit_seconds": [1]},
    {"stage": float("nan")}])
def test_an_odd_record_is_damage_and_no_crash(tmp_path, change_):
    report = export_check.check(write(tmp_path / "e", [record(), HELPER, dict(LATE, **change_)], WHOLE))
    assert report["verdict"] == "damaged" and json.dumps(report, allow_nan=False)


@pytest.mark.parametrize("changes", [
    {"program": {"language": 5}}, {"program": {"memory_blocks": 5}}, {"options": [5]}, {"derived_errors": 5}, {"analysis": 5}, {"counts": None}])
def test_other_odd_lists_are_refused_too(tmp_path, changes):
    with pytest.raises(export_check.CheckError) as caught:
        export_check.check(edited(write(tmp_path / "e", [record(), HELPER], WHOLE), **changes))
    assert caught.value.code == "EXPORT_INVALID"


def test_a_table_of_only_groups_is_read_in_no_time():
    group = (16).to_bytes(4, "little") + b"\0\0\0\0\x01zR\0\x01\x78\x10\x01\x1b\0\0\0"
    started = time.process_time()
    assert eh_frame.functions(group * 200_000, 0x200000) == ([], 0)
    trust.check(record("/* WARNING: a" + " " * 200_000 + "x */" + WORK))
    assert export_check.FILLING.match(b"\x66" * 200_000) is None
    assert sum(1 for _ in export_check.FILLING.finditer(b"\x66" * 200_000)) == 0
    assert time.process_time() - started < 6


def test_an_assembly_function_without_a_size_is_compared_by_its_start(tmp_path):
    report = export_check.check(*with_program(tmp_path, elf(size=0), HELPER, entries=()))
    missing, = report["code"]["found_by_table"]["no_record"]["first"]
    assert missing == {"address": "00101000", "bytes": 0, "from": "symbol_table", "name": "work"}
    assert one(report, "functions_without_record") == 1


def test_loose_code_is_counted_without_the_filling_behind_it(tmp_path):
    folder = write(tmp_path / "e", [record(), HELPER], WHOLE)
    code = bytearray(b"\x90" * 0x3000)
    for start, size in ((0, 60), (0x1000, 16), (0x2000, 200)):
        code[start:start + size] = b"\x55" * size
    lines = [json.loads(line) for line in (folder / "records/memory-00001.jsonl").read_text().splitlines()]
    for line in lines[:3]:
        at = int(line["address"], 16) - 0x101000
        line["bytes_hex"] = code[at:at + 4096].hex()
    data = b"".join(json.dumps(line).encode() + b"\n" for line in lines)
    (folder / "records/memory-00001.jsonl").write_bytes(data)
    parts = json.loads((folder / "manifest.json").read_text())["parts"]
    report = export_check.check(edited(folder, parts=[dict(parts[0], bytes=len(data), sha256=hashlib.sha256(data).hexdigest()), *parts[1:]]))
    assert report["damage"]["count"] == 0 and one(report, "loose_code") == 200
    assert report["code"]["loose"]["largest"][0]["bytes"] == 200
    # All functions are whole, but not all of the code is in one.
    code = report["code"]
    assert code["by_grade"]["good"]["functions"] == code["functions"] and code["by_grade"]["good"]["percent_of_code"] < 100
    assert code["loose"]["percent_of_code"] > 0 and "%" in report["headline"]


def test_constants_in_the_segment_of_the_code_are_no_missing_code(tmp_path):
    """As the linker of Rocky 8 makes them. Only names of sections that are not meant for code count."""
    def loose(name, function=HELPER, kind="ELF", memory=True, language="x86:LE:64:default", more=(), entries=()):
        folder = write(tmp_path / f"{kind}{memory}{language[:3]}{name}{function['name']}{len(entries)}", [record(), function, *more], [*WHOLE, *entries])
        manifest = json.loads((folder / "manifest.json").read_text())
        program, parts, counts = manifest["program"], manifest["parts"], manifest["counts"]
        program["memory_blocks"].append(dict(program["memory_blocks"][0], name=name, start="00300000", end="00300fff"))
        program.update(format=kind, language=language)
        if memory:
            file = folder / "records/memory-00001.jsonl"
            line = dict(json.loads(file.read_text().splitlines()[0]), id="memory:00300000", name=name, block=name, address="00300000",
                        bytes_hex="55" * 4096, length=4096)
            file.write_text(file.read_text() + json.dumps(line) + "\n")
            data = file.read_bytes()
            parts[0].update(records=parts[0]["records"] + 1, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
            counts["memory"] = {name: count + (name != "error" and name != "timed_out") for name, count in counts["memory"].items()}
        report = export_check.check(edited(folder, program=program, parts=parts, counts=counts))
        assert report["damage"]["count"] == 0
        found = report["code"]["loose"]
        # Never without a word.
        assert found["in_constants"] == 0 or any(
            line.startswith("Whether 4,096 bytes of sections for constants") and line.endswith(f"4,096 bytes at 00300000 in {name}.") for line in report["cannot_know"])
        assert ("Not counted: 4,096 bytes in sections for constants" in report["headline"]) == (found["in_constants"] > 0)
        assert one(report, "loose_code") == found["in_no_function"]
        return [found[key] for key in ("code_bytes", "in_no_function", "in_constants", "without_their_bytes")]

    for name in (".rodata", ".rodata.str1.1", ".eh_frame_hdr", ".gnu.version_r", ".rela.dyn", ".dynstr", ".note.ABI-tag"):
        assert loose(name) == [0x3000, 0, 0x1000, 0], name
    # Code that Ghidra did not find stays missing: under a name for code, one that nobody knows, or with no sections at all.
    for name in (".text.unlikely", ".gnu.linkonce.t.step", ".rodatax", ".rela", "segment_2.1", "ram", "CODE"):
        assert loose(name) == [0x4000, 0x1000, 0, 0], name
    # So does what has a function, what some code calls or jumps to, what is no ELF file, and what has no bytes in the export.
    inside = record("\nint helper(int a)\n\n{\n  return a * 2;\n}\n\n", name="inside", at=0x300100, count=16, calls=())
    assert loose(".rodata", inside) == [0x4000, 0x1000 - inside["body_size"], 0, 0]
    calls = dict(HELPER, name="calls", callees=[{"call_site": "00102004", "target": "00300100", "name": "hidden"}])
    jumps = dict(HELPER, name="jumps", disassembly=[*HELPER["disassembly"][:-1], dict(HELPER["disassembly"][-1], text="JMP 0x00300100")])
    for function, kind in ((calls, "ELF"), (jumps, "ELF"), (HELPER, "PE")):
        assert loose(".rodata", function, kind) == [0x4000, 0x1000, 0, 0], function["name"]
    # The program's own table lists a function there, and another function failed, so nobody can say whether it was found.
    assert loose(".rodata", more=[LATE], entries=[(0x300100, 64, False)])[2] == 0
    assert loose(".rodata", language="AARCH64:LE:64:v8A") == [0x4000, 0x1000, 0, 0]
    assert loose(".rodata", memory=False) == [0x4000, 0, 0, 0x1000]


def use(to, kind="WRITE"):
    return {"from": "00101001", "to": to, "type": kind}


def whole_global(at, **changes):
    return dict({"format": FORMAT, "kind": "global", "id": f"global:{at}", "name": "g", "status": "complete", "address": at, "data_type": None,
                 "length": 4, "references": [], "typed": True, "fields_left_out": None}, **changes)


STRUCT = {"format": FORMAT, "kind": "data_type", "id": "data_type:/s", "name": "s", "status": "complete", "path": "/a.h/s", "class": "structure",
          "size": 8, "members": [], "packed": False}


def typed(path):
    return dict(record(), return_type={"path": path})


@pytest.mark.parametrize("code, functions, others, state", [
    ("addresses_without_record", [dict(record(), data_references=[use("00400010")]), HELPER], [], {}),
    ("string_without_record", [dict(record(), strings=[{"from": "00101001", "address": "00400010", "value": "x"}]), HELPER], [], {}),
    ("call_to_no_function", [record(calls=("helper", "gone")), HELPER], [], {}),
    ("types_empty", [typed("/a.h/s *"), HELPER], [STRUCT], {}),
    ("types_without_record", [typed("/a.h/other"), HELPER], [STRUCT], {}),
    ("global_failed", [record(), HELPER], [{"format": FORMAT, "kind": "global", "id": "global:00400000", "name": "g", "status": "timed_out",
                                           "stage": "x", "limit_seconds": 3}], {}),
    ("global_fields_without_record", [record(), HELPER], [whole_global("00400000", chunk_ids=["global_fields:00400000"])], {}),
    ("global_fields_without_global", [record(), HELPER], [{"format": FORMAT, "kind": "global_fields", "id": "global_fields:00400000", "name": "g",
                                                          "status": "complete", "global": "global:00400000"}], {}),
    ("analysis_cut", [record(), HELPER], [], {"analysis": {"timed_out": True}}),
    ("not_analyzed", [record(), HELPER], [], {"options": {"analysis": "disabled"}}),
    ("parts_failed", [record(), HELPER], [], {"derived_errors": [{"kind": "field_uses"}]}),
])
def test_each_kind_of_gap_has_its_sentence(tmp_path, code, functions, others, state):
    folder = write(tmp_path / "e", functions, WHOLE, others=others, state=state)
    program = json.loads((folder / "manifest.json").read_text())["program"]
    data = {"name": ".data", "start": "00400000", "end": "004000ff", "initialized": True, "execute": False, "write": True, "read": True, "loaded": True}
    report = export_check.check(edited(folder, program=dict(program, memory_blocks=[*program["memory_blocks"], data])))
    assert report["damage"]["count"] == 0, report["damage"]
    assert one(report, code) == 1, report["findings"]
    assert report["verdict"] in ("gaps", "doubts")


def test_kinds_that_were_left_out_are_a_gap(tmp_path):
    folder = write(tmp_path / "e", [record(), HELPER], WHOLE)
    data = json.loads((folder / "manifest.json").read_text())
    report = export_check.check(edited(folder, kinds=[kind for kind in data["kinds"] if kind != "string"],
                                       parts=[part for part in data["parts"] if part["kind"] != "string"],
                                       counts={kind: count for kind, count in data["counts"].items() if kind != "string"}))
    (folder / "records/string-00001.jsonl").unlink()
    assert one(report, "kinds_left_out") == 1 and "string" in next(
        item["text"] for item in report["findings"] if item["code"] == "kinds_left_out")


def test_a_search_result_says_too_if_nobody_checked_the_program(tmp_path, monkeypatch):
    index, folder = tmp_path / "index.sqlite", searchable(write(tmp_path / "e", [record(), HELPER], WHOLE))
    with monkeypatch.context() as patch:
        patch.setattr(export_check, "for_search", lambda _folder, _progress: 1 / 0)
        search_index.add(index, folder)
    name = search_index.collections(index)[0]["collection"]
    assert search_index.search(index, "helper")["not_checked"]["collections"] == [name]
    search_index.add(index, folder)
    assert "not_checked" not in search_index.search(index, "helper")


def test_a_jump_to_something_that_is_not_there_is_rightly_left_out():
    work = record(removed(9, 1) + c("  return;\n"), calls=(), count=14)
    work["disassembly"][8]["text"] = "JZ 0x0010100d"
    assert trust.check(work).reasons == ("removed_code",)
    work["disassembly"][12]["text"] = "JMP RAX"
    assert trust.check(work) == ("good", (), 0.0)


def test_removed_code_that_is_not_in_the_listing_is_said():
    assert trust.check(record(removed(500, 1) + WORK)).reasons == ("removed_little",)


JUMP = "  /* WARNING: Could not recover jumptable at 0x00101032. Too many branches */\n"


def jumps(table_, **changes):
    work = record(WORK.replace("{\n", "{\n" + JUMP, 1), **changes)
    work["disassembly"][48]["text"] = "MOVSXD RAX,dword ptr [RDX + RAX*0x4]" if table_ else "MOV RAX,qword ptr [RDI]"
    work["disassembly"][50]["text"] = "JMP RAX"
    return work


def test_a_switch_that_ghidra_could_not_follow_is_told_from_a_call_at_the_end(tmp_path):
    assert trust.check(jumps(False)).ok and trust.check(jumps(True)).grade == "partial"
    whole_ = export_check.check(write(tmp_path / "a", [jumps(False), HELPER], WHOLE))
    assert whole_["verdict"] == "nothing_found"
    # A jump through a table of addresses is a switch or a call at the end. That stays a doubt.
    table_ = jumps(False)
    table_["disassembly"][50]["text"] = "NOTRACK JMP qword ptr [RAX*0x8 + 0x402010]"
    assert export_check.check(write(tmp_path / "t", [table_, HELPER], WHOLE))["code"]["reasons"] == {"lost_jump": 1}
    # Ghidra followed a switch, and only the jump at the end is unknown to it.
    both = jumps(False)
    both["disassembly"][20]["text"] = "JMP qword ptr [RAX*0x8 + 0x402010]"
    assert export_check.check(write(tmp_path / "u", [both, HELPER], WHOLE))["verdict"] == "nothing_found"
    report = export_check.check(write(tmp_path / "b", [jumps(True), HELPER], WHOLE))
    assert "lost_switch" in report["code"]["reasons"] and report["verdict"] == "doubts"
    # The table gives the function more code, which another record has. So the jump can lead there.
    other = record(name="other", at=0x10103C, count=40)
    report = export_check.check(write(tmp_path / "c", [jumps(False), other, HELPER], [(0x101000, 100, False), WHOLE[1]]))
    assert report["code"]["reasons"].get("lost_jump") == 1
    # Without knowing the jumps of this processor nobody can tell.
    folder = write(tmp_path / "d", [jumps(False), HELPER], WHOLE)
    program = json.loads((folder / "manifest.json").read_text())["program"]
    report = export_check.check(edited(folder, program=dict(program, language="AARCH64:LE:64:v8A")))
    assert report["code"]["reasons"] == {"lost_jump": 1}


def after_call(tmp_path, entries, *others, dies=DIES):
    work = record(count=60, calls=())
    work["disassembly"][59]["text"] = "CALL 0x00102000"
    work["callees"] = [{"call_site": work["disassembly"][59]["address"], "target": "00102000", "name": "helper", "external": False}]
    return searchable(write(tmp_path / "e", [work, dies, *others], entries))


def test_a_function_right_after_such_a_call_does_not_vanish(tmp_path):
    report = export_check.check(after_call(tmp_path, [(0x101000, 60, False), (0x10103C, 100, False), WHOLE[1]]))
    missing, = report["code"]["found_by_table"]["no_record"]["first"]
    assert missing["address"] == "0010103c" and report["code"]["found_by_table"]["part_of_another"] == 0


@pytest.mark.parametrize("reason", ["no_types", "no_memory_uses"])
def test_a_caller_is_not_cut_because_the_called_function_has_no_types(tmp_path, reason):
    dies = DIES | ({"decompiled": DIES["decompiled"] | {"tried": ["no_types"], "way": "no_types"}} if reason == "no_types" else
                   {"memory": {"status": "no_syntax_tree", "accesses": [], "addresses": []}})
    folder = after_call(tmp_path, [(0x101000, 100, False), WHOLE[1]], dies=dies)
    assert export_check.check(folder)["code"]["reasons"] == {reason: 1}


def test_the_evidence_names_code_that_was_not_read_after_a_call(tmp_path):
    folder = after_call(tmp_path, [(0x101000, 100, False), WHOLE[1]])
    assert export_check.check(folder)["verdict"] == "nothing_found"
    search_index.add(tmp_path / "i", folder)
    hit = next(hit for hit in search_index.search(tmp_path / "i", "work")["hits"] if hit["name"] == "work")
    told = search_index.evidence(tmp_path / "i", hit["evidence"])["trust"]
    assert "trust" not in hit and told["grade"] == "good" and "did not read 40 bytes" in told["text"]
    assert "the first at 0010103c" in told["text"] and "0010103c" in told["try_again"]


def test_code_that_an_exception_can_enter_is_not_excused(tmp_path, monkeypatch):
    folder, read = after_call(tmp_path, [(0x101000, 100, False), WHOLE[1]]), eh_frame.functions

    def catches(*args, catching, **options):
        catching.add(0x101000)
        return read(*args, **options)

    monkeypatch.setattr(eh_frame, "functions", catches)
    report = export_check.check(folder)
    assert one(report, "functions_partial") == 1 and report["code"]["reasons"] == {"cut_after_call": 1}


def test_what_runs_after_an_exception_is_no_cut(tmp_path):
    # Half of the function runs only after an exception, from 60 bytes on.
    entries = [(0x101000, 120, False), WHOLE[1]]
    report = export_check.check(write(tmp_path / "a", [record(), HELPER], entries))
    assert report["code"]["reasons"] == {"cut_short": 1}
    folder = searchable(write(tmp_path / "b", [record(), HELPER], entries, pads={0x101000: [60, 90]}))
    report = export_check.check(folder)
    thrown = report["code"]["found_by_table"]["after_exceptions"]
    assert (thrown["count"], thrown["bytes"], thrown["first"][0]["name"], thrown["first"][0]["from"]) == (1, 60, "work", "0010103c")
    assert report["code"]["reasons"] == {} and one(report, "after_exceptions") == 1 and one(report, "loose_code") == 0
    good = report["code"]["by_grade"]["good"]
    assert good["functions"] == 2 and good["percent_of_code"] == export_check.percent(76, 136) and report["verdict"] == "doubts"
    told = trust.told(record(), export_check.for_search(folder)[1]["function:00101000"])
    assert "60 bytes that seem to run only after an exception" in told["text"] and "0010103c" in told["try_again"]


def test_code_before_an_exception_is_still_missed(tmp_path):
    entries = [(0x101000, 200, False), WHOLE[1]]
    # 60 to 139 is code that Ghidra lost, so nobody can say what of the rest it leads to.
    work = record(calls=())
    work["disassembly"][-1]["text"] = "CALL 0x00102000"
    work["callees"] = [{"call_site": work["disassembly"][-1]["address"], "target": "00102000", "name": "helper", "external": False}]
    report = export_check.check(write(tmp_path / "a", [work, dict(HELPER, no_return=True)], entries, pads={0x101000: [140]}))
    worst = report["code"]["largest_with_problems"][0]
    assert (worst["name"], worst["missing_bytes"], worst["grade"]) == ("work", 140, "unusable") and "caught_bytes" not in worst


@pytest.mark.parametrize("change, second", [
    ({}, True),
    # Each of these can be the way into the second piece of code that Ghidra did not read.
    ({"disassembly": "JMP RAX"}, False), ({"warning": "Could not recover jumptable at 0x00101020. Too many branches"}, False),
    ({"warning": "Bad instruction - Truncating control flow here"}, False), ({"call": "helper"}, False), ({"call": "panic"}, False),
    ({"call": "__stack_chk_fail"}, True), ({"call": "die"}, False), ({"stub": "panic"}, False), ({"stub": "abort"}, True),
    ({"stub": "Worker::exit"}, False), ({"stub": "std::terminate"}, True), ({"stub": "abort", "own": True}, False),
    ({"call": "abort", "jumps_to": "puts"}, False),
    ({"call": "abort", "unread": True}, False)])
def test_lost_code_is_never_taken_for_what_an_exception_runs(tmp_path, monkeypatch, change, second):
    # Ghidra read 0 to 59 and 80 to 99. An exception enters at 100. What is from 60 to 79?
    work = dict(record(count=60, calls=()), body=[{"start": "00101000", "end": "0010103b"}, {"start": "00101050", "end": "00101063"}])
    if text := change.get("disassembly"):
        work["disassembly"][30]["text"] = text
    if text := change.get("warning"):
        work["decompiled"] = dict(work["decompiled"], c=f"/* WARNING: {text} */\n" + work["decompiled"]["c"])
    helper = dict(HELPER, no_return=True)
    if name := change.get("stub"):
        # Ghidra makes a record for the way to a function of another library, whose C is a call of itself.
        monkeypatch.setattr(export_check.Check, "stub", lambda self, address: address == 0x102000)
        # A library calls its own functions in the same way. Their records say nothing of another library.
        helper = dict(helper, name=name.split("::")[-1], decompiled=DIES["decompiled"], **({"qualified_name": name} if "own" in change else of_another_library(name)))
    elif change.get("call") == "die":
        helper = dict(DIES)  # Its C has no way back, but only because Ghidra took what it calls for one that never returns.
    outside = []
    if name := change.get("call") or name:
        target = "00102000" if name in ("helper", "die") or "stub" in change else "00105000"
        if other := change.get("jumps_to"):
            target, helper = "00102000", dict(helper, **of_another_library(other), name=name)
            helper["qualified_name"] = name
        elif target == "00105000" and "unread" not in change:
            outside = [dict(record(name=name, at=0x105000, count=0, calls=(), is_external=True), body=[], **of_another_library(name))]
        work["disassembly"][59]["text"] = f"CALL 0x{target}"
        work["callees"] = [{"call_site": work["disassembly"][59]["address"], "target": target, "name": name, "external": target == "00105000"}]
        work["decompiled"] = dict(work["decompiled"], c=work["decompiled"]["c"].replace("{\n", f"{{\n  {name}();\n", 1))
    folder = write(tmp_path / "a", [work, helper, *outside], [(0x101000, 150, False), WHOLE[1]], pads={0x101000: [100]})
    report = export_check.check(folder)
    assert report["code"]["found_by_table"]["after_exceptions"]["bytes"] == (70 if second else 0)
    assert report["code"]["by_grade"]["good"]["functions"] == (2 if second else 1)


def test_a_switch_beside_exception_code_is_named_as_unknown(tmp_path):
    work = record()
    for text, told in (("JMP 0x00101000", False), ("JMP RAX", True)):
        work["disassembly"][30]["text"] = text
        report = export_check.check(write(tmp_path / text[4:7], [work, HELPER], [(0x101000, 100, False), WHOLE[1]], pads={0x101000: [60]}))
        assert any("cases of a switch" in line for line in report["cannot_know"]) == told
        assert report["code"]["found_by_table"]["after_exceptions"]["bytes"] == 40


@pytest.mark.parametrize("jump, missing", [(b"\xe9", 0), (b"\x90", 1)])
def test_a_part_that_only_exception_code_jumps_to_is_no_missing_function(tmp_path, monkeypatch, jump, missing):
    entries = [(0x101000, 100, False), (0x101800, 50, True), WHOLE[1]]
    folder, read = write(tmp_path / "a", [record(), HELPER], entries, pads={0x101000: [60]}), export_check.Check.bytes_at
    # At 70, after the place where the exception enters, stands a jump to the other part.
    there = jump + (0x101800 - 0x10104B).to_bytes(4, "little")

    def bytes_at(self, start, end):
        data = read(self, start, end)
        at = 0x101046 - start
        return data[:at] + there + data[at + 5:] if 0 <= at < len(data) - 5 else data

    monkeypatch.setattr(export_check.Check, "bytes_at", bytes_at)
    table = export_check.check(folder)["code"]["found_by_table"]
    assert table["no_record"]["count"] == missing and table["after_exceptions"]["bytes"] == (40 if missing else 90)


@pytest.mark.parametrize("data, expected", [
    (b"\xff\xff\x01\x04\x00\x08\x10\x00", {0x1010}),
    # With a place that the pads count from, a table of types, and 32-bit numbers.
    (b"\x03\x00\x20\x00\x00\x9b\x20\x03\x0d" + b"\0\0\0\0\x08\0\0\0\x10\0\0\0\x01", {0x2010}),
    (b"\xff\xff\x01\x04\x00\x08\x00\x00", set()), (b"\xff\xff\x01\x09\x00\x08", None), (b"\xff\xff\x1b\x04\x00\x08\x10\x00", None), (b"", None)])
def test_where_exceptions_enter(data, expected):
    if expected is None:
        with pytest.raises((ValueError, IndexError)):
            eh_frame.landing_pads(data, 0x1000)
    else:
        assert eh_frame.landing_pads(data, 0x1000) == expected


def test_a_moved_part_with_such_a_call_does_not_make_its_owner_doubtful(tmp_path):
    work = dict(record(count=60, calls=()), body=[{"start": "00101000", "end": "0010103b"}, {"start": "00101103", "end": "00101107"}])
    work["disassembly"].append({"address": "00101103", "bytes": "9090909090", "text": "CALL 0x00102000"})
    work["callees"] = [{"call_site": "00101103", "target": "00102000", "name": "helper", "external": False}]
    folder = write(tmp_path / "e", [work, DIES], [*WHOLE, (0x101103, 50, True)])
    assert export_check.check(folder)["verdict"] == "nothing_found"
    assert export_check.for_search(folder)[1]["function:00101000"]["behind_calls"] == 45


def test_whoever_jumps_to_a_missing_function_is_told(tmp_path):
    work = record()
    work["disassembly"][40]["text"] = "JMP 0x00103000"
    folder = searchable(write(tmp_path / "e", [work, HELPER], [*WHOLE, (0x103000, 80, False)]))
    search_index.add(tmp_path / "i", folder)
    hit = next(hit for hit in search_index.search(tmp_path / "i", "work")["hits"] if hit["name"] == "work")
    told = search_index.evidence(tmp_path / "i", hit["evidence"])["trust"]
    assert "jumps to code that is in no function" in hit["trust"]["text"] and "00103000" in told["try_again"]


def test_a_bare_system_call_is_a_doubt():
    work = record("\nlong getuid(void)\n\n{\n  syscall();\n  return 0x66;\n}\n\n", calls=(), count=6)
    assert trust.check(work).ok and not trust.check(work).reasons
    work["disassembly"][2]["text"] = "SYSCALL"
    assert trust.check(work).ok and trust.check(work).reasons == ("system_call",)


def test_a_function_that_catches_exceptions_says_so():
    group = b"\0\0\0\0" + b"\x01zLR\0" + bytes([1, 0x78, 0x10, 2, 0x1B, 0x1B]) + bytes([0x0C, 7, 8, 0x90, 1])
    data = len(group).to_bytes(4, "little") + group
    for start, caught in ((0x100, 5), (0x200, 0)):
        at = len(data)
        body = (at + 4).to_bytes(4, "little") + (start - at - 8).to_bytes(4, "little", signed=True) + (16).to_bytes(4, "little") \
            + b"\x04" + caught.to_bytes(4, "little") + bytes([0x44, 0x0E, 0x10, 0, 0, 0, 0])
        data += len(body).to_bytes(4, "little") + body
    catching = set()
    found, unread = eh_frame.functions(data, 0, catching=catching)
    assert ([start for start, *_ in found], unread, catching) == ([0x100, 0x200], 0, {0x100})


def test_the_name_with_the_size_counts(tmp_path):
    folder, program = with_program(tmp_path, elf(size=0), entries=())
    state = json.loads((folder / "manifest.json").read_text())
    from commands.ghidra_reader import elf_symbols

    data = bytearray(program.read_bytes())
    # The empty first symbol becomes a second name for work, before and after the one without a size.
    data[120:144] = struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0x1000, 600)
    for first, second in ((120, 144), (144, 120)):
        data[first:first + 24], data[second:second + 24] = data[second:second + 24], data[first:first + 24]
        program.write_bytes(data)
        state["program"]["sha256"] = hashlib.sha256(data).hexdigest()
        symbol, = elf_symbols.read(program, state).functions
        assert symbol.size == 600


@pytest.mark.parametrize("limit", ["inf", "nan", 1e999])
def test_a_limit_without_end_is_damage(tmp_path, limit):
    report = export_check.check(write(tmp_path / "e", [record(), HELPER, dict(LATE, limit_seconds=limit)], WHOLE))
    assert report["verdict"] == "damaged" and json.dumps(report, allow_nan=False)


def test_a_moved_part_that_is_mostly_missing_is_told_for_its_owner(tmp_path):
    work = dict(record(count=60), body=[{"start": "00101000", "end": "0010103b"}, {"start": "00101103", "end": "00101110"}])
    folder = write(tmp_path / "e", [work, HELPER], [*WHOLE, (0x101103, 50, True)])
    assert export_check.for_search(folder)[1]["function:00101000"]["reasons"] == ["part_cut"]
    # Some bytes are too few to say that the C lacks something.
    folder = write(tmp_path / "f", [work, HELPER], [*WHOLE, (0x101103, 20, True)])
    assert export_check.for_search(folder)[1]["function:00101000"]["reasons"] == ["slightly_short"]


def test_a_doubt_of_ghidra_is_told_also_without_a_check_of_the_program():
    work = record(WORK.replace("{\n", "{\n  /* WARNING: Unable to track spacebase fully for stack */\n", 1))
    assert trust.told(work) is None and trust.REASONS["stack_unclear"] in trust.told(work, notes=True)["text"]


@pytest.mark.parametrize("found, words", [
    ({"grade": "good", "reasons": ["holds_another"], "holds": ["00101060"]}, "Create the other functions"),
    ({"grade": "partial", "reasons": ["cut_short"], "missing_bytes": 9, "missing_from": "00101060"}, "disassemble from 00101060"),
    ({"grade": "good", "reasons": ["overlapping_code"]}, "Compare it with the instructions"),
])
def test_the_advice_fits_the_reason(found, words):
    assert words in trust.told(record(), found)["try_again"]


def test_little_loose_code_is_named_too(tmp_path):
    folder = write(tmp_path / "e", [record(), HELPER], [*WHOLE, (0x103000, 50, False)])
    # The table no longer names it.
    whole = table(0x200000, [*WHOLE, (0x103000, 50, False)])
    less = table(0x200000, WHOLE).ljust(len(whole), b"\0")
    change(folder, "records/memory-00001.jsonl", lambda text: text.replace(whole.hex().encode(), less.hex().encode()))
    report = export_check.check(folder)
    assert one(report, "loose_code") == 0 and any("What 50 bytes" in line for line in report["cannot_know"])
