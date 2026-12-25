"""Whether the C of a function can be trusted, and what a check of a whole export says. Each case has a known right answer."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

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
    ({"decompiled": {"c": c("  return;\n"), "signature": "", "error": None}}, ["Don't rely", "blank", "--fill-gaps"]),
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


def write(folder, functions, entries=(), *, state=None, others=()):
    """A small finished export. Its code is one block at 00101000 where 0x90 fills the space between functions."""
    code = bytearray(b"\x90" * 0x3000)
    # Each call also stands in the function that it calls.
    functions = [dict(row) for row in functions]
    for row in functions:
        if row["status"] == "complete" and "callers" in row:
            row["callers"] = [{"call_site": call["call_site"], "function": other["entry"], "name": other["name"]}
                              for other in functions if other["status"] == "complete" for call in other["callees"] if call["target"] == row["entry"]]
    for start, length, _ in entries:
        code[start - 0x101000:start - 0x101000 + length] = b"\x55" * length
    frame = table(0x200000, entries)
    blocks = [(".text", 0x101000, bytes(code), True), (".eh_frame", 0x200000, frame, False)]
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
    reply = json.loads(done.stdout)
    assert done.returncode == 0 and reply["status"] == "ok" and reply["result"]["verdict"] == "gaps"
    for words in ("HAS GAPS", "blank", "work", "What this check can't see"):
        assert words in done.stderr
    done = subprocess.run([sys.executable, "-m", "commands.ghidra_reader.check_page", str(tmp_path)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert done.returncode == 1 and json.loads(done.stdout)["error"]["code"] == "EXPORT_UNKNOWN"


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
