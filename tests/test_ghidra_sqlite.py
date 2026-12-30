"""A full Ghidra export in one SQLite file: nothing is lost, updates are small, and a kill leaves it whole."""

import hashlib
import io
import json
import os
import random
import re
import signal
import sqlite3
import subprocess
import sys
import time
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commands import ghidra_sqlite  # noqa: E402
from commands.ghidra_reader import export_check  # noqa: E402
from containers.export_sample import STATION, function, text  # noqa: E402
import test_export_check as check_sample  # noqa: E402

FORMAT = ghidra_sqlite.FORMAT
PLACE = {"instruction": "00101104", "base": {"kind": "parameter", "index": 0, "type": "/Station", "type_offset": 0}, "offset": 0,
         "steps": [], "anchor": 0, "loop": False, "certain": True, "others": False}
REPORT = function(
    "station_report", "00101100", "void station_report(void)\n{\n  readSensorValue(3);\n}",
    callees=[{"call_site": "00101110", "target": "00101000", "name": "readSensorValue", "is_thunk": False, "is_external": False}],
    imported_calls=[{"call_site": "00101118", "name": "printf", "external": {
        "library": "<EXTERNAL>", "label": "printf", "original_name": None, "address": None}}],
    memory={"status": "complete", "unknown_bases": 0, "open_arguments": [["00101000", 0]], "open_result": False, "tables": [],
            "accesses": [{**PLACE, "kind": "write", "width": 4, "stored_value": 2 ** 64 - 1}],
            "addresses": [{**PLACE, "use": "passed", "callee": None, "argument": 0, "constant_arguments": {}, "points_to": None}]},
    a_field_of_a_later_version={"depth": [1, 2.5, None, True]})
GLOBAL = {**text("80", "00104010"), "kind": "global", "id": "global:00104010", "name": "config", "namespace": "Global",
          "block": {"name": ".data", "write": True, "execute": False, "initialized": True}, "typed": True, "inside": None,
          "symbol_source": "IMPORTED", "symbol_length": 8, "length_from": "data", "leaf_count": 1, "fields_left_out": None, "bytes_sha256": None,
          "chunk_ids": ["global_fields:00104010+0-8"], "structs": [], "long_arrays": [],
          "references": [{"from": "00101120", "type": "READ", "function": "00101100", "function_name": "station_report"}]}
FIELDS = {"format": FORMAT, "kind": "global_fields", "id": "global_fields:00104010+0-8", "name": "config", "status": "complete",
          "global": "global:00104010", "address": "00104010", "range": {"start": 0, "end": 8}, "typed": True, "references": [],
          "rows": [{"key": "00104010+0x4/2", "offset": 4, "length": 2, "bit_offset": None, "bit_size": None,
                    "views": [{"path": "net.port", "type": "/uint16_t", "type_class": "u16", "value": 8080},
                              {"path": "net.raw", "type": "/byte[2]", "type_class": "array"}]}]}
MEMORY = {"format": FORMAT, "kind": "memory", "id": "memory:00104010", "name": ".data", "status": "complete", "address": "00104010",
          "block": ".data", "length": 4, "bytes_hex": "00ff901f"}
LATE = {"format": FORMAT, "kind": "function", "id": "function:00109000", "name": "huge_parser", "status": "timed_out",
        "address": "00109000", "stage": "decompile", "limit_seconds": 120.0}
ODD = [text("half \ud83d of a pair \x00 and \x7f \u00e9", "00102100"), {**text("x", "00102200"), "length": 2 ** 70, "value": None},
       function("caf\u00e9 \udc00", "00101300", None, is_external=False)]
ACCESS = {"format": "spt.ghidra-global-access/1-draft", "kind": "global_access", "function": "function:00101100",
          "function_name": "station_report", "global": "global:00104010", "global_name": "config", "address": "00104014",
          "path": "net.port", "keys": ["00104010+0x4/2"], "offset": 4, "width": 2, "access_kind": "write", "method": "direct",
          "indexed": False, "steps": [], "possible": False, "others": False, "instructions": ["00101120"], "stored_value": 2 ** 63}
POINTER = {"format": "spt.ghidra-pointer-access/1-draft", "kind": "pointer_access", "function": "function:00101100",
           "function_name": "station_report", "way": [], "offset": 4, "width": 2, "steps": [], "access_kind": "read", "struct": None,
           "path": None, "name": None, "possible": False, "others": True, "instructions": ["00101124"], "new_field": 1, "pointer": {
               "global": "global:00104010", "global_name": "config", "address": "00104010", "offset": 0, "steps": [], "path": None}}
RECORDS = [MEMORY, *STATION[3:], GLOBAL, FIELDS, STATION[0], REPORT, STATION[2], LATE, *ODD]


def line(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def export(folder, records=RECORDS, derived=(ACCESS, POINTER), *, size=4):
    """Write an export, byte for byte in the way of export-verbose, with parts of a few records."""
    parts = {"records": [], "derived": []}
    order = ("memory", "data_type", "string", "global", "global_fields", "function", "global_access", "pointer_access")
    for kind in order:
        rows = [line(row) for row in (*records, *derived) if row["kind"] == kind]
        group = "derived" if kind.endswith("_access") else "records"
        (folder / group).mkdir(parents=True, exist_ok=True)
        for number, start in enumerate(range(0, len(rows), size), 1):
            data, path = b"".join(rows[start:start + size]), f"{group}/{kind}-{number:05}.jsonl"
            (folder / path).write_bytes(data)
            parts[group].append({"path": path, "kind": kind, "records": data.count(b"\n"), "bytes": len(data),
                                 "sha256": hashlib.sha256(data).hexdigest()})
    (folder / "manifest.json").write_bytes(line({
        "format": FORMAT, "state": "complete", "created": "2026-01-01T00:00:00Z", "source": None, "parts": parts["records"],
        "derived": parts["derived"], "tools": {"ghidra": "12.2"}, "program": {
            "name": "station", "file_name": "station", "sha256": "a" * 64, "language": "x86:LE:64:default"}}))
    return folder


def files(folder):
    return {str(path.relative_to(folder)): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


def content(file):
    """Everything in the file but its history, whatever the order and the ids. An id becomes the name of what it stands for."""
    with ghidra_sqlite.opened(file) as db:
        names = {"record": dict(db.execute("SELECT id, key FROM record")), "type": dict(db.execute("SELECT id, path FROM type")),
                 "instruction_text": dict(db.execute("SELECT id, text FROM instruction_text"))}
        names["function"] = names["object"] = names["record"]
        names["memory_use"] = {row[0]: (names["record"][row[1]], *row[2:]) for row in db.execute(
            "SELECT id, function, site, base, offset, width, reads, writes, given, operation FROM memory_use")}
        found = {}
        for table, in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'words%'").fetchall():
            if table in ("export_run", "change", "earlier_c", "dictionary"):
                continue
            columns = [row[1] for row in db.execute(f"PRAGMA table_info({table})")]
            links = {row[3]: names[row[2]] for row in db.execute(f"PRAGMA foreign_key_list({table})")}
            keep = [n for n, name in enumerate(columns) if name not in ("line", "pointer") and (name != "id" or name in links)]
            found[table] = sorted(repr([links[columns[n]].get(row[n]) if columns[n] in links else row[n] for n in keep])
                                  for row in db.execute(f"SELECT * FROM {table}"))
        found["lines"] = [ghidra_sqlite.record(db, key) for key, in db.execute("SELECT key FROM record ORDER BY position")]
        return found


@pytest.fixture
def saved(tmp_path):
    file = tmp_path / "station.sqlite"
    ghidra_sqlite.save(file, export(tmp_path / "export"))
    return file


def test_temporary_tables_get_memory_too(tmp_path, monkeypatch):
    """SQLite gives them 2 MB, apart from the memory of the file. A table that does not fit was then read again and again."""
    seen, build = [], ghidra_sqlite._build

    def spy(db, *rest):
        seen.append([db.execute(f"PRAGMA {name}.cache_size").fetchone()[0] for name in ("main", "temp")])
        return build(db, *rest)
    monkeypatch.setattr(ghidra_sqlite, "_build", spy)
    ghidra_sqlite.save(tmp_path / "file", export(tmp_path / "export"))
    assert seen == [[-200000, -200000]]


def test_the_json_written_back_is_the_export_byte_for_byte(saved, tmp_path):
    ghidra_sqlite.write_json(saved, tmp_path / "back")
    assert files(tmp_path / "back") == files(tmp_path / "export")


def test_the_order_of_the_derived_parts_does_not_matter(tmp_path):
    folder = export(tmp_path / "export", derived=[{**row, "offset": number} for number in range(6) for row in (ACCESS, POINTER)], size=2)
    manifest = json.loads((folder / "manifest.json").read_bytes())
    manifest["derived"] = [manifest["derived"][number] for number in (3, 0, 4, 1, 5, 2)]
    (folder / "manifest.json").write_bytes(line(manifest))
    ghidra_sqlite.save(tmp_path / "file", folder)
    ghidra_sqlite.write_json(tmp_path / "file", tmp_path / "back")
    assert files(tmp_path / "back") == files(folder)


def test_a_line_that_python_writes_in_another_way_comes_back_as_it_was(tmp_path):
    """Java writes small and large numbers with an E."""
    folder = export(tmp_path / "export")
    manifest = json.loads((folder / "manifest.json").read_bytes())
    for part in manifest["parts"] + manifest["derived"]:
        if part["kind"] in ("global_fields", "global_access"):
            data = (folder / part["path"]).read_bytes()
            changed = data.replace(b"8080", b"1.0E-5").replace(b'"offset":4', b'"offset": 4')
            assert changed != data
            (folder / part["path"]).write_bytes(changed)
            part.update(sha256=hashlib.sha256(changed).hexdigest(), bytes=len(changed))
    (folder / "manifest.json").write_bytes(line(manifest))
    ghidra_sqlite.save(tmp_path / "file", folder)
    ghidra_sqlite.write_json(tmp_path / "file", tmp_path / "back")
    assert files(tmp_path / "back") == files(folder)
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT value FROM field WHERE path = 'net.port'").fetchone() == ("1e-05",)


def test_fields_that_no_table_knows_and_odd_values_are_kept(saved):
    with ghidra_sqlite.opened(saved) as db:
        assert ghidra_sqlite.record(db, "function:00101100")["a_field_of_a_later_version"] == {"depth": [1, 2.5, None, True]}
        assert ghidra_sqlite.record(db, "string:00102200")["length"] == 2 ** 70
        assert ghidra_sqlite.record(db, "string:00102100")["value"] == ODD[0]["value"]
        assert db.execute("SELECT size FROM object WHERE address = 0x102200").fetchone() == (None,)
        assert ghidra_sqlite.record(db, "function:nothing") is None


@pytest.mark.parametrize("sql, expected", [
    ("SELECT c FROM function WHERE name = 'readSensorValue'", [(STATION[0]["decompiled"]["c"],)]),
    ("SELECT caller, site FROM calls WHERE callee = 'readSensorValue'", [("station_report", "00101110")]),
    # printf has no record in this export, but the call and its name are there.
    ("SELECT callee, target FROM calls WHERE caller = 'station_report' ORDER BY site", [("readSensorValue", "linked"), ("printf", "no_record")]),
    ("SELECT f.name FROM constant c JOIN function f ON f.id = c.function WHERE c.value = 8000", [("readSensorValue",)]),
    ("SELECT o.name, f.value, f.size FROM field f JOIN object o ON o.id = f.object WHERE f.path = 'net.port'", [("config", "8080", 2)]),
    ("SELECT f.name, r.type FROM reference r JOIN object o ON o.id = r.object JOIN function f ON f.id = r.function WHERE o.name = 'config'",
     [("station_report", "READ")]),
    ("SELECT function, writes, member FROM member_uses WHERE struct = 'Station' AND given IS NULL", [("station_report", 1, "calibrationOffset")]),
    ("SELECT m.name, m.comment FROM member m JOIN type t ON t.id = m.type WHERE t.path = '/Station'", [("calibrationOffset", "in millivolts")]),
    ("SELECT name, status, stage FROM gap ORDER BY key", [("huge_parser", "timed_out", "decompile")]),
    ("SELECT name, sha256, ghidra FROM program", [("station", "a" * 64, "12.2")]),
    ("SELECT key FROM citation JOIN program USING (snapshot) WHERE key LIKE 'global:%'", [("global:00104010",)]),
])
def test_plain_sql_answers_questions(saved, sql, expected):
    with ghidra_sqlite.opened(saved) as db:
        found = db.execute(sql).fetchall()
    # The function whose C is null stands in gap too. Its name is odd, so it is checked by its place.
    assert [row for row in found if "\\udc00" not in str(row[0])] == expected


def test_a_word_search_finds_the_function_first(saved):
    with ghidra_sqlite.opened(saved) as db:
        assert [row[2] for row in ghidra_sqlite.search(db, "sensor value")] == ["readSensorValue", "station_report"]
        assert ghidra_sqlite.search(db, "n8000")[0][2] == "readSensorValue"


def newer():
    """The export after a refill and a new build: one function filled in, one new before it, one gone, one renamed."""
    filled = function("huge_parser", "00109000", "int huge_parser(int channel)\n{\n  return zebra;\n}")
    renamed = {**STATION[2], "name": "count_errors"}
    added = function("early", "00100f00", "int early(void) { return 7; }")
    kept = [row for row in RECORDS if row not in (LATE, STATION[2], ODD[0], STATION[0])]
    functions = [added, *(row for row in kept if row["kind"] == "function"), renamed, filled]
    return [row for row in kept if row["kind"] != "function"] + functions


def test_an_update_writes_only_what_changed_and_equals_a_new_file(saved, tmp_path):
    with ghidra_sqlite.opened(saved) as db:
        before = dict(db.execute("SELECT key, id FROM record"))
    assert saved.stat().st_mode & 0o777 == 0o600
    saved.chmod(0o640)
    changes = ghidra_sqlite.save(saved, export(tmp_path / "next", newer(), (POINTER,)))
    assert saved.stat().st_mode & 0o777 == 0o640                              # What its owner chose stays.
    # Two functions got another name or C, one is new and one is gone. The string that is gone is not a change by hand.
    assert changes == {"added": 1, "updated": 2, "kept": len(RECORDS) - 4, "removed": 2, "markup": 3, "replaced": 0, "renamed": 0, "unsourced": 0, "failed": 0, "lost": 1}
    ghidra_sqlite.save(tmp_path / "fresh.sqlite", tmp_path / "next")
    assert content(saved) == content(tmp_path / "fresh.sqlite")
    ghidra_sqlite.write_json(saved, tmp_path / "back")
    assert files(tmp_path / "back") == files(tmp_path / "next")
    with ghidra_sqlite.opened(saved) as db:
        after = dict(db.execute("SELECT key, id FROM record"))
        assert all(after[key] == number for key, number in before.items() if key in after)
        assert [row[2] for row in ghidra_sqlite.search(db, "zebra")] == ["huge_parser"]
        assert ghidra_sqlite.search(db, "adc") == []                          # The words of a function that is gone.
        assert db.execute("SELECT count(*) FROM gap WHERE name = 'huge_parser'").fetchone() == (0,)
    assert ghidra_sqlite.save(saved, tmp_path / "next") == {
        "added": 0, "updated": 0, "kept": len(RECORDS) - 1, "removed": 0, "markup": 0, "replaced": 0, "renamed": 0, "unsourced": 0, "failed": 0, "lost": 0}
    with ghidra_sqlite.opened(saved) as db:
        assert db.execute("SELECT count(*) FROM export_run").fetchone() == (2,)   # The same export again is no news.


def test_another_database_attaches_the_file_and_takes_over_only_what_changed(saved, tmp_path):
    """A site keeps something costly for each function, such as a vector, and makes it again only where the C is new."""
    changed = {**STATION[0], "decompiled": {**STATION[0]["decompiled"], "c": "int readSensorValue(int channel) { return 1; }"}}
    noted = {**REPORT, "comments": {**REPORT["comments"], "function": "Another comment."}}
    with sqlite3.connect(tmp_path / "site.sqlite", isolation_level=None) as site:
        site.execute("CREATE TABLE mine (key TEXT PRIMARY KEY, digest BLOB, c TEXT, vector TEXT)")

        def refresh():
            site.execute("ATTACH ? AS export", (str(saved),))
            new = [key for key, in site.execute(
                "SELECT r.key FROM export.record r JOIN export.function f USING (id) LEFT JOIN mine m ON m.key = r.key "
                "WHERE m.digest IS NOT r.digest AND m.c IS NOT f.c ORDER BY r.key")]
            site.execute("DELETE FROM mine WHERE key NOT IN (SELECT key FROM export.record)")
            site.execute("INSERT INTO mine SELECT r.key, r.digest, f.c, 'vector of ' || f.name FROM export.record r JOIN export.function f USING (id) "
                         "WHERE true ON CONFLICT (key) DO UPDATE SET digest = excluded.digest, c = excluded.c")
            count = site.execute("SELECT count(*) FROM mine").fetchone()[0]
            site.execute("DETACH export")
            return new, count

        assert refresh() == (["function:00101000", "function:00101100", "function:00101200"], 5)   # Two have no C.
        records = [changed if row is STATION[0] else noted if row is REPORT else row for row in RECORDS if row is not STATION[2]]
        assert ghidra_sqlite.save(saved, export(tmp_path / "next", records))["updated"] == 2
        assert refresh() == (["function:00101000"], 4)
        assert refresh() == ([], 4)


MADE = {"created": "2026-01-01T00:00:00Z", "tools": {"ghidra": "12.1"}}


def judged(file):
    """The grades in the file, in the words of the check."""
    with ghidra_sqlite.opened(file) as db:
        grades = {key: (grade, json.loads(reasons or "[]"), lost, json.loads(details or "{}")) for key, grade, reasons, lost, details in
                  db.execute("SELECT r.key, t.grade, t.reasons, t.lost, t.details FROM trust t JOIN record r ON r.id = t.function")}
        absent = [json.loads(details) for details, in db.execute("SELECT details FROM not_found ORDER BY address")]
        return grades, absent, db.execute("SELECT verdict, headline, report FROM program").fetchone()


def test_the_file_says_what_the_check_of_the_export_says(tmp_path, capsys):
    file, cut = tmp_path / "x.sqlite", check_sample.record()
    entries = [(0x101000, 240, False), check_sample.WHOLE[1], (0x103000, 80, False)]        # Work is longer, and one was never found.
    folder = check_sample.write(tmp_path / "gaps", [cut, check_sample.HELPER], entries, state=MADE)
    assert ghidra_sqlite.main(["save", str(folder), str(file)]) == 0
    grades, absent, (verdict, headline, report) = judged(file)
    summary, doubtful, missing = export_check.for_search(folder)
    assert (verdict, headline) == (summary["verdict"], summary["headline"]) and verdict == "gaps"
    assert headline in capsys.readouterr().out
    assert grades["function:00102000"] == ("good", [], None, {}) and grades["function:00101000"][0] == "unusable"
    assert grades["function:00101000"][1] == doubtful["function:00101000"]["reasons"]
    assert grades["function:00101000"][3]["missing_bytes"] == doubtful["function:00101000"]["missing_bytes"] == 180
    assert absent == missing and [row["address"] for row in absent] == ["00103000"]
    with ghidra_sqlite.opened(file) as db:
        assert db.execute("SELECT count(*) FROM finding").fetchone()[0] == len(json.loads(report)["findings"])
        assert db.execute("SELECT filled, empty FROM field_fill WHERE kind = 'function' AND field = 'name'").fetchone() is not None
    whole = export_check.check(folder)
    assert json.loads(report) == {key: value for key, value in whole.items() if key != "folder"} and str(tmp_path) not in report
    assert ghidra_sqlite.main(["show", str(file), "work"]) == 0 and "Do not rely on this C alone" in capsys.readouterr().err
    assert ghidra_sqlite.main(["show", str(file), "helper"]) == 0 and capsys.readouterr().err == ""

    # The function table is the same, but the table of the compiler now agrees with it.
    ghidra_sqlite.save(file, check_sample.write(tmp_path / "whole", [cut, check_sample.HELPER], check_sample.WHOLE, state=MADE))
    grades, absent, (verdict, _, _) = judged(file)
    assert {row[0] for row in grades.values()} == {"good"} and absent == [] and verdict == "nothing_found"


def test_an_export_that_the_check_cannot_read_is_never_called_good(tmp_path, monkeypatch):
    folder, file = check_sample.write(tmp_path / "e", [check_sample.record(), check_sample.HELPER], check_sample.WHOLE, state=MADE), tmp_path / "x.sqlite"
    with monkeypatch.context() as patch:
        patch.setattr(export_check.Check, "report", lambda self: 1 / 0)
        ghidra_sqlite.save(file, folder)
    grades, absent, (verdict, headline, _) = judged(file)
    assert (grades, absent, verdict) == ({}, [], "not_checked") and "not checked" in headline
    ghidra_sqlite.save(file, folder)                                          # The next run tries again, also with the same export.
    assert judged(file)[2][0] == "nothing_found"


# --- Uses of a struct, as the code of x86 does them ---

NODE = {"format": FORMAT, "kind": "data_type", "id": "data_type:/node", "name": "node", "status": "complete", "path": "/node", "category": "/",
        "class": "structure", "size": 16, "description": None, "members": [
            {"offset": at, "ordinal": n, "name": name, "type": {"name": "int", "path": "/int", "size": 4}, "size": 4, "comment": None}
            for n, (at, name) in enumerate([(0, "id"), (4, "n"), (8, "flags"), (12, "left")])]}
BOX = {**NODE, "id": "data_type:/box", "name": "box", "path": "/box", "size": 24, "members": [
    {"offset": 8, "ordinal": 0, "name": "inner", "type": {"name": "node", "path": "/node", "size": 16}, "size": 16, "comment": None}]}


def parameter(index, struct="/node"):
    return {"kind": "parameter", "index": index, **({"type": struct, "type_offset": 0} if struct else {})}


def use(site, kind, offset, width=4, base=None, **more):
    return {"instruction": site, "base": base or parameter(0), "offset": offset, "steps": [], "anchor": 0, "loop": False, "certain": True,
            "others": False, "kind": kind, "width": width, **more}


def hand(site, argument, callee=None, offset=0, base=None, given="passed", **constants):
    return {"instruction": site, "base": base or parameter(0), "offset": offset, "steps": [], "anchor": 0, "loop": False, "certain": True,
            "others": False, "use": given, "argument": argument, "callee": callee, "points_to": None,
            "constant_arguments": {name[1:]: value for name, value in constants.items()}}


def coded(name, at, code, accesses=(), addresses=(), callees=(), **more):
    lines = [{"address": f"{at + 4 * n:08x}", "bytes": "90909090", "text": text} for n, text in enumerate(code)]
    return function(name, f"{at:08x}", f"void {name}(void) {{}}", disassembly=lines, body=[{"start": f"{at:08x}", "end": f"{at + 0x3f:08x}"}],
                    memory={"status": "complete", "unknown_bases": 0, "accesses": list(accesses), "addresses": list(addresses)},
                    callees=[{"call_site": site, "target": target, "name": "x", "is_thunk": False, "is_external": False} for site, target in callees],
                    **more)


def pair(site, offset, **more):
    return [use(site, "read", offset, **more), use(site, "write", offset, **more)]


USES = [
    NODE, BOX, text("node is broken", "00103000"),
    {**text("80", "00104000"), "kind": "global", "id": "global:00104000", "name": "g_a", "length": 16,
     "data_type": {"name": "node", "path": "/node", "size": 16}},
    {**text("80", "00104010"), "kind": "global", "id": "global:00104010", "name": "g_b", "length": 16,
     "data_type": {"name": "node", "path": "/node", "size": 16}},
    coded("plus1", 0x1000, ["ADD dword ptr [RDI + 0x4],0x1"], pair("00001000", 4)),
    coded("minus1", 0x1100, ["MOV EAX,dword ptr [RDI + 0x4]", "SUB EAX,0x1", "MOV dword ptr [RDI + 0x4],EAX"],
          [use("00001100", "read", 4), use("00001108", "write", 4)]),
    coded("plus_k", 0x1200, ["ADD dword ptr [RDI + 0x4],ESI"], pair("00001200", 4)),
    # to->n = from->n + 1 adds, but not to what was there.
    coded("from_other", 0x1300, ["MOV EAX,dword ptr [RSI + 0x4]", "ADD EAX,0x1", "MOV dword ptr [RDI + 0x4],EAX"],
          [use("00001300", "read", 4, base=parameter(1)), use("00001308", "write", 4)]),
    coded("clear_n", 0x1400, ["MOV dword ptr [RDI + 0x4],0x0"], [use("00001400", "write", 4, stored_value=0)]),
    coded("clear_one_byte", 0x1500, ["MOV byte ptr [RDI + 0x5],0x0"], [use("00001500", "write", 5, 1, stored_value=0)]),
    coded("clear_all", 0x1600, ["CALL 0x00009000"], (), [hand("00001600", 0, "00009000", c1=0, c2=16)], [("00001600", "00009000")]),
    # The helper writes only through its second argument.
    coded("helper", 0x1700, ["MOV EAX,dword ptr [RDI]", "MOV dword ptr [RSI + 0x4],EAX"],
          [use("00001700", "read", 0, base=parameter(0, None)), use("00001704", "write", 4, base=parameter(1, None))]),
    coded("call_ab", 0x1800, ["CALL 0x00001700"], (), [hand("00001800", 0, "00001700", base=parameter(0)),
                                                       hand("00001800", 1, "00001700", base=parameter(1))], [("00001800", "00001700")]),
    coded("either", 0x1900, ["MOV dword ptr [RAX + 0x4],0x7"], [
        {**use("00001900", "write", at + 4, stored_value=7, base={"kind": "global"}), "certain": False} for at in (0x104000, 0x104010)]),
    coded("in_a_box", 0x1a00, ["ADD dword ptr [RDI + 0xc],-0x1"], pair("00001a00", 12, base=parameter(0, "/box"))),
    # Ghidra does not know the struct in these two.
    coded("untyped", 0x1b00, ["ADD dword ptr [RDI + 0x4],0x1", "MOV EAX,dword ptr [RDI + 0x8]"],
          [*pair("00001b00", 4, base=parameter(0, None)), use("00001b04", "read", 8, base=parameter(0, None))]),
    coded("something_else", 0x1c00, ["ADD dword ptr [RDI + 0x4],0x1", "MOV AX,word ptr [RDI + 0x32]"],
          [*pair("00001c00", 4, base=parameter(0, None)), use("00001c04", "read", 50, 2, base=parameter(0, None))]),
    coded("says", 0x1d00, ["CALL RAX"], (), [hand("00001d00", 1, "00001700", 0x103005, {"kind": "global"})]),
    coded("beyond", 0x1e00, ["MOV EAX,dword ptr [RDI + 0x40]"], [use("00001e00", "read", 64)]),
    function("memset", "00009000", None, is_external=True),
]


@pytest.fixture(scope="module")
def uses(tmp_path_factory):
    folder = tmp_path_factory.mktemp("uses")
    ghidra_sqlite.save(folder / "uses.sqlite", export(folder / "export", USES, ()))
    with ghidra_sqlite.opened(folder / "uses.sqlite") as db:
        yield db


N = "struct = 'node' AND member = 'n' AND given IS NULL"


@pytest.mark.parametrize("sql, expected", [
    # Where is the counter changed, and by how much. NULL is a number that the code does not say.
    (f"SELECT function, path, delta FROM member_uses WHERE {N} AND operation = 'add' ORDER BY function",
     [("in_a_box", "n", -1), ("in_a_box", "inner.n", -1), ("minus1", "n", -1), ("plus1", "n", 1), ("plus_k", "n", None)][1:]),
    (f"SELECT DISTINCT function FROM member_uses WHERE {N} AND writes ORDER BY function",
     [(name,) for name in ("clear_all", "clear_n", "clear_one_byte", "either", "from_other", "in_a_box", "minus1", "plus1", "plus_k")]),
    (f"SELECT function FROM member_uses WHERE {N} AND operation = 'clear' AND whole ORDER BY function", [("clear_all",), ("clear_n",)]),
    (f"SELECT function FROM member_uses WHERE {N} AND operation = 'clear' AND NOT whole", [("clear_one_byte",)]),
    # One write that goes to one of two variables.
    (f"SELECT function, object, certain FROM member_uses WHERE {N} AND function = 'either' ORDER BY object", [("either", "g_a", 0), ("either", "g_b", 0)]),
    ("SELECT function, argument, used_in, reads, writes, member FROM member_uses_through WHERE struct = 'node' ORDER BY argument",
     [("call_ab", 0, "helper", 1, 0, "id"), ("call_ab", 1, "helper", 0, 1, "n")]),
    ("SELECT function, sure, places FROM member_answers WHERE struct = 'node' AND member = 'n' AND operation = 'add' AND sure <> 'typed' "
     "ORDER BY function", [("something_else", "offset", 2), ("untyped", "fits", 2)]),
    ("SELECT function, struct, offset FROM unplaced_uses", [("beyond", "node", 64)]),
    ("SELECT message, function, handed_to, argument FROM messages", [("is broken", "says", "helper", 1)]),
    ("SELECT caller, target, address FROM calls WHERE target = 'unknown'", [("says", "unknown", None)]),
    ("SELECT operations FROM program", [("collected",)]),
    ("SELECT DISTINCT f.name FROM function_range r JOIN function f ON f.id = r.function WHERE r.first <= 0x1704 AND r.last >= 0x1704", [("helper",)]),
])
def test_the_questions_about_a_struct_have_the_right_answers(uses, sql, expected):
    assert uses.execute(sql).fetchall() == expected


def test_additions_are_only_claimed_for_a_processor_whose_code_is_understood(tmp_path):
    folder = export(tmp_path / "export", USES, ())
    manifest = json.loads((folder / "manifest.json").read_bytes())
    manifest["program"]["language"] = "ARM:LE:32:v8"
    (folder / "manifest.json").write_bytes(line(manifest))
    ghidra_sqlite.save(tmp_path / "file", folder)
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT operations FROM program").fetchone() == ("not_collected",)
        assert db.execute("SELECT count(*) FROM memory_use WHERE operation = 'add'").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM memory_use WHERE operation = 'clear'").fetchone() == (3,)


@pytest.mark.parametrize("code, width, expected", [
    (["ADD dword ptr [RDI],0x5"], 4, (0, 5)), (["INC qword ptr [RDI]"], 8, (0, 1)), (["ADD dword ptr [RDI],0xffffffff"], 4, (0, -1)),
    (["ADD byte ptr [RDI],0xff"], 1, (0, -1)), (["SUB word ptr [RDI],-0x80"], 2, (0, 128)),
    (["ADD.LOCK dword ptr [RDI],0x1"], 4, (0, 1)), (["SUB dword ptr [RDI],EAX"], 4, (0, None)),
    (["MOV EAX,dword ptr [RDI]", "LEA EDX,[RAX + 0x1]", "MOV dword ptr [RDI],EDX"], 4, (0, 1)),
    (["MOV EAX,dword ptr [RDI]", "LEA EDX,[RAX + -0x2]", "MOV dword ptr [RDI],EDX"], 4, (0, -2)),
    (["MOV R8D,dword ptr [RDI]", "ADD R8,0x3", "MOV dword ptr [RDI],R8D"], 4, (0, 3)),
    (["MOVZX EAX,byte ptr [RDI]", "SUB EAX,0x1", "MOV byte ptr [RDI],AL"], 1, (0, -1)),
    (["MOV EAX,ESI", "ADD EAX,dword ptr [RDI]", "MOV dword ptr [RDI],EAX"], 4, (1, None)),
    (["MOV EAX,dword ptr [RDI]", "MOV dword ptr [RSI],EAX"], 4, None),                          # Only a copy.
    (["MOV EAX,dword ptr [RDI]", "ADD EAX,0x1", "CALL 0x00001000", "MOV dword ptr [RDI],EAX"], 4, None),
    (["MOV EAX,dword ptr [RDI]", "IMUL EAX,0x3", "MOV dword ptr [RDI],EAX"], 4, None),
    # These change EAX or EDX without a word about it.
    (["MOV EAX,dword ptr [RDI]", "ADD EAX,0x1", "XOR EDX,EDX", "DIV ECX", "MOV dword ptr [RDI],EAX"], 4, None),
    (["MOV EAX,dword ptr [RDI]", "ADD EAX,0x1", "IMUL ECX", "MOV dword ptr [RDI],EAX"], 4, None),
    (["MOV EDX,dword ptr [RDI]", "ADD EDX,0x1", "CDQ", "MOV dword ptr [RDI],EDX"], 4, None),
    (["MOV EAX,dword ptr [RDI]", "ADD EAX,0x1", "XCHG ECX,EAX", "MOV dword ptr [RDI],EAX"], 4, None),
    # These only read the register, or change others.
    *((["MOV ECX,dword ptr [RBX]", "ADD ECX,0x1", between, "MOV dword ptr [RBX],ECX"], 4, (0, 1)) for between in (
        "IDIV ECX", "MUL ECX", "MOVSD ES:EDI,ESI", "STOSD ES:EDI", "LODSD ESI")),
    (["MOV ECX,dword ptr [RBX]", "ADD ECX,0x1", "MOVSQ.REP RDI,RSI", "MOV dword ptr [RBX],ECX"], 4, None),
    (["MOV ESI,dword ptr [RDI]", "ADD ESI,0x1", "DIV ECX", "MOV dword ptr [RDI],ESI"], 4, (0, 1)),
    (["MOV EAX,0x1", "SUB EAX,dword ptr [RDI]", "MOV dword ptr [RDI],EAX"], 4, None), (["MOV dword ptr [RDI],0x7"], 4, None)])
def test_an_addition_is_told_from_other_writes(code, width, expected):
    assert ghidra_sqlite._addition(list(enumerate(code)), len(code) - 1, width) == expected


def held(global_, rows=(), pointers=(), references=(), end=16):
    """The record on what a global holds, as the exporter writes it."""
    at = global_["address"]
    return {"format": FORMAT, "kind": "global_fields", "id": f"global_fields:{at}+0-{end}", "global": global_["id"], "name": global_["name"],
            "status": "complete", "address": at, "range": {"start": 0, "end": end}, "typed": bool(rows), "bytes_hex": None,
            "rows": list(rows), "pointers": list(pointers), "references": list(references)}


def variable(name, at, kind, length):
    return {**text("80", at), "kind": "global", "id": f"global:{at}", "name": name, "length": length, "data_type": kind and {
        "name": kind[1:], "path": kind, "size": length}}


NODE_T = {**{name: cell for name, cell in NODE.items() if name != "members"}, "id": "data_type:/node_t", "name": "node_t", "path": "/node_t", "class": "typedef",
          "base_type": {"name": "node", "path": "/node", "size": 16}}
ROOM = {**NODE, "id": "data_type:/room", "name": "room", "path": "/room", "size": 56, "members": [
    {"offset": 8, "ordinal": 0, "name": "nodes", "type": {"name": "node_t[3]", "path": "/node_t[3]", "size": 48}, "size": 48, "comment": None}]}
TABLE, BLOB, OTHER = variable("table", "00104000", "/node[4]", 64), variable("blob", "00105000", None, 16), variable("other", "00103f70", None, 0x90)
ALIAS = variable("alias", "00106000", "/node_t", 16)
SITE = {"from": "00002000", "function": "00002000", "function_name": "h"}
HARD = [
    NODE, NODE_T, ROOM, TABLE, BLOB, OTHER, ALIAS, held(ALIAS, references=[
        {**SITE, "offset": 0, "type": "READ"}, {**SITE, "from": "00002008", "offset": 4, "type": "WRITE"}]),
    held(BLOB, pointers=[{"address": "00002000", "function": "h", "offset": 8}, {"address": "00001000", "offset": 0, "block": ".text"}]),
    held(TABLE, rows=[{"key": "k", "offset": 0, "length": 8, "bit_offset": None, "bit_size": None, "views": [
        {"path": "[0].call", "type": "/pointer", "type_class": "ptr", "value": {"address": "00002001", "function_address": "00002000"}}]}]),
    coded("h", 0x2000, ["TEST AL,0x80", "NOP", "MOV dword ptr [0x00106004],0x1"], [use("00002008", "write", 0x106004, base={"kind": "global"})],
          constants=[{"hex": "0x80", "signed": -128, "count": 1}, {"hex": "0xff", "signed": -1, "count": 2}, {"hex": "0xffffffff", "signed": -1, "count": 5}],
          data_references=[{"from": "00002008", "to": "00106004", "type": "WRITE", "symbol": None}]),
    # The struct starts 8 bytes after the pointer.
    coded("middle", 0x2100, ["MOV dword ptr [RDI + 0xc],0x1"], [use("00002100", "write", 12, base={**parameter(0), "type_offset": 8})]),
    coded("to_middle", 0x2140, ["CALL 0x00002100"], (), [hand("00002140", 0, "00002100")], [("00002140", "00002100")]),
    # table[i - 1].n: the sum lies in the variable before.
    coded("indexed", 0x2200, ["MOV dword ptr [RAX + 0x103ff4],0x1"], [
        use("00002200", "write", 0x103ff4, base={"kind": "global"}, steps=[16], anchor=0x104000)]),
    coded("one_to_other", 0x2300, ["MOV EAX,dword ptr [RDI + RCX*0x1 + 0x4]", "ADD EAX,0x1", "MOV dword ptr [RDI + RDX*0x1 + 0x4],EAX"],
          [use("00002300", "read", 4, steps=[16]), use("00002308", "write", 4, steps=[16])]),
    coded("same_element", 0x2400, ["MOV EAX,dword ptr [RDI + RCX*0x1 + 0x4]", "ADD EAX,0x1", "MOV dword ptr [RDI + RCX*0x1 + 0x4],EAX"],
          [use("00002400", "read", 4, steps=[16]), use("00002408", "write", 4, steps=[16])]),
    coded("moved_on", 0x2500, ["MOV EAX,dword ptr [RDI + RCX*0x1 + 0x4]", "ADD EAX,0x1", "ADD RCX,0x10", "MOV dword ptr [RDI + RCX*0x1 + 0x4],EAX"],
          [use("00002500", "read", 4, steps=[16]), use("0000250c", "write", 4, steps=[16])]),
    coded("two_unknown", 0x2600, ["MOV EAX,dword ptr [RSI + 0x4]", "ADD EAX,0x1", "MOV dword ptr [RDI + 0x4],EAX"],
          [use(site, kind, 4, base={"kind": "computed", "type": "/node", "type_offset": 0}) for site, kind in (("00002600", "read"), ("00002608", "write"))]),
    coded("unknown_loads", 0x2700, ["MOV EAX,dword ptr [RSI + 0x4]"], [use("00002700", "read", 4, base={"kind": "loaded"})]),
    # room.nodes[2].n and p[3].n with a fixed index
    # What the export says of pointers: this one is `alias`, that one can be, and the third one is in `alias`.
    coded("sure", 0x2900, ["MOV dword ptr [RDI + 0x4],0x1"], [use("00002900", "write", 4)]),
    coded("maybe", 0x2a00, ["MOV dword ptr [RDI + 0x4],0x1"], [use("00002a00", "write", 4)]),
    coded("behind", 0x2b00, ["MOV dword ptr [RAX + 0x4],0x1"], [use("00002b00", "write", 4, base={"kind": "loaded", "from": {"base": {"kind": "global"}, "offset": 0x106000}})]),
    # Through the thunk of a function, as a shared library calls its own ones.
    function("middle", "00002c00", None, body=[], thunk_final_target={"address": "00002100", "is_external": False, "name": "middle"}),
    coded("by_thunk", 0x2d00, ["CALL 0x00002c00"], (), [hand("00002d00", 0, "00002c00")], [("00002d00", "00002c00")]),
    coded("takes", 0x2e00, ["LEA RAX,[0x2000]", "MOV EAX,dword ptr [0x103f80]"], data_references=[
        {"from": "00002e00", "to": "00002000", "type": "DATA", "symbol": "h"}, {"from": "00002e04", "to": "00103f80", "type": "READ", "symbol": None}]),
    coded("third", 0x2800, ["MOV dword ptr [RDI + 0x2c],0x1"], [use("00002800", "write", 8 + 2 * 16 + 4, base=parameter(0, "/room"))]),
]


@pytest.fixture(scope="module")
def hard(tmp_path_factory):
    folder = tmp_path_factory.mktemp("hard")
    ghidra_sqlite.save(folder / "hard.sqlite", export(folder / "export", HARD, [
        {"kind": "global_access", "function": "function:00002900", "global": ALIAS["id"], "instructions": ["00002900"], "method": "alias", "possible": False, "access_kind": "write"},
        # It stores the address of `alias` at that place.
        {"kind": "global_access", "function": "function:00002800", "global": ALIAS["id"], "instructions": ["00002800"], "method": "direct", "possible": False,
         "access_kind": "addr"},
        {"kind": "global_access", "function": "function:00002100", "global": ALIAS["id"], "instructions": ["00002100"], "method": "direct", "possible": False,
         "access_kind": "read"},
        {"kind": "global_access", "function": "function:00002a00", "global": ALIAS["id"], "instructions": ["00002a00"], "method": "alias", "possible": True, "access_kind": "write"},
        {"kind": "pointer_access", "function": "function:00002b00", "instructions": ["00002b00"], "possible": True, "access_kind": "write", "way": [],
         "pointer": {"global": ALIAS["id"], "path": "next"}},
        {"kind": "pointer_access", "function": "function:00002b00", "instructions": ["00002b00"], "possible": True, "access_kind": "rmw",
         "way": [{"offset": 8, "steps": []}], "pointer": {"global": ALIAS["id"], "path": "next"}}]))
    with ghidra_sqlite.opened(folder / "hard.sqlite") as db:
        yield db


@pytest.mark.parametrize("sql, expected", [
    (f"SELECT DISTINCT function, member FROM member_uses WHERE {N} AND writes ORDER BY function", [(name, "n") for name in (
        "h", "indexed", "maybe", "middle", "moved_on", "one_to_other", "same_element", "sure", "third", "two_unknown")]),
    (f"SELECT function, delta FROM member_uses WHERE {N} AND operation = 'add'", [("same_element", 1)]),
    ("SELECT function, object FROM member_uses WHERE object IS NOT NULL ORDER BY 1", [("h", "alias"), ("indexed", "table")]),
    # The caller hands on the start of its struct, and the helper writes 12 bytes after that.
    ("SELECT function, member, used_in FROM member_uses_through", [("to_middle", "left", "middle"), ("by_thunk", "left", "middle")]),
    ("SELECT object, function, writes, certain FROM pointer_uses ORDER BY function", [("alias", "maybe", 1, 0), ("alias", "sure", 1, 1)]),
    ("SELECT object, path, function, writes FROM behind_uses", [
        ("alias", "next", "behind", 1), ("alias", "next->+0x8", "behind", 1)]),
    ("SELECT * FROM unplaced_uses", []),
    ("SELECT DISTINCT path FROM member_uses WHERE function = 'third' AND struct = 'node'", [("nodes[].n",)]),
    ("SELECT sure, places FROM member_answers WHERE function = 'unknown_loads' AND member = 'n' AND struct = 'node'", [("offset", 1)]),
    ("SELECT held_by, path FROM held_functions WHERE function = 'h' ORDER BY 1", [
        ("blob", "+0x8"), ("table", "[0].call"), ("takes", "code at 00002e00")]),
    ("SELECT o.name, r.type, r.offset, r.target FROM reference r JOIN object o ON o.id = r.object ORDER BY 3", [
        ("alias", "WRITE", 4, "linked"), ("other", "READ", 16, "linked")]),
    ("SELECT count(*) FROM reference WHERE target <> 'linked'", [(0,)]),
    ("SELECT value, unsigned, count FROM constant ORDER BY unsigned", [(-128, 128, 1), (-1, 255, 2), (-1, 0xffffffff, 5)]),
])
def test_pointers_and_variables_that_are_easy_to_get_wrong(hard, sql, expected):
    assert hard.execute(sql).fetchall() == expected


def test_an_export_of_only_the_functions_keeps_what_it_can_and_says_what_is_missing(tmp_path):
    folder = export(tmp_path / "export", [{**row, "data_references": [{"from": "00001000", "to": "00104000", "type": "DATA", "symbol": None}]}
                                          if row["name"] == "plus1" else row for row in USES if row["kind"] == "function"], ())
    ghidra_sqlite.save(tmp_path / "file", folder)
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT kind FROM exported").fetchall() == [("function",)]
        assert db.execute("SELECT target, printf('%08x', address) FROM reference").fetchall() == [("not_exported", "00104000")]
        assert db.execute("SELECT count(*) FROM memory_use WHERE address = 0x104004").fetchone() == (1,)
        assert ghidra_sqlite.record(db, "function:00001000")["disassembly"][0]["bytes"] == "90909090"
    ghidra_sqlite.write_json(tmp_path / "file", tmp_path / "back")
    assert files(tmp_path / "back") == files(folder)


def test_addresses_of_a_kernel_and_of_other_spaces_do_not_mix(tmp_path):
    names = {"ffffffff81000000": "in_kernel", "ov::00001000": "in_overlay", "00001000": "in_memory"}
    ghidra_sqlite.save(tmp_path / "file", export(tmp_path / "export", [
        *({**function(name, "00001000", "x", body=[]), "id": f"function:{address}", "address": address, "entry": address}
          for address, name in names.items()),
        coded("caller", 0x2000, ["NOP"], callees=[("00002000", address) for address in names])], ()))
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT callee, target FROM calls ORDER BY callee").fetchall() == [
            ("in_kernel", "linked"), ("in_memory", "linked"), ("in_overlay", "linked")]
        assert db.execute("SELECT printf('%08x', address) FROM function WHERE address = 0xffffffff81000000").fetchone() == ("ffffffff81000000",)


# --- History ---

@pytest.mark.parametrize("digest", [None, "a" * 64])
def test_two_programs_of_a_project_do_not_replace_each_other(tmp_path, capsys, digest):
    def step(name, *options, project="work", path=None):
        manifest = json.loads((export(tmp_path / name) / "manifest.json").read_bytes())
        manifest["project"] = path and {"name": project, "program_path": path, "sha256": "b" * 64}
        manifest["program"]["sha256"] = digest
        manifest["created"] = f"2026-01-01T00:00:0{sum(item.is_dir() for item in tmp_path.iterdir())}Z"
        (tmp_path / name / "manifest.json").write_bytes(line(manifest))
        return ghidra_sqlite.main(["save", str(tmp_path / name), str(tmp_path / "file"), *options]), capsys.readouterr().err

    assert step("1", path="/a")[0] == step("2", path="/a")[0] == 0
    if digest:
        assert step("3")[0] == 0        # The plain binary. It does not make the file forget the path.
    code, said = step("4", path="/b")
    assert code == 1 and "the program at /a of a Ghidra project" in said and "the one at /b" in said and "--moved" in said
    assert step("5", "--moved", path="/b")[0] == step("6", path="/b")[0] == 0 != step("7", path="/a")[0]
    # Without a digest, only the name of the project says which program it is.
    assert step("8", project="other", path="/b")[0] == (digest is None)


def test_a_signature_of_a_person_is_named_when_the_name_changes_too(tmp_path, capsys):
    before = {**STATION[0], "name": "FUN_00101000", "name_source": "DEFAULT", "signature_source": "USER_DEFINED"}
    for n, function in enumerate((before, {**before, "name": "probe", "name_source": "AI", "signature_source": "AI"})):
        assert ghidra_sqlite.main(["save", str(export(tmp_path / str(n), [function], ())), str(tmp_path / "file")]) == 0
    capsys.readouterr()
    assert ghidra_sqlite.main(["changes", str(tmp_path / "file")]) == 0
    assert capsys.readouterr().out.rstrip().endswith("FUN_00101000 -> probe  USER_DEFINED -> AI  REPLACES A PERSON")


def test_an_older_export_does_not_make_a_name_look_like_one_of_a_person(tmp_path, capsys):
    before = {**STATION[0], "name": "readings", "signature_source": "USER_DEFINED"}
    for n, function in enumerate((before, {**before, "name": "sample"}, {**before, "name": "probe", "name_source": "AI"})):
        assert ghidra_sqlite.main(["save", str(export(tmp_path / str(n), [function], ())), str(tmp_path / "file")]) == 0
    capsys.readouterr()
    assert ghidra_sqlite.main(["changes", str(tmp_path / "file")]) == 0
    told = capsys.readouterr().out.splitlines()
    assert [row[row.index("  function:"):].split("  ", 2)[2] for row in told] == [
        "readings -> sample  unknown", "sample -> probe  unknown -> AI"]


def test_the_history_knows_who_named_a_function(tmp_path, capsys):
    def step(n, **fields):
        assert ghidra_sqlite.main(["save", str(export(tmp_path / str(n), [{**STATION[0], **fields}, STATION[1]], ())), str(tmp_path / "file")]) == 0
        return capsys.readouterr().out

    step(1, name="readings")
    # The first export with this field says nothing new about the name.
    assert "0 of these have a new name" in step(2, name="readings", name_source="USER_DEFINED")
    said = step(3, name="probe", name_source="AI")
    assert "1 replace or drop what a person had set" in said and "have another one now: 1." in said and "does not say who" not in said
    assert "replace or drop" not in step(4, name="probe", name_source="AI", signature_source="AI")
    assert "1 replace" not in step(5, name="probe") and "the older export does not say who" in step(6, name="other")
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT run, old_name, new_name, old_source, new_source, replaces_a_person FROM changes ORDER BY run").fetchall() == [
            (3, "readings", "probe", "USER_DEFINED", "AI", 1), (4, "probe", "probe", None, "AI", 0),
            (5, "probe", "probe", "AI", None, 0), (6, "probe", "other", None, None, 0)]
        assert db.execute("SELECT name_source FROM function WHERE name = 'other'").fetchall() == [(None,)]


def test_old_values_stay_and_the_owner_hears_what_changed(tmp_path, capsys):
    def step(name, records, *options):
        assert ghidra_sqlite.main(["save", str(export(tmp_path / name, records, ())), str(tmp_path / "file"), *options]) == 0
        return capsys.readouterr().out

    person, second = {**STATION[0], "signature_source": "USER_DEFINED"}, STATION[1]
    assert "old values" not in step("first", [person, second])                # Nothing to say about the first export.
    agent = {**person, "name": "read_probe", "signature_source": "AI"}
    follows = {**second, "decompiled": {**second["decompiled"], "c": "void station_report(void) { read_probe(3); }"}}
    said = step("second", [agent, follows], "--label", "agent pass 1")
    assert "1 of these have a new name" in said and "1 only follow" in said and "1 replace or drop what a person had set" in said
    assert "Copy the Ghidra project before" in said
    worse = {**agent, "name": "wrong", "decompiled": {"c": None, "signature": None, "error": "timeout"}}
    assert "1 had C before and have none now" in step("third", [worse, follows], "--label", "agent pass 2")

    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT label, old_name, new_name, old_source, new_source, replaces_a_person FROM changes ORDER BY run").fetchall() == [
            ("agent pass 1", "readSensorValue", "read_probe", "USER_DEFINED", "AI", 1), ("agent pass 2", "read_probe", "wrong", None, None, 0)]
        found = list(ghidra_sqlite.history(db, "wrong"))
        assert [(row["label"], row["old"]["name"]) for row in found] == [("agent pass 2", "read_probe"), ("agent pass 1", "readSensorValue")]
        assert found[0]["old"]["decompiled"]["c"] == person["decompiled"]["c"] and found[1]["old"]["signature_source"] == "USER_DEFINED"
        assert list(ghidra_sqlite.history(db, "readSensorValue")) == found      # The old name finds it too.
        # The whole old record can be made again, byte for byte.
        old = zlib.decompress(db.execute("SELECT old FROM change WHERE new_name = 'read_probe'").fetchone()[0])
        assert old == line(person)
    assert ghidra_sqlite.main(["changes", str(tmp_path / "file")]) == 0
    listed = capsys.readouterr().out.splitlines()
    assert len(listed) == 2 and listed[0].endswith("USER_DEFINED -> AI  REPLACES A PERSON") and "read_probe -> wrong" in listed[1]
    ghidra_sqlite.write_json(tmp_path / "file", tmp_path / "back")              # The history is not a part of the JSON.
    assert files(tmp_path / "back") == files(tmp_path / "third")


def test_a_file_from_somebody_else_cannot_write_outside_the_new_folder(saved, tmp_path):
    with sqlite3.connect(saved) as db:
        db.execute("UPDATE program SET manifest = replace(manifest, 'records/', 'records/../../')")
    with pytest.raises(ghidra_sqlite.Problem, match="outside"):
        ghidra_sqlite.write_json(saved, tmp_path / "back")
    assert not list(tmp_path.glob("*.jsonl"))


def server(folder, revision, *, digest=None):
    manifest = json.loads((folder / "manifest.json").read_bytes())
    manifest["source"] = {"server": "lab", "repository": "Weather", "program_path": "/station", "revision": revision}
    manifest["program"]["sha256"] = digest
    (folder / "manifest.json").write_bytes(line(manifest))
    return folder


def test_two_revisions_of_a_server_without_a_digest_are_told_apart(tmp_path):
    file, cited = tmp_path / "file", []
    for revision in (3, 4):
        ghidra_sqlite.save(file, server(export(tmp_path / str(revision)), revision))
        with ghidra_sqlite.opened(file) as db:
            assert db.execute("SELECT sha256, repository, revision FROM program").fetchone() == (None, "Weather", revision)
            cited.append(db.execute("SELECT snapshot, key, rules FROM citation WHERE key = 'function:00101000'").fetchone())
    assert cited[0][0] != cited[1][0] and cited[0][1:] == cited[1][1:]
    with pytest.raises(ghidra_sqlite.Problem, match="is older"):
        ghidra_sqlite.save(file, tmp_path / "3")


def test_another_build_at_the_same_place_on_a_server_is_refused(tmp_path):
    ghidra_sqlite.save(tmp_path / "file", server(export(tmp_path / "1"), 1, digest="a" * 64))
    with pytest.raises(ghidra_sqlite.Problem, match="another build"):
        ghidra_sqlite.save(tmp_path / "file", server(export(tmp_path / "2"), 2, digest="b" * 64))
    ghidra_sqlite.save(tmp_path / "file", server(tmp_path / "2", 2))            # Not known is not another one.


def test_a_function_that_only_failed_is_no_lost_work_of_a_person(tmp_path, capsys):
    file = tmp_path / "file"
    person = {**STATION[0], "signature_source": "USER_DEFINED"}
    failed = {key: person[key] for key in ("format", "kind", "id", "name", "address", "entry")} | {
        "status": "timed_out", "stage": "decompile", "error": {"type": "Timeout", "message": "60 s"}}
    for n, first in enumerate((person, failed, {**person, "name": "x", "signature_source": "AI"})):
        assert ghidra_sqlite.main(["save", str(export(tmp_path / str(n), [first, STATION[1]], ())), str(file)]) == 0
        said = capsys.readouterr().out
        assert ("replace or drop what a person" in said) == (n == 2)            # The failed export in between does not hide it.
        assert ("1 were whole before and failed" in said) == (n == 1)
    with ghidra_sqlite.opened(file) as db:
        assert db.execute("SELECT run, old_name, new_name, replaces_a_person FROM changes").fetchall() == [(3, "readSensorValue", "x", 1)]


def test_what_a_person_set_in_a_variable_or_a_record_that_is_gone_counts(tmp_path, capsys):
    def local(name, source):
        return {"name": name, "type": {"name": "int", "path": "/int", "size": 4}, "storage": "Stack[-0x10]:4", "stack_offset": -16, "comment": None, "source": source}

    def step(n, *records):
        assert ghidra_sqlite.main(["save", str(export(tmp_path / str(n), [*records, STATION[1]], ())), str(tmp_path / "file")]) == 0
        return capsys.readouterr().out

    first = {**STATION[0], "name": "read_probe"}
    step(1, {**first, "locals": [local("sum", "USER_DEFINED"), {**local("x", "DEFAULT"), "storage": "EAX:4"}]})
    said = step(2, {**first, "locals": [local("junk", "AI")]})
    assert "1 of these have a new name" in said and "1 replace or drop what a person" in said and "real name" not in said
    assert "0 of these have" in step(3, {**first, "locals": [local("junk", "AI"), {**local("y", "ANALYSIS"), "storage": "EAX:4"}]})
    assert "have another one now: 1." in step(4, {**first, "name": "other", "signature_source": "USER_DEFINED"})
    assert "1 replace or drop what a person" in step(5)                       # The function is gone, with the signature of a person.
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT run, what, replaces_a_person FROM changes ORDER BY run").fetchall() == [
            (2, "changed", 1), (4, "changed", 0), (5, "removed", 1)]


def test_variables_of_one_register_and_new_sizes_are_told_apart(tmp_path, capsys):
    def one(name, source, first, storage="EAX:4", kind="int"):
        return {"name": name, "type": {"name": kind, "path": f"/{kind}", "size": 4}, "storage": storage, "comment": None, "source": source, "first_use_offset": first}

    def step(n, *records):
        assert ghidra_sqlite.main(["save", str(export(tmp_path / str(n), [*records, STATION[1]], ())), str(tmp_path / "file")]) == 0
        return capsys.readouterr().out

    person = {**STATION[0], "name": "FUN_ov1__00101000", "signature_source": "USER_DEFINED", "parameters": [one("a", "USER_DEFINED", 0, "EDI:4")]}
    data = {**text("x", "00104000"), "kind": "global", "id": "global:00104000", "name": "g_mode", "symbol_source": "USER_DEFINED"}
    step(1, person, data)
    # A person gives their own parameter another type.
    said = step(2, {**person, "parameters": [one("a", "USER_DEFINED", 0, "RDI:8", "long")]}, data)
    assert "1 of these have a new name" in said and "replace or drop" not in said
    step(3, {**person, "locals": [one("i", "USER_DEFINED", 0), one("j", "USER_DEFINED", 9)]}, data)
    said = step(4, {**person, "name": "read_probe", "locals": [one("bad", "AI", 0), one("j", "USER_DEFINED", 9)]}, data)
    assert "1 replace or drop" in said and "real name" not in said            # It had only the name that Ghidra gives.
    step(5, {key: person[key] for key in ("format", "kind", "id", "name", "address", "entry")} | {"status": "timed_out"}, data)
    assert "2 replace or drop" in step(6, variable("other", "00105000", None, 4))                                     # The function had failed before it went, and the global went too.


@pytest.mark.parametrize("status, expected", [("complete", (1, 0, 1)), ("error", (1, 1, 1))])
def test_a_text_that_becomes_a_global_is_lost_only_if_that_failed(tmp_path, status, expected):
    named = {**text("80", "00104000"), "name": "g_table", "symbol_source": "USER_DEFINED"}
    others = [text("x", "00105000"), variable("other", "00106000", None, 4)]
    ghidra_sqlite.save(tmp_path / "file", export(tmp_path / "1", [named, *others], ()))
    changes = ghidra_sqlite.save(tmp_path / "file", export(tmp_path / "2", [*others, {**named, "kind": "global", "id": "global:00104000", "status": status}], ()))
    assert (changes["markup"], changes["replaced"], changes["removed"]) == expected
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT key, old_name, new_name, replaces_a_person FROM changes").fetchall() == [
            ("string:00104000", "g_table", "g_table" if status == "complete" else None, expected[1])]


def test_an_array_without_a_length_is_not_the_next_struct(tmp_path):
    tail = {**NODE_T, "id": "data_type:/tail_t", "name": "tail_t", "path": "/tail_t", "size": 0, "base_type": {"name": "int[0]", "path": "/int[0]", "size": 0}}
    # Only without such an array at the end, 16 bytes further is the next struct.
    for name, (at, last, kind, n) in enumerate(((16, 4, "/int[0]", 0), (13, 1, "/int[0]", 0), (8, 4, "/int[0]", 1), (13, 1, "/empty", 1), (16, 4, "/tail_t", 0))):
        node = {**NODE, "members": [*NODE["members"][:3], {**NODE["members"][3], "size": last}, {**NODE["members"][0], "ordinal": 4, "name": "open", "offset": at, "size": 0,
                                                           "type": {"name": kind[1:], "path": kind, "size": 0}}]}
        ghidra_sqlite.save(tmp_path / str(name), export(tmp_path / f"x{name}", [node, tail, coded("fill", 0x1000, ["NOP"], [use("00001000", "write", 20, steps=[16])])], ()))
        with ghidra_sqlite.opened(tmp_path / str(name)) as db:
            assert [row[0] for row in db.execute("SELECT member FROM member_uses")] == ["n"] * n


@pytest.mark.parametrize("between, same", [("NOP", True), ("CDQE", False), ("IMUL ECX", False), ("CMPXCHG.LOCK dword ptr [RCX],EDX", False),
                                           ("ADD EAX,0x4", False), ("CMP EAX,0x4", True), ("MOV dword ptr [RAX],ECX", True), ("LODSD ESI", False)])
def test_the_same_text_is_the_same_place_only_with_the_same_registers(between, same):
    code = ["MOV ESI,dword ptr [RDI + RAX*0x4]", between, "MOV dword ptr [RDI + RAX*0x4],ESI"]
    assert ghidra_sqlite._same_text(list(enumerate(code)), 0, 2) is same


def test_unnamed_members_of_a_union_stay_apart(tmp_path):
    union = {**NODE, "class": "union", "size": 8, "members": [{**NODE["members"][0], "ordinal": n, "name": None, "offset": 0, "size": size}
                                                              for n, size in enumerate((4, 8))]}
    ghidra_sqlite.save(tmp_path / "file", export(tmp_path / "export", [union], ()))
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT size FROM layout ORDER BY 1").fetchall() == [(4,), (8,)]


@pytest.mark.parametrize("kind, value, offset", [
    ("string-utf8", "é is broken", 6), ("string", "\ufffd is broken", 5), ("unicode", "it is broken", 12), ("unicode32", "it is broken", 24)])
def test_a_text_is_cut_by_its_bytes(tmp_path, kind, value, offset):
    wide = {**text(value, "00103000"), "data_type": {"name": kind, "path": f"/{kind}", "size": -1}, "length": 60}
    ghidra_sqlite.save(tmp_path / "file", export(tmp_path / "export", [wide, coded("says", 0x1000, ["NOP"], (), [
        hand("00001000", 1, None, 0x103000 + offset, {"kind": "global"})])], ()))
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT message FROM messages").fetchall() == [("broken",)]


def test_a_pointer_into_a_letter_spoils_no_other_answer(tmp_path):
    ghidra_sqlite.save(tmp_path / "file", export(tmp_path / "export", [
        {**text("é", "00103000"), "length": 3, "data_type": {"name": "string-utf8", "path": "/string-utf8", "size": -1}},
        coded("says", 0x1000, ["NOP"], (), [hand("00001000", 1, None, at, {"kind": "global"}) for at in (0x103000, 0x103001)])], ()))
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        assert db.execute("SELECT message FROM messages ORDER BY 1").fetchall() == [(None,), ("é",)]


def test_a_link_to_the_file_stays_a_link(tmp_path):
    (tmp_path / "data").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "data/real")
    for n in (1, 2):
        ghidra_sqlite.save(tmp_path / "link", export(tmp_path / str(n), STATION[n:], ()))
        assert (tmp_path / "link").is_symlink()
    with ghidra_sqlite.opened(tmp_path / "data/real") as db:
        assert db.execute("SELECT count(*) FROM export_run").fetchone() == (2,)


def test_the_old_values_of_a_record_that_is_gone_are_found_by_its_address(tmp_path):
    ghidra_sqlite.save(tmp_path / "file", export(tmp_path / "1", STATION, ()))
    ghidra_sqlite.save(tmp_path / "file", export(tmp_path / "2", STATION[1:], ()))
    with ghidra_sqlite.opened(tmp_path / "file") as db:
        for name in ("readSensorValue", "00101000", "function:00101000"):
            assert [(row["what"], row["old"]["name"]) for row in ghidra_sqlite.history(db, name)] == [("removed", "readSensorValue")]


def test_a_second_run_waits_for_nothing_and_changes_nothing(saved, tmp_path, monkeypatch):
    """The check of the old file happens under the lock, so nobody can put a newer one there in between."""
    allowed, seen = ghidra_sqlite._allowed, []

    def meanwhile(*arguments):
        with pytest.raises(ghidra_sqlite.Problem, match="Another run"):
            ghidra_sqlite.save(saved, tmp_path / "next")
        seen.append(allowed(*arguments))

    export(tmp_path / "next", newer())
    monkeypatch.setattr(ghidra_sqlite, "_allowed", meanwhile)
    ghidra_sqlite.save(saved, tmp_path / "next")
    assert seen == [None] and not list(tmp_path.glob("*.new"))


@pytest.mark.parametrize("first", [True, False])
def test_a_full_disk_is_named_and_leaves_the_old_file(saved, tmp_path, first):
    export(tmp_path / "next", newer())
    file = tmp_path / "first.sqlite" if first else saved
    before = saved.read_bytes()
    limited = ("import resource, signal, sys; signal.signal(signal.SIGXFSZ, signal.SIG_IGN); "
               "resource.setrlimit(resource.RLIMIT_FSIZE, (40960, 40960)); "
               "from commands import ghidra_sqlite; sys.exit(ghidra_sqlite.main(sys.argv[1:]))")
    done = subprocess.run([sys.executable, "-c", limited, "save", str(tmp_path / "next"), str(file)], cwd=ROOT, text=True, capture_output=True)
    assert done.returncode == 1 and "Is the disk full?" in done.stderr and "Traceback" not in done.stderr
    assert saved.read_bytes() == before and not list(tmp_path.glob("*.new")) and file.exists() is not first


@pytest.mark.parametrize("change, reason", [
    (lambda m: m["program"].update(sha256="b" * 64), "another program"),
    (lambda m: m.update(created="2025-01-01T00:00:00Z"), "is older"),
    (lambda m: m["program"].update(analysis_timed_out=True), "cut short"),
    (lambda m: m["program"].update(analyzed=False), "left out"),
    (lambda m: m.update(parts=[part for part in m["parts"] if part["kind"] != "global"]), "has no global,"),
    (lambda m: m.update(derived=[], derived_errors=[{"kind": "global_access"}]), "failed in this export"),
])
def test_an_export_that_would_take_something_away_is_refused(saved, tmp_path, change, reason):
    before, folder = saved.read_bytes(), export(tmp_path / "next", newer())
    manifest = json.loads((folder / "manifest.json").read_bytes())
    change(manifest)
    (folder / "manifest.json").write_bytes(line(manifest))
    with pytest.raises(ghidra_sqlite.Problem, match=reason.rstrip(",")):
        ghidra_sqlite.save(saved, folder)
    assert saved.read_bytes() == before
    ghidra_sqlite.save(tmp_path / "own.sqlite", folder)                       # In a file of its own it is welcome.


def test_a_struct_that_changed_moves_the_uses_like_in_a_new_file(tmp_path):
    """The uses follow from the struct, the helper and the names, also of functions whose own record did not change."""
    file = tmp_path / "file"
    ghidra_sqlite.save(file, export(tmp_path / "old", USES, ()))
    rows = [dict(row) for row in NODE["members"]]
    rows[1]["name"], rows[2]["name"] = "flags", "n"
    records = [{**NODE, "members": rows} if row is NODE else row for row in USES if row["name"] != "memset"]
    assert ghidra_sqlite.save(file, export(tmp_path / "new", records, ()))["kept"] == len(USES) - 2
    ghidra_sqlite.save(tmp_path / "fresh", tmp_path / "new")
    assert content(file) == content(tmp_path / "fresh")
    with ghidra_sqlite.opened(file) as db:
        assert db.execute("SELECT DISTINCT member FROM member_uses WHERE function = 'plus1' AND operation = 'add'").fetchall() == [("flags",)]


def test_a_kill_at_any_moment_leaves_the_old_file_or_the_new_one(tmp_path):
    many = [function(f"step_{number}", f"{0x200000 + number * 64:08x}", f"int step_{number}(void) {{ return {number}; }}") for number in range(1500)]
    old, new = export(tmp_path / "old", many, size=400), export(
        tmp_path / "new", [{**row, "signature": row["signature"] + " /* new */"} for row in many], size=400)
    file = tmp_path / "steps.sqlite"
    ghidra_sqlite.save(file, old)
    first = content(file)
    ghidra_sqlite.save(tmp_path / "other.sqlite", new)
    second = content(tmp_path / "other.sqlite")
    whole = file.read_bytes()
    command = [sys.executable, "-m", "commands.ghidra_sqlite", "save", str(new), str(file)]
    start = time.monotonic()
    subprocess.run(command, cwd=ROOT, check=True, capture_output=True)
    length = time.monotonic() - start
    halfway = 0
    for _ in range(12):
        file.write_bytes(whole)
        file.with_name("steps.sqlite.sha256").unlink(missing_ok=True)       # It can be the one of the file that was here.
        process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(random.uniform(0.1, 1.1) * length)
        process.send_signal(signal.SIGKILL)
        process.wait()
        halfway += file.with_name("steps.sqlite.new").exists()
        now = content(file)
        assert not {name for name in now if now[name] != first[name]} or not {name for name in now if now[name] != second[name]}
        assert sqlite3.connect(file).execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert halfway, "no kill came while the file was being written"
    ghidra_sqlite.save(file, new)                                               # What a kill leaves does not stop the next run.
    assert content(file) == second and not file.with_name("steps.sqlite.new").exists()


def in_overlay(name, record):
    """The same function in an overlay: other code at the same address."""
    return json.loads(re.sub(r'"(0040[0-9a-f]{4})"', rf'"{name}::\1"', json.dumps(record)).replace('"function:', f'"function:{name}::'))


def test_two_overlays_at_one_address_keep_their_own_answers(tmp_path):
    adds = in_overlay("ov1", coded("step", 0x401000, ["NOP", "ADD dword ptr [RDI + 0x4],0x1"], pair("00401004", 4)))
    # At the same address, this one reads the member and then sets it to something else.
    sets = in_overlay("ov2", coded("step", 0x401000, ["MOV EAX,dword ptr [RDI + 0x4]", "MOV dword ptr [RDI + 0x4],ESI"],
                                   [use("00401000", "read", 4), use("00401004", "write", 4)]))
    table = {**text("80", "00104000"), "references": [{"from": f"{name}::00401004", "function": f"{name}::00401000", "type": "DATA", "offset": 0}
                                                      for name in ("ov1", "ov2")]}
    file = tmp_path / "file"
    ghidra_sqlite.save(file, export(tmp_path / "export", [NODE, table, adds, sets], ()))
    with ghidra_sqlite.opened(file) as db:
        rows = db.execute("SELECT key, function, site, operation, delta, snapshot, rules FROM member_answers WHERE writes ORDER BY key").fetchall()
        snapshot = hashlib.sha256((tmp_path / "export/manifest.json").read_bytes()).hexdigest()
        assert rows == [("function:ov1::00401000", "step", "ov1::00401004", "add", 1, snapshot, ghidra_sqlite.RULES),
                        ("function:ov2::00401000", "step", "ov2::00401004", None, None, snapshot, ghidra_sqlite.RULES)]
        assert db.execute("SELECT count(*) FROM reference WHERE object IS NOT NULL").fetchone() == (2,)


@pytest.mark.parametrize("damage", ["part", "count", "format", "unfinished", "outside", "twice"])
def test_a_bad_export_changes_nothing(saved, tmp_path, damage):
    before = saved.read_bytes()
    folder = export(tmp_path / "bad", newer())
    manifest = json.loads((folder / "manifest.json").read_bytes())
    part = manifest["parts"][-1]
    data = (folder / part["path"]).read_bytes()
    if damage == "part":
        (folder / part["path"]).write_bytes(data.replace(b"zebra", b"horse"))
    elif damage == "count":
        part["records"] += 1
    elif damage == "format":
        manifest["format"] = "spt.ghidra-verbose/2"
    elif damage == "twice":
        data += data
        (folder / part["path"]).write_bytes(data)
        part.update(sha256=hashlib.sha256(data).hexdigest(), records=data.count(b"\n"))
    elif damage == "outside":
        part["path"] = "../bad/records/function-00001.jsonl"
    (folder / "manifest.json").write_bytes(line(manifest))
    if damage == "unfinished":
        (folder / "manifest.json").unlink()
    with pytest.raises(ghidra_sqlite.Problem):
        ghidra_sqlite.save(saved, folder)
    assert saved.read_bytes() == before and sorted(os.listdir(tmp_path)) == ["bad", "export", "station.sqlite", "station.sqlite.sha256"]


def test_a_file_of_someone_else_is_not_replaced(tmp_path):
    other = tmp_path / "other.sqlite"
    with sqlite3.connect(other) as db:
        db.execute("CREATE TABLE mine (value)")
    before = other.read_bytes()
    with pytest.raises(ghidra_sqlite.Problem, match="not a Ghidra export"):
        ghidra_sqlite.save(other, export(tmp_path / "export"))
    (tmp_path / "text").write_text("no database, but long enough to be read as one " * 100)
    with pytest.raises(ghidra_sqlite.Problem, match="cannot be read"):
        ghidra_sqlite.save(tmp_path / "text", tmp_path / "export")
    assert other.read_bytes() == before


def test_the_command_for_a_person(saved, tmp_path, capsys):
    run = ghidra_sqlite.main
    assert run(["search", str(saved), "sensor lost"]) == 0
    assert "station_report" not in capsys.readouterr().out.splitlines()[0]
    assert run(["show", str(saved), "readSensorValue"]) == 0
    assert capsys.readouterr().out == STATION[0]["decompiled"]["c"] + "\n"
    assert run(["show", str(saved), "huge_parser"]) == 0 and json.loads(capsys.readouterr().out) == LATE
    assert run(["show", str(saved), "nothing"]) == 1 and run(["search", str(saved), 'half "']) == 1
    assert run(["json", str(saved), str(tmp_path / "export")]) == 1 and "exists already" in capsys.readouterr().err
    ghidra_sqlite.save(tmp_path / "x", export(tmp_path / "evil", [function("evil", "00101000", "\x1b]0;title\x07")]))
    assert run(["show", str(tmp_path / "x"), "evil"]) == 0 and "\x1b" not in capsys.readouterr().out


def test_a_save_says_how_far_it_is():
    lines, terminal = io.StringIO(), io.StringIO()
    tell = ghidra_sqlite.Progress(lines, lines=True)
    tell("reading", 0, 9)
    tell("reading", 1, 9)       # Too soon after the last one.
    tell("linking")
    assert [json.loads(line) for line in lines.getvalue().splitlines()] == [
        {"part": "reading", "done": 0, "total": 9}, {"part": "linking", "done": None, "total": None}]
    tell = ghidra_sqlite.Progress(terminal, lines=False)
    tell("reading", 4500, 9000)
    tell.end()
    assert terminal.getvalue() == "\r\x1b[Kreading: 4,500 of 9,000 records (50%)\r\x1b[K"


def beside(tmp_path, old, stream=None):
    """Save as the exporter does, over a file with these bytes. The answer has what it said about a new name."""
    folder, stream = export(tmp_path / "export"), stream or io.StringIO()
    (folder / "export.sqlite").write_bytes(old)
    try:
        ghidra_sqlite._save_beside(folder / "export.sqlite", folder, ghidra_sqlite.Progress(stream, lines=True))
    finally:
        there = {path.name: path.read_bytes() for path in folder.glob("*sqlite*")}
    return folder, there, [json.loads(line)["moved"] for line in stream.getvalue().splitlines() if "moved" in line]


def test_a_full_disk_leaves_an_unusable_file_under_its_name(tmp_path):
    with pytest.raises(OSError), open("/dev/full", "w") as full:
        beside(tmp_path, b"junk", full)
    assert {path.name: path.read_bytes() for path in (tmp_path / "export").glob("*sqlite*")} == {"export.sqlite": b"junk"}


def test_an_unusable_file_keeps_its_name_until_the_new_one_is_whole(tmp_path, monkeypatch):
    """A kill can come at any time, so at no time is the folder without the old file."""
    seen, build = [], ghidra_sqlite._build

    def slow(db, folder, *rest):
        seen.append({path.name for path in folder.glob("*sqlite*")})
        return build(db, folder, *rest)

    monkeypatch.setattr(ghidra_sqlite, "_build", slow)
    folder, there, said = beside(tmp_path, b"junk")
    assert seen == [{"export.sqlite", "export.sqlite.new"}] and said == ["export-old-1.sqlite"]
    assert set(there) == {"export.sqlite", "export.sqlite.sha256", "export-old-1.sqlite"} and there["export-old-1.sqlite"] == b"junk"
    assert ghidra_sqlite.holds(folder / "export.sqlite", folder)


@pytest.mark.parametrize("links", [True, False])
def test_a_failed_swap_gives_an_unusable_file_its_name_back(tmp_path, monkeypatch, links):
    replace = os.replace

    def refuse(source, target):
        if str(source).endswith(".new"):
            raise OSError("no")
        replace(source, target)

    monkeypatch.setattr(os, "replace", refuse)
    if not links:
        monkeypatch.setattr(os, "link", lambda *_, **__: (_ for _ in ()).throw(OSError("no")))
    with pytest.raises(OSError):
        beside(tmp_path, b"junk")
    assert {path.name: path.read_bytes() for path in (tmp_path / "export").glob("*sqlite*")} == {"export.sqlite": b"junk"}


def test_a_folder_that_cannot_be_synced_still_gets_the_new_file(tmp_path, monkeypatch):
    sync = os.fsync

    def refuse(number):
        if os.path.isdir(f"/proc/self/fd/{number}"):
            raise OSError(22, "Invalid argument")
        sync(number)

    monkeypatch.setattr(os, "fsync", refuse)
    folder, there, said = beside(tmp_path, b"junk")
    assert ghidra_sqlite.holds(folder / "export.sqlite", folder) and there["export-old-1.sqlite"] == b"junk"


def test_the_exporter_makes_room_for_an_export_that_looks_older(tmp_path):
    """The clock of the machine that filled the gaps can be behind."""
    folder, file = export(tmp_path / "export"), tmp_path / "export/export.sqlite"
    ghidra_sqlite.save(file, folder)
    old, manifest = file.read_bytes(), json.loads((folder / "manifest.json").read_text())
    (folder / "manifest.json").write_bytes(line({**manifest, "created": "2025-01-01T00:00:00Z"}))
    with pytest.raises(ghidra_sqlite.Problem, match="is older than the one in"):
        ghidra_sqlite.save(file, folder)
    ghidra_sqlite._save_beside(file, folder, ghidra_sqlite.Progress(io.StringIO(), lines=True))
    assert ghidra_sqlite.holds(file, folder) and (folder / "export-old-1.sqlite").read_bytes() == old


@pytest.mark.parametrize("mode", ["WAL", "DELETE"])
def test_a_file_with_changes_of_another_program_beside_it_stays(tmp_path, mode):
    """SQLite would put those changes into the new file."""
    folder, file = export(tmp_path / "export"), tmp_path / "export/export.sqlite"
    ghidra_sqlite.save(file, folder)
    left = subprocess.run([sys.executable, "-c", (
        "import os, sqlite3, sys\ndb = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        f"db.execute('PRAGMA journal_mode = {mode}')\ndb.execute('PRAGMA cache_size = 1')\ndb.execute('BEGIN')\n"
        "db.execute('CREATE TABLE extra AS SELECT * FROM record, (SELECT 1 UNION SELECT 2)')\n"
        f"db.execute('COMMIT') if '{mode}' == 'WAL' else None\nos._exit(0)"), str(file)])
    assert left.returncode == 0
    there = files(folder)
    assert len([name for name in there if name.startswith("export.sqlite-")]) in (1, 2)
    manifest = json.loads((folder / "manifest.json").read_text())
    (folder / "manifest.json").write_bytes(line({**manifest, "created": "2026-01-02T00:00:00Z"}))
    there = files(folder)
    for save in (lambda: ghidra_sqlite.save(file, folder),
                 lambda: ghidra_sqlite._save_beside(file, folder, ghidra_sqlite.Progress(io.StringIO(), lines=True))):
        with pytest.raises(ghidra_sqlite.Problem, match="Another program has"):
            save()
        assert files(folder) == there
    # What the message says to do helps.
    with sqlite3.connect(file) as db:
        db.execute("SELECT count(*) FROM record").fetchone()
    db.close()
    ghidra_sqlite.save(file, folder)
    assert ghidra_sqlite.holds(file, folder)
    with sqlite3.connect(file) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    db.close()


def test_a_file_that_another_program_only_has_open_stays_too(tmp_path):
    """Its next change would go into the new file. Without that program, a file in WAL mode is like any other."""
    folder, file = export(tmp_path / "export"), tmp_path / "export/export.sqlite"
    ghidra_sqlite.save(file, folder)
    other = sqlite3.connect(file, isolation_level=None)
    other.execute("PRAGMA journal_mode = WAL")
    other.execute("SELECT count(*) FROM record").fetchone()
    manifest = json.loads((folder / "manifest.json").read_text())
    (folder / "manifest.json").write_bytes(line({**manifest, "created": "2026-01-02T00:00:00Z"}))
    with pytest.raises(ghidra_sqlite.Problem, match="Another program has"):
        ghidra_sqlite.save(file, folder)
    other.execute("CREATE TABLE extra (x)")
    other.close()
    assert not ghidra_sqlite.holds(file, folder) and [path.name for path in folder.glob("export.sqlite?*")] == ["export.sqlite.sha256"]
    ghidra_sqlite._save_beside(file, folder, ghidra_sqlite.Progress(io.StringIO(), lines=True))
    assert ghidra_sqlite.holds(file, folder) and not list(folder.glob("export*?.sqlite?*")) and not list(folder.glob("export-old*"))


def test_a_file_that_lost_a_part_of_its_history_makes_room(tmp_path):
    folder, file = export(tmp_path / "export"), tmp_path / "export/export.sqlite"
    ghidra_sqlite.save(file, folder)
    export(folder, [*RECORDS, function("another", "00101900")])
    ghidra_sqlite.save(file, folder)
    with sqlite3.connect(file) as db:
        assert db.execute("SELECT count(*) FROM change").fetchone()[0]
        db.execute("DELETE FROM export_run")
    db.close()
    export(folder, [*RECORDS, function("a_third", "00101900")])
    ghidra_sqlite._save_beside(file, folder, ghidra_sqlite.Progress(io.StringIO(), lines=True))
    assert ghidra_sqlite.holds(file, folder) and (folder / "export-old-1.sqlite").exists()


def test_the_new_file_can_be_opened_again_until_it_replaces_a_read_only_one(tmp_path, monkeypatch):
    folder, file, modes, sync = export(tmp_path / "export"), tmp_path / "x.sqlite", [], os.fsync
    ghidra_sqlite.save(file, folder)
    file.chmod(0o444)
    export(folder, [*RECORDS, function("another", "00101900")])
    monkeypatch.setattr(os, "fsync", lambda number: (modes.append(os.fstat(number).st_mode & 0o777), sync(number))[1])
    ghidra_sqlite.save(file, folder)
    assert modes[0] == 0o600 and file.stat().st_mode & 0o777 == 0o444 and ghidra_sqlite.holds(file, folder)
