"""A full Ghidra export in one SQLite file: nothing is lost, updates are small, and a kill leaves it whole."""

import hashlib
import json
import os
import random
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commands import ghidra_sqlite  # noqa: E402
from commands.ghidra_reader import export_check  # noqa: E402
from containers.export_sample import STATION, function, text  # noqa: E402
import test_export_check as check_sample  # noqa: E402

FORMAT = ghidra_sqlite.FORMAT
PLACE = {"instruction": "00101104", "base": {"kind": "parameter", "index": 0, "type": "/Station", "type_offset": 0}, "offset": 4,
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
    """Everything in the file, whatever the order in which it was written."""
    with ghidra_sqlite.opened(file) as db:
        tables = [name for name, in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'words%'")]
        keys = dict(db.execute("SELECT id, kind || key FROM record"))
        found = {}
        for table in tables:
            columns = [row[1] for row in db.execute(f"PRAGMA table_info({table})")]
            own = columns[0] in ("id", "record") and not table.endswith("_access")
            found[table] = sorted(repr((keys[row[0]], *row[1:]) if own else row[1:] if table.endswith("_access") else row)
                                  for row in db.execute(f"SELECT * FROM {table}"))
        return found


@pytest.fixture
def saved(tmp_path):
    file = tmp_path / "station.sqlite"
    ghidra_sqlite.save(file, export(tmp_path / "export"))
    return file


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
        assert db.execute("SELECT value FROM field_name WHERE path = 'net.port'").fetchone() == ("1e-05",)


def test_only_what_no_column_can_hold_is_kept_as_json(saved):
    with ghidra_sqlite.opened(saved) as db:
        rest = {key: json.loads(rest) for key, rest in db.execute("SELECT key, rest FROM record WHERE rest IS NOT NULL")}
        assert rest["function:00101100"]["fields"] == {"a_field_of_a_later_version": {"depth": [1, 2.5, None, True]}}
        assert not rest.keys() & {"memory:00104010", "global_fields:00104010+0-8", "global:00104010"}
        assert rest["string:00102200"]["fields"] == {"length": 2 ** 70}


@pytest.mark.parametrize("sql, expected", [
    ("SELECT c FROM function WHERE name = 'readSensorValue'", [(STATION[0]["decompiled"]["c"],)]),
    # Who calls it, and from where.
    ("SELECT f.name, c.call_site FROM call c JOIN function f ON f.id = c.record WHERE c.target = '00101000'", [("station_report", "00101110")]),
    ("SELECT f.name FROM constant c JOIN function f ON f.id = c.record WHERE c.signed = 8000", [("readSensorValue",)]),
    ("SELECT g.name, n.path, n.value FROM field_name n JOIN global_fields g ON g.id = n.record WHERE n.path = 'net.port'", [("config", "net.port", "8080")]),
    ("SELECT function_name, access_kind, stored_value FROM global_access WHERE path = 'net.port'", [("station_report", "write", str(2 ** 63))]),
    ("SELECT function_name FROM pointer_access WHERE address = '00104010' AND offset = 4", [("station_report",)]),
    # A write through a parameter, which no global stands behind.
    ("SELECT f.name, a.offset FROM memory_access a JOIN function f ON f.id = a.record WHERE a.base_type = '/Station' AND a.kind = 'write'",
     [("station_report", 4)]),
    ("SELECT hex(bytes) FROM memory WHERE address = '00104010'", [("00FF901F",)]),
    ("SELECT m.name, m.comment FROM member m JOIN data_type t ON t.id = m.record WHERE t.path = '/Station'", [("calibrationOffset", "in millivolts")]),
    ("SELECT name, status, stage FROM gap ORDER BY key", [("huge_parser", "timed_out", "decompile")]),
    ("SELECT name, sha256, ghidra FROM export", [("station", "a" * 64, "12.2")]),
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
    assert changes == {"added": 1, "updated": 2, "kept": len(RECORDS) - 4, "removed": 2}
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
    assert ghidra_sqlite.save(saved, tmp_path / "next") == {"added": 0, "updated": 0, "kept": len(RECORDS) - 1, "removed": 0}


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
                  db.execute("SELECT r.key, t.grade, t.reasons, t.lost, t.details FROM trust t JOIN record r USING (id)")}
        absent = [json.loads(details) for details, in db.execute("SELECT details FROM not_found ORDER BY address")]
        return grades, absent, db.execute("SELECT verdict, headline, report FROM export").fetchone()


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
    assert saved.read_bytes() == before and sorted(os.listdir(tmp_path)) == ["bad", "export", "station.sqlite"]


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
