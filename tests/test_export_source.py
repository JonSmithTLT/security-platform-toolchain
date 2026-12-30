"""Which export an answer comes from, when it lies in JSON files, in a SQLite file, or in both, and how damage is found."""

import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from commands import ghidra_sqlite, program_search, search_index, search_jobs  # noqa: E402
from commands.ghidra_reader import export_check, export_source  # noqa: E402
from containers.export_sample import STATION, export  # noqa: E402

LOST = [{**STATION[0], "decompiled": {"c": None, "signature": None, "error": "timeout"}}, *STATION[1:]]
FILLED = [{**STATION[0], "name": "read_filled", "qualified_name": "read_filled"}, *STATION[1:]]
LATER = "2026-02-01T00:00:00Z"


def both(folder, records=STATION, **more):
    export(folder, records, **more)
    ghidra_sqlite.save(folder / "export.sqlite", folder)
    return folder


def only_file(folder, records=STATION, **more):
    both(folder, records, **more)
    shutil.rmtree(folder / "records")
    shutil.rmtree(folder / "derived", ignore_errors=True)
    (folder / "manifest.json").unlink()
    return folder


def newer_json(folder):
    """What a gap fill leaves when the step that writes the SQLite file fails: new JSON beside the old file."""
    both(folder)
    for name in ("records", "derived"):
        shutil.rmtree(folder / name, ignore_errors=True)
    return export(folder, FILLED, created=LATER)


def digest(folder):
    return hashlib.sha256((folder / "manifest.json").read_bytes()).hexdigest()


def wrong(file):
    """What the checks of the file itself find."""
    source = export_source.File(file)
    return source.damage() or [part for part in [export_source.verify(source, source.manifest)] if part]


def told(folder):
    report = export_check.check(folder)
    return report, {item["code"] for item in report["findings"]}


def test_a_new_export_is_never_hidden_by_an_old_file(tmp_path):
    folder = newer_json(tmp_path / "exports/e")
    source = export_source.find(folder)
    assert (source.form, source.snapshot) == ("json", digest(folder))
    old = export_source.File(folder / "export.sqlite").snapshot
    assert source.other == {"state": "older", "form": "sqlite", "snapshot": old, "created": "2026-01-01T00:00:00Z"} and old != source.snapshot
    report, codes = told(folder)
    assert "two_exports" in codes and report["source"]["snapshot"] == digest(folder) and report["source"]["other"]["snapshot"] == old
    search_index.add(tmp_path / "index", folder)
    assert [hit["name"] for hit in search_index.search(tmp_path / "index", "read_filled")["hits"]][:1] == ["read_filled"]
    assert search_index.collections(tmp_path / "index")[0]["snapshot"] == digest(folder)
    # With the step repeated, there is one export again.
    ghidra_sqlite.save(folder / "export.sqlite", folder)
    assert export_source.find(folder).other is None and "two_exports" not in told(folder)[1]


def test_the_file_counts_if_the_json_is_what_it_held_before(tmp_path):
    folder = both(tmp_path / "e")
    export(tmp_path / "later", FILLED, created=LATER)
    ghidra_sqlite.save(folder / "export.sqlite", tmp_path / "later")
    source = export_source.find(folder)
    assert (source.form, source.snapshot, source.other["form"], source.other["snapshot"]) == ("sqlite", digest(tmp_path / "later"), "json", digest(folder))
    assert "two_exports" in told(folder)[1]


def test_dates_do_not_decide(tmp_path):
    """The clock of a machine can be wrong. The file knows what it held."""
    folder = both(tmp_path / "e")
    shutil.rmtree(folder / "records")
    export(folder, FILLED, created="2020-01-01T00:00:00Z")
    assert export_source.find(folder).form == "json"


def test_every_reader_takes_the_file_alone(tmp_path):
    export(tmp_path / "plain")
    folder = only_file(tmp_path / "exports/station")
    assert [path.name for path in sorted(folder.iterdir())] == ["export.sqlite", "export.sqlite.sha256"]
    plain, report = export_check.check(tmp_path / "plain"), export_check.check(folder)
    assert report["source"] == {**plain["source"], "form": "sqlite"} and report["finished"]
    same = [name for name in plain if name not in ("folder", "source")]
    assert {name: plain[name] for name in same} == {name: report[name] for name in same}
    # The file can also be named itself, wherever it lies.
    shutil.copy(folder / "export.sqlite", tmp_path / "copy.sqlite")
    assert "Whether the tables of copy.sqlite" in " ".join(export_check.check(tmp_path / "copy.sqlite")["cannot_know"])
    shutil.copy(folder / "export.sqlite.sha256", tmp_path / "copy.sqlite.sha256")
    alone = export_check.check(tmp_path / "copy.sqlite")
    assert {name: alone[name] for name in same} == {name: report[name] for name in same}

    for name, where in (("json", tmp_path / "plain"), ("file", folder)):
        search_index.add(tmp_path / name, where)
    answers = [search_index.search(tmp_path / name, "sensor") for name in ("json", "file")]
    assert answers[0]["hits"] == answers[1]["hits"] and answers[0]["hits"]
    assert search_index.collections(tmp_path / "json") == search_index.collections(tmp_path / "file")

    assert search_jobs.exports(tmp_path / "exports") == ([str(folder)], [], [])
    search_jobs.scan(tmp_path / "jobs/index", tmp_path / "exports") if (tmp_path / "jobs").mkdir() is None else None
    assert [(job["source"], job["state"]) for job in search_jobs.jobs(tmp_path / "jobs/index")] == [("station", "queued")]


def test_a_file_that_is_still_being_copied_waits(tmp_path):
    folder = only_file(tmp_path / "exports/station")
    data = (folder / "export.sqlite").read_bytes()
    (folder / "export.sqlite").write_bytes(data[:len(data) // 2])
    assert search_jobs.problems(tmp_path / "exports") == (["station"], [])
    with pytest.raises(search_index.Problem) as problem:
        search_index.add(tmp_path / "index", folder)
    assert problem.value.code == "EXPORT_INCOMPLETE"
    assert not (tmp_path / "index").exists() or search_index.collections(tmp_path / "index") == []


def test_a_file_of_another_program_is_no_export(tmp_path):
    (tmp_path / "exports/other").mkdir(parents=True)
    with sqlite3.connect(tmp_path / "exports/other/export.sqlite") as db:
        db.execute("CREATE TABLE x (y)")
    assert search_jobs.exports(tmp_path / "exports") == ([], [], [])


def test_json_that_is_not_whole_leaves_the_file(tmp_path):
    folder = both(tmp_path / "e")
    next((folder / "records").iterdir()).unlink()
    source = export_source.find(folder)
    assert (source.form, source.other) == ("sqlite", {"state": "incomplete", "form": "json"}) and "json_incomplete" in told(folder)[1]


def test_a_file_that_cannot_be_used_leaves_the_json(tmp_path):
    folder = both(tmp_path / "e")
    (folder / "export.sqlite").write_bytes(b"junk")
    report, codes = told(folder)
    assert report["source"]["form"] == "json" and "file_unusable" in codes


def spoil_dictionary(db):
    data, = db.execute("SELECT bytes FROM dictionary WHERE kind = 'function'").fetchone()
    # Any other bytes of the same length: each record still unpacks, to other text.
    db.execute("UPDATE dictionary SET bytes = ? WHERE kind = 'function'", (bytes(byte ^ 1 for byte in data),))


DAMAGE = {
    "dictionary": spoil_dictionary,
    "record": lambda db: db.execute("UPDATE record SET line = (SELECT line FROM record WHERE id = 2) WHERE id = 1"),
    "position": lambda db: db.execute("DELETE FROM record WHERE position = 0"),
    "manifest": lambda db: db.execute("UPDATE program SET manifest = replace(manifest, 'x86', 'x87')"),
    "derived": lambda db: db.execute("UPDATE derived SET lines = ?", (zlib.compress(b"{}\n"),)),
    "history": lambda db: db.execute("UPDATE change SET old = x'00' WHERE old IS NOT NULL"),
}


@pytest.mark.parametrize("what", DAMAGE)
def test_damage_that_sqlite_does_not_see_is_found(tmp_path, what):
    from test_ghidra_sqlite import ACCESS, RECORDS
    from test_ghidra_sqlite import export as whole

    folder, file = tmp_path / "e", tmp_path / "e/export.sqlite"
    whole(folder, RECORDS, (ACCESS,))
    ghidra_sqlite.save(file, folder)
    changed = [{**row, "name": "renamed"} if row["name"] == "readSensorValue" else row for row in RECORDS]
    whole(folder, changed, (ACCESS,))
    manifest = json.loads((folder / "manifest.json").read_bytes())
    (folder / "manifest.json").write_text(json.dumps({**manifest, "created": LATER}))
    ghidra_sqlite.save(file, folder)
    assert not wrong(file)
    with sqlite3.connect(file) as db:
        db.execute("PRAGMA foreign_keys = OFF")
        DAMAGE[what](db)
    db.close()
    (folder / "export.sqlite.sha256").unlink()
    with sqlite3.connect(file) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    db.close()
    assert wrong(file)
    # The next save does not take it for a good one.
    with pytest.raises(ghidra_sqlite.NotOurs):
        ghidra_sqlite.save(file, folder)


def test_the_checksum_finds_what_only_the_tables_have(tmp_path, capsys):
    file = both(tmp_path / "e") / "export.sqlite"
    assert subprocess.run(["sha256sum", "-c", "--quiet", "export.sqlite.sha256"], cwd=file.parent).returncode == 0
    with sqlite3.connect(file) as db:
        db.execute("UPDATE function SET name = 'other'")
    db.close()
    assert wrong(file) == ["file_checksum_differs"] and "file_unusable" in told(file.parent)[1]
    # Another save makes the tables again from the records, with a new checksum.
    ghidra_sqlite.save(file, file.parent)
    assert not wrong(file) and "file_unusable" not in told(file.parent)[1]
    with ghidra_sqlite.opened(file) as db:
        assert not db.execute("SELECT 1 FROM function WHERE name = 'other'").fetchall()
        assert db.execute("SELECT count(*) FROM export_run").fetchone() == (1,)
        # Nobody can say whether the history was changed too, and that stays in the file.
        assert db.execute("SELECT count(*) FROM finding WHERE code = 'history_unproven'").fetchone() == (1,)
    export(file.parent, FILLED, created=LATER)
    ghidra_sqlite.main(["save", str(file.parent), str(file)])
    assert "nobody can say whether its history" in capsys.readouterr().out


def test_the_old_checksum_goes_before_the_new_file_comes(tmp_path, monkeypatch):
    folder = newer_json(tmp_path / "e")
    file, real = folder / "export.sqlite", ghidra_sqlite.os.replace

    def killed(source, target):
        if Path(target) == file:
            real(source, target)
            raise KeyboardInterrupt
        return real(source, target)

    monkeypatch.setattr(ghidra_sqlite.os, "replace", killed)
    with pytest.raises(KeyboardInterrupt):
        ghidra_sqlite.save(file, folder)
    assert ghidra_sqlite.holds(file, folder) and not (folder / "export.sqlite.sha256").exists() and not wrong(file)
    monkeypatch.undo()
    ghidra_sqlite.save(file, folder)        # The same export again only checks the file, and notes the checksum.
    assert (folder / "export.sqlite.sha256").read_text().split() == [export_source.file_sha256(file), "export.sqlite"]


def test_usable_c_that_a_later_export_lost_is_named(tmp_path, capsys):
    folder, file, index = tmp_path / "e", tmp_path / "e/export.sqlite", tmp_path / "index"
    both(folder)
    search_index.add(index, folder)
    export(folder, LOST, created=LATER)
    search_index.add(index, folder)     # The server can be faster than the step that writes the file.
    ghidra_sqlite.save(file, folder)
    with ghidra_sqlite.opened(file) as db:
        assert db.execute("SELECT key, name, until FROM kept_c").fetchall() == [("function:00101000", "readSensorValue", LATER)]
    ghidra_sqlite.main(["show", str(file), "readSensorValue"])
    assert "An earlier export had C that could be used" in capsys.readouterr().err

    search_index.add(tmp_path / "later", folder)        # An index that never saw the first export asks the file.
    for path in (index, tmp_path / "later"):
        hit = next(hit for hit in search_index.search(path, "readSensorValue")["hits"] if hit["name"] == "readSensorValue")
        found = search_index.evidence(path, hit["evidence"])
        assert found["earlier_c"]["field"] == "earlier.c" and not found["record"].get("decompiled.c")
        old = search_index.evidence(path, hit["evidence"], field="earlier.c")
        assert old["record"]["earlier.c"] == STATION[0]["decompiled"]["c"].splitlines()
        assert "C_FROM_EARLIER_EXPORT" in {gap["code"] for gap in program_search.opened(old, {"field": "earlier.c"})["gaps"]}
        # The export that had it, not the one that lost it.
        assert found["earlier_c"]["exported"] == "2026-01-01T00:00:00Z"

    # The next export has C again, so there is nothing to say.
    export(folder, created="2026-03-01T00:00:00Z")
    ghidra_sqlite.save(file, folder)
    search_index.add(index, folder)
    with ghidra_sqlite.opened(file) as db:
        assert db.execute("SELECT count(*) FROM kept_c").fetchone() == (0,)
    hit = next(hit for hit in search_index.search(index, "readSensorValue")["hits"] if hit["name"] == "readSensorValue")
    assert "earlier_c" not in search_index.evidence(index, hit["evidence"])


def test_a_function_that_comes_back_with_c_has_no_note(tmp_path):
    folder, index = tmp_path / "e", tmp_path / "index"
    for month, records in enumerate((STATION, LOST, STATION[1:], STATION), 1):
        export(folder, records, created=f"2026-0{month}-01T00:00:00Z")
        search_index.add(index, folder)
    hit = next(hit for hit in search_index.search(index, "readSensorValue")["hits"] if hit["name"] == "readSensorValue")
    found = search_index.evidence(index, hit["evidence"])
    assert "earlier_c" not in found and found["record"]["decompiled.c"]


def test_the_index_looks_again_when_the_file_comes_after_the_json(tmp_path):
    folder, index = both(tmp_path / "exports/e"), tmp_path / "index"
    export(folder, LOST, created=LATER)

    def work():
        search_jobs.scan(index, tmp_path / "exports")
        rows = search_jobs.jobs(index)
        for row in rows:
            if row["state"] == "queued":
                search_index.add(index, folder)
                with search_jobs._opened(index) as db:
                    db.execute("UPDATE job SET state = 'done' WHERE id = ?", (row["job"],))
        return [row["state"] for row in rows]

    assert work() == ["queued"] and work() == ["done"]
    hit = next(hit for hit in search_index.search(index, "readSensorValue")["hits"] if hit["name"] == "readSensorValue")
    assert "earlier_c" not in search_index.evidence(index, hit["evidence"])
    ghidra_sqlite.save(folder / "export.sqlite", folder)
    assert work() == ["queued"] and work() == ["done"]
    assert search_index.evidence(index, hit["evidence"])["earlier_c"]["exported"] == "2026-01-01T00:00:00Z"


def test_an_update_does_not_note_two_exports(tmp_path):
    folder = both(tmp_path / "e")
    export(folder, FILLED, created=LATER)
    ghidra_sqlite.save(folder / "export.sqlite", folder)
    ghidra_sqlite.save(tmp_path / "fresh.sqlite", folder)
    found = []
    for file in (folder / "export.sqlite", tmp_path / "fresh.sqlite"):
        with ghidra_sqlite.opened(file) as db:
            found.append((db.execute("SELECT * FROM finding ORDER BY code").fetchall(), db.execute("SELECT verdict FROM program").fetchone()))
    assert found[0] == found[1] and "two_exports" not in {row[0] for row in found[0][0]}


def test_trouble_with_the_disk_is_no_damage(tmp_path, monkeypatch):
    folder = both(tmp_path / "e")
    old = (folder / "export.sqlite").read_bytes()
    export(folder, FILLED, created=LATER)

    def busy(db):
        failed = sqlite3.OperationalError("disk I/O error")
        failed.sqlite_errorcode = sqlite3.SQLITE_IOERR
        raise failed

    monkeypatch.setattr(export_source, "sound", busy)
    with pytest.raises(ghidra_sqlite.Problem, match="Try again") as problem:
        ghidra_sqlite._save_beside(folder / "export.sqlite", folder, ghidra_sqlite._silent)
    assert not isinstance(problem.value, ghidra_sqlite.NotOurs)
    assert (folder / "export.sqlite").read_bytes() == old and not list(folder.glob("export-old*"))
    (tmp_path / "alone").mkdir()
    shutil.copy(folder / "export.sqlite", tmp_path / "alone")
    with pytest.raises(export_check.CheckError, match="Try again"):
        export_check.check(tmp_path / "alone")


def locked(*_, **__):
    failed = sqlite3.OperationalError("database is locked")
    failed.sqlite_errorcode = sqlite3.SQLITE_BUSY
    raise failed


def test_a_file_that_somebody_uses_does_not_hide_the_json(tmp_path, monkeypatch):
    folder = both(tmp_path / "e")
    monkeypatch.setattr(export_source, "sound", locked)
    report, codes = told(folder)
    assert (report["source"]["form"], report["source"]["other"]["state"]) == ("json", "not_read") and "file_not_read" in codes
    monkeypatch.setattr(export_source, "connect", locked)
    report, codes = told(folder)
    assert (report["source"]["form"], report["source"]["other"]["state"]) == ("json", "not_read") and "file_not_read" in codes
    # With the file alone, a finished export must not be called unfinished.
    for name in ("records", "derived"):
        shutil.rmtree(folder / name, ignore_errors=True)
    (folder / "manifest.json").unlink()
    (folder / "checkpoint.json").write_text("{}")
    with pytest.raises(export_check.CheckError, match="Try again"):
        export_check.check(folder)


def test_an_error_of_the_disk_is_not_the_fault_of_the_file(tmp_path, monkeypatch):
    folder, starts = newer_json(tmp_path / "e"), export_source.starts

    def failing(file, size):
        if size != 100:
            raise OSError(5, "Input/output error")
        return starts(file, size)

    monkeypatch.setattr(export_source, "starts", failing)
    source = export_source.find(folder)
    assert (source.form, source.other["state"]) == ("json", "not_read")
    alone = only_file(tmp_path / "alone") if monkeypatch.undo() is None else None
    (alone / "checkpoint.json").write_text("{}")
    monkeypatch.setattr(export_source, "starts", failing)
    with pytest.raises(export_check.CheckError, match="Try again"):
        export_check.check(alone)
    with pytest.raises(search_index.Problem) as problem:
        search_index.add(tmp_path / "index", alone)
    assert problem.value.code == "EXPORT_BUSY" and program_search.failed("x", "EXPORT_BUSY", "x")["error"]["retry"] == "same"


def test_the_search_looks_again_after_a_lock(tmp_path, monkeypatch):
    folder = both(tmp_path / "e")
    old = {path.name: path.read_bytes() for path in folder.iterdir() if path.is_file()}
    records = shutil.copytree(folder / "records", tmp_path / "records")
    export(folder, FILLED, created=LATER) if shutil.rmtree(folder / "records") is None else None
    ghidra_sqlite.save(folder / "export.sqlite", folder)
    newest = export_source.File(folder / "export.sqlite").snapshot
    shutil.rmtree(folder / "records")
    shutil.copytree(records, folder / "records")
    (folder / "manifest.json").write_bytes(old["manifest.json"])
    with monkeypatch.context() as patch:
        patch.setattr(export_source, "connect", locked)
        assert search_jobs._describe(folder)[1] == digest(folder) != newest
    assert search_jobs._describe(folder)[1] == newest


def test_text_in_place_of_an_old_record_does_not_hide_the_json(tmp_path):
    folder = both(tmp_path / "e")
    export(folder, FILLED, created=LATER)
    ghidra_sqlite.save(folder / "export.sqlite", folder)
    with sqlite3.connect(folder / "export.sqlite") as db:
        db.execute("UPDATE change SET old = 'text'")
    db.close()
    report, codes = told(folder)
    assert report["source"]["form"] == "json" and "file_unusable" in codes


def test_the_whole_check_decides_which_c_was_lost(tmp_path, monkeypatch):
    """A function can look whole in its own record and still be cut, which only the check of all records sees."""
    real, cut = export_check.for_search, set()

    def judged(folder, *progress):
        summary, found, absent = real(folder, *progress)
        return summary, found | ({"function:00101000": {"grade": "unusable", "reasons": ["cut_short"]}} if cut else {}), absent

    changed = [{**STATION[0], "decompiled": {**STATION[0]["decompiled"], "c": STATION[0]["decompiled"]["c"] + " "}}, *STATION[1:]]
    monkeypatch.setattr(export_check, "for_search", judged)
    folder = tmp_path / "e"

    def last(name, *steps):
        for month, (records, bad) in enumerate(steps, 1):
            shutil.rmtree(folder, ignore_errors=True)
            export(folder, records, created=f"2026-0{month}-01T00:00:00Z")
            cut.clear() or bad and cut.add(1)
            search_index.add(tmp_path / name, folder)
        hit = next(hit for hit in search_index.search(tmp_path / name, "readSensorValue")["hits"] if hit["name"] == "readSensorValue")
        return search_index.evidence(tmp_path / name, hit["evidence"]).get("earlier_c", {}).get("exported")

    assert last("lost", (STATION, False), (changed, True)) == "2026-01-01T00:00:00Z"
    assert last("bad", (STATION, True), (LOST, False)) is None
    # A check that failed says nothing about it, so what was kept stays.
    with monkeypatch.context() as patch:
        folder.exists() and last("failed", (STATION, False), (changed, True))
        patch.setattr(export_check, "for_search", lambda folder: 1 / 0)
        export(folder, changed, created="2026-03-01T00:00:00Z")
        search_index.add(tmp_path / "failed", folder)
    with search_index.opened(tmp_path / "failed") as db:
        assert db.execute("SELECT count(*) FROM doubt WHERE key = 'earlier:function:00101000'").fetchone() == (1,)
    assert last("back", (STATION, False), (changed, True), (STATION, False)) is None


def test_an_index_that_was_not_checked_takes_the_check_first(tmp_path, monkeypatch):
    """The SQLite file knows earlier C of a function that only the whole check finds cut."""
    folder, index, real = both(tmp_path / "e"), tmp_path / "index", export_check.for_search
    changed = [{**STATION[0], "decompiled": {**STATION[0]["decompiled"], "c": STATION[0]["decompiled"]["c"] + " "}}, *STATION[1:]]
    export(folder, changed, created=LATER)
    monkeypatch.setattr(export_check, "for_search", lambda folder: 1 / 0)
    search_index.add(index, folder)
    ghidra_sqlite.save(folder / "export.sqlite", folder)
    monkeypatch.setattr(export_source.File, "earlier_c", lambda file: iter([("function:00101000", "2026-01-01T00:00:00Z", "int old;")]))
    monkeypatch.setattr(export_check, "for_search", lambda folder: (
        lambda summary, found, absent: (summary, found | {"function:00101000": {"grade": "unusable", "reasons": ["cut_short"]}}, absent))(*real(folder)))
    assert search_index.add(index, folder)["state"] == "unchanged"
    hit = next(hit for hit in search_index.search(index, "readSensorValue")["hits"] if hit["name"] == "readSensorValue")
    assert search_index.evidence(index, hit["evidence"])["earlier_c"]["exported"] == "2026-01-01T00:00:00Z"


@pytest.mark.parametrize("text", ["{}", "[]", "[" * 100_000])
def test_a_file_with_a_strange_manifest_is_refused_by_its_code(tmp_path, text):
    folder = both(tmp_path / "exports/e")
    (folder / "manifest.json").write_text(text)
    with sqlite3.connect(folder / "export.sqlite") as db:
        db.execute("UPDATE program SET manifest = ?, snapshot = ?", (text, digest(folder)))
    db.close()
    with pytest.raises(search_index.Problem) as problem:
        search_jobs.submit(tmp_path / "index", tmp_path / "exports", "e")
    assert problem.value.code == "EXPORT_INVALID"


def test_c_that_was_cut_is_no_earlier_c_in_the_file(tmp_path, monkeypatch):
    folder, file, real = tmp_path / "e", tmp_path / "e/export.sqlite", ghidra_sqlite._judge

    def judged(db, *more):
        report = real(db, *more)
        db.execute("INSERT OR REPLACE INTO trust (function, grade) SELECT id, 'unusable' FROM record WHERE key = 'function:00101000'")
        return report

    with monkeypatch.context() as patch:
        patch.setattr(ghidra_sqlite, "_judge", judged)
        both(folder)
    for month in (2, 3):
        export(folder, LOST, created=f"2026-0{month}-01T00:00:00Z")
        ghidra_sqlite.save(file, folder)
        with ghidra_sqlite.opened(file) as db:
            assert db.execute("SELECT old_grade FROM change").fetchall() == [("unusable",)] and not db.execute("SELECT 1 FROM kept_c").fetchall()


def test_a_write_that_was_killed_asks_for_a_person(tmp_path):
    folder = only_file(tmp_path / "e")
    program = ("import os, sqlite3, sys; db = sqlite3.connect(sys.argv[1], isolation_level=None); db.execute('PRAGMA cache_size = 1'); "
               "db.execute('BEGIN'); db.execute('UPDATE record SET line = zeroblob(100000)'); os._exit(1)")
    subprocess.run([sys.executable, "-c", program, folder / "export.sqlite"])
    assert (folder / "export.sqlite-journal").stat().st_size
    with pytest.raises(export_check.CheckError, match="open the file once") as problem:
        export_check.check(folder)
    assert problem.value.code == "EXPORT_UNREADABLE"


def test_a_check_that_could_not_read_is_not_kept(tmp_path, monkeypatch):
    folder = only_file(tmp_path / "e")
    with monkeypatch.context() as patch:
        patch.setattr(export_source, "sound", locked)
        with pytest.raises(search_index.Problem) as problem:
            search_index.add(tmp_path / "index", folder)
        assert problem.value.code == "EXPORT_BUSY"
    assert search_index.add(tmp_path / "index", folder)["state"] == "added"
    assert search_index.collections(tmp_path / "index")[0]["check"]["verdict"] != "not_checked"


def test_a_kill_before_the_swap_keeps_the_proof_of_a_change(tmp_path, monkeypatch):
    file = both(tmp_path / "e") / "export.sqlite"
    with sqlite3.connect(file) as db:
        db.execute("UPDATE function SET name = 'other'")
    db.close()
    replace = ghidra_sqlite.os.replace

    def killed(source, target):
        if Path(target) == file:
            raise KeyboardInterrupt
        replace(source, target)

    with monkeypatch.context() as patch:
        patch.setattr(ghidra_sqlite.os, "replace", killed)
        with pytest.raises(KeyboardInterrupt):
            ghidra_sqlite.save(file, file.parent)
    assert not export_source.checksum_holds(file)
    ghidra_sqlite.save(file, file.parent)
    assert not wrong(file) and export_source.File(file).unproven()


def test_a_checksum_that_nobody_may_read_stops_nothing(tmp_path, monkeypatch):
    folder, read = only_file(tmp_path / "e"), Path.read_text

    def refused(path, *args, **options):
        if path.name.endswith(".sha256"):
            raise PermissionError(path)
        return read(path, *args, **options)

    before = export_check.check(folder)
    monkeypatch.setattr(Path, "read_text", refused)
    report = export_check.check(folder)
    assert report["damage"] == before["damage"] and any("with its checksum is not there or can't be read" in text for text in report["cannot_know"])


@pytest.mark.parametrize("size", [0, 100])
def test_a_cut_manifest_leaves_the_file(tmp_path, size):
    folder = both(tmp_path / "e")
    (folder / "manifest.json").write_bytes((folder / "manifest.json").read_bytes()[:size])
    source = export_source.find(folder)
    assert (source.form, source.other["state"]) == ("sqlite", "unclear")        # The sample has no checkpoint that says more.
    assert search_index.add(tmp_path / "index", folder)["state"] == "added"


def test_search_reads_parts_that_are_links(tmp_path):
    folder = export(tmp_path / "e")
    part = next((folder / "records").iterdir())
    part.rename(tmp_path / "store")
    part.symlink_to(tmp_path / "store")
    assert search_index.add(tmp_path / "index", folder)["state"] == "added"


def test_notes_that_could_not_be_read_are_read_later(tmp_path, monkeypatch):
    folder, index = both(tmp_path / "e", [{**STATION[0], "decompiled": {**STATION[0]["decompiled"], "c": "void f(void) { g(\"\ud800\"); }"}}, *STATION[1:]]), tmp_path / "index"
    export(folder, LOST, created=LATER)
    ghidra_sqlite.save(folder / "export.sqlite", folder)
    real = export_source.File.earlier_c
    monkeypatch.setattr(export_source.File, "earlier_c", locked_notes)
    search_index.add(index, folder)
    assert search_index.file_is_new(index, folder, digest(folder))
    monkeypatch.setattr(export_source.File, "earlier_c", real)
    search_index.add(index, folder)
    assert not search_index.file_is_new(index, folder, digest(folder))
    hit = next(hit for hit in search_index.search(index, "readSensorValue")["hits"] if hit["name"] == "readSensorValue")
    old = search_index.evidence(index, hit["evidence"], field="earlier.c")
    assert "ud800" in json.dumps(old, ensure_ascii=False).encode().decode()      # A client can be sent it.


def test_a_file_that_is_being_written_is_not_taken_for_a_copy(tmp_path):
    folder = only_file(tmp_path / "e")
    file = folder / "export.sqlite"
    # The header is written before the file grows. Another process has to do it: closing a file ends all locks that a process has on it.
    writer = ("import os, sqlite3, sys; db = sqlite3.connect(sys.argv[1], isolation_level=None); db.execute('BEGIN EXCLUSIVE'); "
              "os.pwrite(os.open(sys.argv[1], os.O_RDWR), (1 << 20).to_bytes(4, 'big'), 28); print('ready', flush=True); sys.stdin.read()")
    with subprocess.Popen([sys.executable, "-c", writer, file], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        assert process.stdout.readline() == b"ready\n"
        with pytest.raises(export_source.Trouble) as problem:
            export_source.find(folder)
        assert type(problem.value) is export_source.Trouble
        process.kill()
    with pytest.raises(export_source.Partial):
        export_source.find(folder)


def test_wal_mode_in_a_folder_that_may_not_be_written_asks_for_a_person(tmp_path, monkeypatch):
    file = only_file(tmp_path / "e") / "export.sqlite"
    with contextlib.closing(sqlite3.connect(file)) as db:
        db.execute("PRAGMA journal_mode = WAL")
    failed = sqlite3.OperationalError("unable to open database file")
    failed.sqlite_errorcode = sqlite3.SQLITE_CANTOPEN
    assert type(export_source.trouble(file, failed)) is export_source.Trouble
    monkeypatch.setattr(export_source.os, "access", lambda *_: False)
    assert isinstance(export_source.trouble(file, failed), export_source.Stuck)


@pytest.mark.parametrize("code", (sqlite3.SQLITE_NOMEM, sqlite3.SQLITE_IOERR_GETTEMPPATH, None))
def test_too_little_room_for_the_check_does_not_keep_an_export_out(tmp_path, monkeypatch, code):
    def small(*_, **__):
        failed = sqlite3.OperationalError("no room") if code else OSError(28, "No space left on device")
        failed.sqlite_errorcode = code
        raise failed

    folder = only_file(tmp_path / "e")
    monkeypatch.setattr(export_source, "sound", small)
    assert search_index.add(tmp_path / "index", folder)["state"] == "added"
    assert search_index.collections(tmp_path / "index")[0]["check"]["verdict"] == "not_checked"


def test_no_room_for_the_checksum_leaves_no_wrong_one(tmp_path, monkeypatch):
    file = both(tmp_path / "e") / "export.sqlite"
    with sqlite3.connect(file) as db:
        db.execute("UPDATE function SET name = 'other'")
    db.close()
    real = os.open

    def full(path, *rest, **named):
        if str(path).endswith(".sha256.new"):
            raise OSError(28, "No space left on device")
        return real(path, *rest, **named)

    monkeypatch.setattr(ghidra_sqlite.os, "open", full)
    ghidra_sqlite.save(file, file.parent)
    assert not wrong(file) and not (file.parent / "export.sqlite.sha256").exists()


def locked_notes(_):
    raise export_source.Trouble("export.sqlite cannot be read now")


def test_the_check_of_the_file_leaves_out_the_word_index_where_sqlite_cannot_read_it(tmp_path, monkeypatch):
    file = both(tmp_path / "e") / "export.sqlite"
    monkeypatch.setattr(export_source.sqlite3, "sqlite_version_info", (3, 45, 0))
    asked = []
    with export_source.File(file).opened() as db:
        db.set_trace_callback(asked.append)
        assert export_source.sound(db)
    asked = [text for text in asked if "integrity_check" in text]
    assert len(asked) > 20 and "PRAGMA integrity_check('record')" in asked and "PRAGMA integrity_check('words')" not in asked


def test_a_small_file_does_not_fill_the_memory(tmp_path):
    file = both(tmp_path / "e") / "export.sqlite"
    source = export_source.File(file)
    part = source.manifest["parts"][0]
    assert list(source.lines(part, 1 << 20))
    with pytest.raises(export_source.SourceError, match="larger"):
        list(source.lines(part, 100))
    with pytest.raises(export_source.SourceError, match="larger"):
        export_source.inflate(zlib.compress(bytes(10_000)), 5_000)


def test_a_file_with_the_tables_before_keeps_its_history(tmp_path):
    folder, file = both(tmp_path / "e"), tmp_path / "e/export.sqlite"
    export(folder, FILLED, created=LATER)
    ghidra_sqlite.save(file, folder)
    with sqlite3.connect(file) as db:
        runs = db.execute("SELECT * FROM export_run").fetchall(), [(*row[:-1], None) for row in db.execute("SELECT * FROM change")]
        for name, in db.execute("SELECT name FROM sqlite_master WHERE type = 'view'").fetchall():
            db.execute(f"DROP VIEW {name}")
        db.executescript("DROP TABLE earlier_c; ALTER TABLE program RENAME TO p; CREATE TABLE program AS SELECT "
                         "name, file_name, language, compiler, image_base, created, ghidra, manifest, snapshot, sha256, size, server, repository, program_path, "
                         "revision, analysis_timed_out, operations, 1 AS rules, verdict, headline, report FROM p; DROP TABLE p; CREATE TABLE c AS SELECT "
                         "run, kind, key, what, markup, person, old_name, new_name, old_source, new_source, old FROM change; "
                         "DROP TABLE change; ALTER TABLE c RENAME TO change; PRAGMA user_version = 3;")
    db.close()
    (folder / "export.sqlite.sha256").unlink()
    assert export_source.find(folder).copy.version == 3 and not wrong(file)
    assert ghidra_sqlite.save(file, folder)["kept"] == len(STATION)
    with ghidra_sqlite.opened(file) as db:
        assert (db.execute("SELECT * FROM export_run").fetchall(), db.execute("SELECT * FROM change").fetchall()) == runs and runs[1]
        assert db.execute("SELECT rules FROM program").fetchone() == (ghidra_sqlite.RULES,)
