"""What the search server keeps over a restart, a crash and a damaged index, and who may use an index on a network drive."""

import asyncio
import contextlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commands import index_owner, mcp_http, search_http, search_index, search_jobs  # noqa: E402
from containers.export_sample import export, function  # noqa: E402
from tests import answers  # noqa: E402

PROGRAM = "station@" + "a" * 12


def pump(number):
    return function(f"pump_{number:04}", f"{0x100000 + 16 * number:08x}", code=f"int pump_{number:04}(void) {{ return valve_{number}(); }}")


@pytest.fixture
def saves(monkeypatch):
    """An import that is saved at every chance."""
    monkeypatch.setattr(search_index, "SAVE_SECONDS", 0)
    monkeypatch.setattr(search_index, "YIELD_SECONDS", 0)


def killed(tmp_path, at, body):
    """Run an import in a process of its own that is killed when it is at this record or file."""
    code = f"""
import os, signal, sys
from pathlib import Path
sys.path.insert(0, {str(ROOT)!r})
from commands import search_index, search_jobs
search_index.SAVE_SECONDS = search_index.YIELD_SECONDS = 0
def progress(done, **more):
    if done == {at} and more.get("step", "").startswith("Reading"):
        os.kill(os.getpid(), signal.SIGKILL)
index, here = Path({str(tmp_path / 'index.sqlite')!r}), Path({str(tmp_path)!r})
{body}
"""
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert done.returncode == -signal.SIGKILL, done.stderr


def state(index):
    """Everything that the index says, without the numbers that depend on the order of the work."""
    with sqlite3.connect(index) as db:
        return [db.execute(question).fetchall() for question in (
            "SELECT p.name, r.kind, r.key, r.name, r.address, hex(r.digest) FROM record r JOIN program p ON p.id = r.program ORDER BY 1, 2, 3",
            "SELECT name, type, revision, created, manifest, details FROM program ORDER BY name",
            "SELECT t.hash, r.key FROM term t JOIN record r ON r.id = t.record ORDER BY 1, 2", "SELECT s.first, r.key FROM span s JOIN record r ON r.id = s.record ORDER BY 1, 2",
            "SELECT path, digest, problem FROM file ORDER BY path", "SELECT words, path FROM unread ORDER BY path")]


def test_a_killed_import_of_a_program_goes_on_and_nobody_sees_half_of_it(tmp_path, saves):
    index, folder = tmp_path / "index.sqlite", export(tmp_path / "big", [pump(number) for number in range(2500)])
    killed(tmp_path, 2000, "search_index.add(index, here / 'big', progress)")
    with sqlite3.connect(index) as db:
        kept, = db.execute("SELECT count(*) FROM record").fetchone()
        digest, = db.execute("SELECT hex(digest) FROM record LIMIT 1").fetchone()
    assert 1000 <= kept <= 2000
    assert search_index.collections(index) == [] and search_index.search(index, "pump_0007")["hits"] == []
    assert search_index.search(index, "valve_7")["hits"] == [] and search_index.search(index, "0x100070")["hits"] == []
    with pytest.raises(search_index.Problem, match="EVIDENCE_UNKNOWN"):
        search_index.evidence(index, f"{PROGRAM}#{digest[:16].lower()}")
    with pytest.raises(search_index.Problem, match="COLLECTION_UNKNOWN"):
        search_index.search(index, "pump_0007", collection="station")
    told = []
    result = search_index.add(index, folder, lambda done, **more: told.append((done, more)))
    assert (result["state"], result["added"], result["kept"], result["updated"], result["removed"]) == ("added", 2500 - kept, kept, 0, 0)
    assert [hit["name"] for hit in search_index.search(index, "valve_7")["hits"]] == ["pump_0007"]
    assert {more["step"] for _, more in told if "step" in more} == {"Reading the records", "Checking the whole export", "Finishing"}
    assert any(more.get("saved") for _, more in told)
    # Word for word what an import without a restart gives.
    other = tmp_path / "other/index.sqlite"
    other.parent.mkdir()
    search_index.add(other, folder)
    assert state(index) == state(other) and search_index.fault(index) is None


def test_an_export_that_changes_during_its_import_is_right_in_the_end(tmp_path, saves):
    """Such as by --fill-gaps, which writes some functions again and then the manifest."""
    index = tmp_path / "index.sqlite"
    folder = export(tmp_path / "big", [pump(number) for number in range(2500)])
    killed(tmp_path, 2000, "search_index.add(index, here / 'big', progress)")
    rows = [pump(number) for number in range(2499)]
    rows[3] = function("pump_0003", "00100030", code="int pump_0003(void) { return repaired(); }")
    for path in sorted(folder.rglob("*"), reverse=True):
        path.unlink() if path.is_file() else path.rmdir()
    export(folder, rows)
    result = search_index.add(index, folder)
    assert (result["updated"], result["removed"]) == (1, 0) and search_index.search(index, "valve_3")["matched"] == "all_words"
    assert [hit["name"] for hit in search_index.search(index, "repaired")["hits"]] == ["pump_0003"]
    assert search_index.search(index, "pump_2499")["hits"] == [] and search_index.search(index, "valve_3")["hits"] == []


FILES = """
listed = {f"f{n}.c": f"digest {n}" for n in range(200)}
def read(names):
    for name in names:
        yield name, f"int tank_{name[1:-2]}(void)\\n{{\\n    return 1;\\n}}\\n".encode()
details = {"collection": "code", "type": "repository", "commit": "c" * 40, "missing": {}}
others = {f"x{n}.bin": f"other {n}" for n in range(120)}
def peek(names):
    for name in names:
        yield name, f"secret word {name}".encode()
"""


def test_a_killed_import_of_a_repository_goes_on(tmp_path, saves):
    index, given = tmp_path / "index.sqlite", {}
    killed(tmp_path, 150, FILES + "search_index.add_files(index, details, 'd' * 64, listed, read, progress, others, peek)")
    exec(FILES, given)
    assert search_index.collections(index) == [] and search_index.search(index, "tank_7")["hits"] == []
    asked = []

    def read(names):
        asked.extend(names)
        return given["read"](names)
    result = search_index.add_files(index, dict(given["details"]), "d" * 64, given["listed"], read, others=given["others"], peek=given["peek"])
    assert result["state"] == "added" and 0 < len(asked) <= 100 and result["files_kept"] == 200 - len(asked)
    other = tmp_path / "other/index.sqlite"
    other.parent.mkdir()
    search_index.add_files(other, dict(given["details"]), "d" * 64, given["listed"], given["read"], others=given["others"], peek=given["peek"])
    assert state(index) == state(other)


def test_a_restart_is_counted_and_only_a_crash_without_progress_is_an_attempt(tmp_path, capsys):
    index = tmp_path / "index.sqlite"
    export(tmp_path / "exports/station")
    search_jobs.scan(index, tmp_path / "exports")

    def attempts(**values):
        with search_jobs._opened(index) as db:
            db.execute("UPDATE job SET state = 'running'" + "".join(f", {name} = {value}" for name, value in values.items()))
        search_jobs.cut_off(index, crashed=True)
        with search_jobs._opened(index) as db:
            return db.execute("SELECT attempts, state, saved FROM job").fetchone()
    assert attempts() == (1, "queued", 0) and attempts() == (2, "queued", 0) and attempts(saved=1, done=5) == (0, "queued", 0)
    assert "cut off at 5 of" in capsys.readouterr().err
    job, = search_jobs.jobs(index)
    assert job["interrupted"]["times"] == 3 and job["interrupted"]["last"]
    search_jobs.work(index, tmp_path / "exports")
    job, = search_jobs.jobs(index)
    assert (job["state"], job["step"]) == ("done", None) and job["began"]


def test_what_nobody_will_finish_is_taken_out(tmp_path, saves):
    index, folder = tmp_path / "index.sqlite", export(tmp_path / "exports/big", [pump(number) for number in range(2500)])
    killed(tmp_path, 2000, "search_index.add(index, here / 'exports/big', progress)")
    search_jobs.scan(index, tmp_path / "exports")
    search_jobs.tidy(index)
    with sqlite3.connect(index) as db:
        assert db.execute("SELECT count(*) FROM record").fetchone()[0] >= 1000      # Its job still waits.
    (folder / "manifest.json").unlink()
    with search_jobs._opened(index) as db:
        db.execute("DELETE FROM job")
    search_jobs.tidy(index)
    with sqlite3.connect(index) as db:
        assert [db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("record", "program", "term", "span")] == [0] * 4


def test_an_older_list_of_imports_keeps_its_jobs(tmp_path):
    with sqlite3.connect(tmp_path / "jobs.sqlite") as db:
        db.execute("CREATE TABLE job (id TEXT PRIMARY KEY, type TEXT NOT NULL, source TEXT NOT NULL, collection TEXT, revision INTEGER, exported TEXT NOT NULL, "
                   "state TEXT NOT NULL, done INTEGER NOT NULL, total INTEGER NOT NULL, result TEXT, error TEXT, updated TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)")
        db.execute("INSERT INTO job VALUES ('1', 'program', 'e', 'c', NULL, '', 'done', 5, 5, NULL, NULL, '', 0)")
        db.execute("PRAGMA user_version = 3")
    job, = search_jobs.jobs(tmp_path / "index.sqlite")
    assert (job["job"], job["state"], job["step"], job["interrupted"]) == ("1", "done", None, None)


@pytest.mark.parametrize("damage", ["page", "record", "nonsense"])
def test_a_damaged_index_is_noticed_and_made_again(tmp_path, damage):
    index, exports = tmp_path / "index.sqlite", tmp_path / "exports"
    export(exports / "station", [pump(number) for number in range(300)])

    def look():
        search_jobs.examine(index)
        search_jobs.settle(index)
        search_jobs.scan(index, exports)
        search_jobs.work(index, exports)
        search_jobs.settle(index)
    look()
    good = search_index.search(index, "pump_0007")["hits"][0]
    if damage == "record":
        with sqlite3.connect(index) as db:
            db.execute("UPDATE record SET body = CAST(substr(body, 1, 40) || x'00000000' || substr(body, 45) AS BLOB)")
    elif damage == "nonsense":
        index.write_bytes(b"no database" * 1000)
    else:
        with sqlite3.connect(index) as db:
            size, = db.execute("PRAGMA page_size").fetchone()
        data = bytearray(index.read_bytes())
        for page in range(2, len(data) // size):
            data[page * size:page * size + 200] = b"\xff" * 200
        index.write_bytes(data)
    with pytest.raises(search_index.Problem, match="INDEX_DAMAGED"):
        search_index.evidence(index, good["evidence"])
    assert search_index.doubted(index)
    look()
    assert search_index.search(index, "pump_0007")["hits"][0] == good and not search_index.doubted(index)
    assert search_jobs.made_again(index) and (tmp_path / "damaged-index.sqlite").exists()


def test_a_doubt_about_a_good_index_changes_nothing(tmp_path):
    index = tmp_path / "index.sqlite"
    export(tmp_path / "exports/station")
    search_jobs.scan(index, tmp_path / "exports")
    search_jobs.work(index, tmp_path / "exports")
    before = index.read_bytes()
    search_index.doubt(index, "stopped")
    search_jobs.examine(index)
    assert index.read_bytes() == before and not search_index.doubted(index) and not search_jobs.made_again(index)


def test_opening_evidence_does_not_walk_all_records(tmp_path):
    """It would take over a minute on a slow drive."""
    index = tmp_path / "index.sqlite"
    search_index.add(index, export(tmp_path / "station", [pump(number) for number in range(50)]))
    asked = []
    evidence = search_index.search(index, "pump_0007")["hits"][0]["evidence"]
    connect = sqlite3.connect

    def traced(*args, **options):
        db = connect(*args, **options)
        db.set_trace_callback(asked.append)
        return db
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sqlite3, "connect", traced)
        search_index.evidence(index, evidence)
    question, = [text for text in asked if "r.digest >=" in text]
    with connect(index) as db:
        plan = " ".join(row[3] for row in db.execute(f"EXPLAIN QUERY PLAN {question}"))
    assert "record_digest" in plan and "SCAN record" not in plan and "SCAN r " not in plan


# How a server ended, and what the next one says

def ask(service, name, arguments):
    return answers.check(asyncio.run(service.call(name, arguments)))


def test_after_a_hang_everybody_hears_of_the_restart_and_the_question_is_refused(tmp_path, monkeypatch):
    index = tmp_path / "index.sqlite"
    export(tmp_path / "exports/station")
    search_jobs.scan(index, tmp_path / "exports")
    search_jobs.work(index, tmp_path / "exports")
    first = index_owner.Run(tmp_path)
    first.begin()
    assert first.restarted is None and first.notice() is None
    asked = {"query": "sensor", "kind": "program"}
    first.hangs([("search", 61.2, mcp_http.question("search", asked))])
    first._writer.join()
    first.ended()       # It was killed, but some of it still ran.
    second = index_owner.Run(tmp_path)
    second.begin()
    service = search_http.Service(index, tmp_path / "exports", run=second)
    for name, arguments in (("collection_status", {}), ("search", {"query": "sensor"})):
        assert "1 call of search did not end" in ask(service, name, arguments)["data"]["server_restarted"]
    refused = ask(service, "search", asked)["error"]
    assert (refused["code"], refused["retry"]) == ("QUESTION_GIVEN_UP", "no") and "stop and tell it this now" in refused["message"]
    assert "server_restarted" in refused
    assert asyncio.run(service.details())["last_restart"]["tools"] == ["search"]
    assert "sensor" not in (tmp_path / "last-run.json").read_text()
    monkeypatch.setattr(index_owner, "TOLD_SECONDS", 0)
    assert ask(service, "search", asked)["error"] is None and "server_restarted" not in ask(service, "collection_status", {})["data"]
    second.ended()
    third = index_owner.Run(tmp_path)
    third.begin()
    assert third.restarted is None


def test_a_start_of_the_machine_is_noted_but_not_told_to_agents(tmp_path, monkeypatch):
    index_owner.Run(tmp_path).begin()
    monkeypatch.setattr(index_owner, "boot", lambda: "later")
    run = index_owner.Run(tmp_path)
    run.begin()
    assert run.other_boot and "machine" in run.restarted["reason"] and run.notice() is None


@pytest.fixture
def quick(monkeypatch):
    for name, seconds in (("BEAT_SECONDS", 0.05), ("DEAD_SECONDS", 1), ("SETTLE_SECONDS", 0.05)):
        monkeypatch.setattr(index_owner, name, seconds)


def mark(folder, boot, beat=1):
    (folder / "in-use.json").write_text(json.dumps({"name": "theirs", "boot": boot, "beat": beat}))


def test_a_second_machine_waits_and_takes_over_when_the_first_one_stops(tmp_path, quick):
    stop = threading.Event()

    def theirs():
        beat = 0
        while not stop.is_set():
            beat += 1
            mark(tmp_path, "another", beat)
            time.sleep(0.02)
    other = threading.Thread(target=theirs)
    other.start()
    guard = index_owner.Guard(tmp_path)
    mine = threading.Thread(target=guard.take, daemon=True)
    try:
        time.sleep(0.02)
        mine.start()
        time.sleep(0.6)
        assert guard.state == "theirs"
        service = search_http.Service(tmp_path / "index.sqlite", tmp_path, guard=guard)
        assert ask(service, "search", {"query": "x"})["error"]["code"] == "INDEX_IN_USE"
        assert asyncio.run(service.details())["problem"]["code"] == "INDEX_IN_USE"
    finally:
        stop.set()
        other.join()
    mine.join(10)
    assert guard.state == "mine"
    guard.leave()
    assert not (tmp_path / "in-use.json").exists()


@pytest.mark.parametrize("boot, age, seconds", [("same", 0, 0.5), ("earlier", 100, 0.5), ("earlier", 0, 3)])
def test_nobody_is_locked_out_after_a_crash_of_the_same_machine(tmp_path, quick, monkeypatch, boot, age, seconds):
    monkeypatch.setattr(index_owner, "boot", lambda: "same")
    mark(tmp_path, boot)
    then = time.time() - age
    os.utime(tmp_path / "in-use.json", (then, then))
    guard, began = index_owner.Guard(tmp_path), time.monotonic()
    guard.take()
    assert guard.state == "mine" and time.monotonic() - began < seconds
    guard.leave()


def test_the_setup_and_the_server_know_the_same_network_drives():
    text = (ROOT / "scripts/first_run.py").read_text()
    assert next(line for line in text.splitlines() if line.startswith("SHARES = ")) == next(
        line for line in (ROOT / "commands/index_owner.py").read_text().splitlines() if line.startswith("SHARES = "))


def test_names_that_take_too_long_do_not_take_the_words_with_them(tmp_path, monkeypatch):
    index = tmp_path / "index.sqlite"
    folder = export(tmp_path / "station", [pump(1), pump(2)])
    search_index.add(index, folder)
    whole = search_index.search(index, "pump")
    assert not whole["names_incomplete"] and {hit["match"] for hit in whole["hits"]} == {"name"}

    def deadline(db, seconds):
        # With this, SQLite ends the question that follows by itself.
        db.set_progress_handler((lambda: 1) if seconds == search_index.NAMES_SECONDS else None, 1)

    monkeypatch.setattr(search_index, "_deadline", deadline)
    late = search_index.search(index, "pump")
    assert late["names_incomplete"] and len(late["hits"]) == 2 and {hit["match"] for hit in late["hits"]} == {"words"}


def test_a_check_that_needs_too_much_memory_does_not_keep_the_program_out(tmp_path):
    """The system then kills the process, at the same place each time."""
    index = tmp_path / "index.sqlite"
    export(tmp_path / "exports/station")
    search_jobs.scan(index, tmp_path / "exports")
    body = f"""
def check(folder, progress):
    progress(1, 5)
    os.kill(os.getpid(), signal.SIGKILL)
search_index.export_check.for_search = check
search_jobs.cut_off(index, crashed=True)
search_jobs.work(index, {str(tmp_path / "exports")!r})"""
    killed(tmp_path, -1, body)
    search_jobs.cut_off(index, crashed=True)      # That one had saved what it read.
    killed(tmp_path, -1, body.replace("search_jobs.cut_off(index, crashed=True)", ""))
    search_jobs.cut_off(index, crashed=True)
    search_jobs.work(index, tmp_path / "exports")
    job, = search_jobs.jobs(index)
    assert job["state"] == "done"
    assert search_index.collections(index)[0]["check"]["verdict"] == "not_checked"


def test_a_second_import_of_the_same_program_takes_over_and_the_first_one_ends(tmp_path, saves, monkeypatch):
    """Two people can start one, for an index of their own. What is whole in the end is what one of the exports has."""
    index, first = tmp_path / "index.sqlite", export(tmp_path / "one", [pump(number) for number in range(1500)])
    second = export(tmp_path / "two", [pump(number) for number in range(300)], created="2026-12-30T00:00:00Z")
    begun, result = [], []

    def progress(done, **more):
        if done == 500 and not begun:
            begun.append(True)
            search_index._Saver.look = lambda self: None     # The other one takes its place here, and this one goes on after it.
            code = f"""
import sys, time
from pathlib import Path
sys.path.insert(0, {str(ROOT)!r})
from commands import search_index
here, check = Path({str(tmp_path)!r}), search_index._checked
def checked(*asked):
    (here / "half").touch()
    until = time.monotonic() + 60
    while not (here / "ended").exists() and time.monotonic() < until:
        time.sleep(0.01)
    return check(*asked)
search_index._checked = checked
search_index.add(Path({str(index)!r}), Path({str(second)!r}))"""
            thread = threading.Thread(target=lambda: result.append(subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)))
            begun.append(thread)
            thread.start()

    def checked(*asked):
        """The first one lets go of the index here. However slowly the other one starts, it gets its turn."""
        until = time.monotonic() + 60
        while not (tmp_path / "half").exists() and time.monotonic() < until:
            time.sleep(0.01)
        return check(*asked)

    check, look = search_index._checked, search_index._Saver.look
    monkeypatch.setattr(search_index, "_checked", checked)
    try:
        with pytest.raises(search_index.Problem) as problem:
            search_index.add(index, first, progress)
    finally:
        search_index._Saver.look = look
        (tmp_path / "ended").touch()
    begun[1].join()
    assert problem.value.code == "SOURCE_CHANGED" and result[0].returncode == 0, result[0].stderr
    assert "goes on in the place" in search_index.MESSAGES["SOURCE_CHANGED"]
    whole = tmp_path / "whole.sqlite"
    search_index.add(whole, second)
    assert state(index) == state(whole)


def test_a_doubt_from_the_old_index_does_not_touch_the_new_one(tmp_path):
    index = tmp_path / "index.sqlite"
    search_jobs.scan(index, tmp_path)
    search_index.add(index, export(tmp_path / "one"))
    old = index.stat().st_ino
    with sqlite3.connect(index) as db:
        db.execute("UPDATE record SET body = x'00'")
    search_index.doubt(index, "record", old)
    search_jobs.examine(index)
    assert (tmp_path / "damaged-index.sqlite").stat().st_ino == old and search_index.collections(index) == []
    search_index.doubt(index, "record", old)      # by a search that had it open all the time
    assert search_index.doubted(index) is None
    (tmp_path / search_index.DOUBTED).write_text(f"record {old}")       # A stop came before the note was taken away.
    now = index.stat().st_ino
    search_jobs.examine(index)
    assert index.stat().st_ino == now
    with sqlite3.connect(tmp_path / "damaged-index.sqlite") as db:
        assert db.execute("SELECT count(*) FROM program").fetchone()[0] == 1
    # A record in doubt that is fine after all does not cost the index.
    search_index.doubt(index, "record", now)
    assert search_index.doubted(index) == "record"
    search_jobs.examine(index)
    assert index.stat().st_ino == now and search_index.doubted(index) is None


def test_a_server_that_waits_or_recovers_leaves_the_note_right(tmp_path):
    note = tmp_path / "last-run.json"
    note.write_text(json.dumps({"boot": "before"}))
    index_owner.Run(tmp_path).ended()         # It never had the folder.
    assert json.loads(note.read_text())["boot"] == "before"
    run = index_owner.Run(tmp_path)
    run.begin()
    run.hangs([("search", 50, "x")])
    run.hangs([])         # The drive answers again.
    run._writer.join(5)
    assert "hangs" not in json.loads(note.read_text())
    run.ended()
    assert not note.exists()


def test_a_server_whose_start_fails_on_a_network_drive_ends(tmp_path):
    """It must not wait for ever without the process that fills the index."""
    (tmp_path / "exports").mkdir()
    (tmp_path / "index").mkdir()
    (tmp_path / "token").write_text("t" * 40)
    code = f"""
import sys
sys.path.insert(0, {str(ROOT)!r})
from commands import index_owner, search_http, search_index
index_owner.shared = lambda folder: True
index_owner.SETTLE_SECONDS = 0
def full(*_, **__):
    raise search_index.Problem("INDEX_FULL")
search_index.opened = full
sys.exit(search_http.main(["--serve", "--port", "0", "--exports", {str(tmp_path / "exports")!r}, "--index", {str(tmp_path / "index/index.sqlite")!r}, "--token-file", {str(tmp_path / "token")!r}]))
"""
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=40)
    assert done.returncode == 1 and "INDEX_FULL" in done.stderr


def test_a_file_without_tables_is_filled_again(tmp_path):
    """A power cut can leave one on a network drive."""
    index = tmp_path / "index.sqlite"
    export(tmp_path / "exports/station")
    search_jobs.scan(index, tmp_path / "exports")
    index.write_bytes(b"")
    search_index.doubt(index, "stopped")
    search_jobs.examine(index)
    search_jobs.settle(index)
    search_jobs.scan(index, tmp_path / "exports")
    search_jobs.work(index, tmp_path / "exports")
    assert search_index.doubted(index) is None and len(search_index.collections(index)) == 1


def test_who_takes_out_half_a_program_ends_its_import(tmp_path, saves, monkeypatch):
    index, folder = tmp_path / "index.sqlite", export(tmp_path / "one", [pump(number) for number in range(1000)])
    real, dropped = search_index.time.sleep, []

    def drop(seconds):
        if not dropped:
            dropped.append(True)
            # It has begun to take the program out and lets others write in between.
            with search_index.opened(index, write=True) as db, search_index.transaction(db):
                search_index._own(db, db.execute("SELECT id FROM program").fetchone()[0])
                db.execute("DELETE FROM record WHERE id < 20")
        real(0)
    monkeypatch.setattr(search_index.time, "sleep", drop)
    with pytest.raises(search_index.Problem) as problem:
        search_index.add(index, folder)
    assert problem.value.code == "SOURCE_CHANGED" and search_index.collections(index) == []


@pytest.mark.parametrize("where", ["before", "during"])
def test_a_machine_that_was_away_too_long_ends_its_server(tmp_path, quick, monkeypatch, where):
    guard, now, ended = index_owner.Guard(tmp_path), [0], []
    monkeypatch.setattr(index_owner, "_clock", lambda: now[0])
    monkeypatch.setattr(index_owner, "_read", lambda path: now.__setitem__(0, 100) if where == "before" else {"name": guard._name})
    monkeypatch.setattr(guard, "_mark", lambda: ended.append("mark") or now.__setitem__(0, 100))
    guard.on_end = lambda: ended.append("indexer")

    class Left(BaseException):
        pass

    def leave(code):
        ended.append(code)
        raise Left
    monkeypatch.setattr(index_owner.os, "_exit", leave)
    guard.state = "mine"
    with pytest.raises(Left):
        guard._keep()
    assert ended == (["indexer", 1] if where == "before" else ["mark", "indexer", 1])


@pytest.mark.parametrize("half", [False, True])
def test_ranking_does_not_read_the_text_of_each_hit(tmp_path, half):
    """With millions of records, a common word would otherwise read gigabytes."""
    index = tmp_path / "index.sqlite"
    search_index.add(index, export(tmp_path / "one", [pump(number) for number in range(20)]))
    asked = []
    with_facts = search_index.search(index, "return pump")
    with sqlite3.connect(index) as db:      # Something half finished is hidden, which goes another way.
        if half:
            db.execute("INSERT INTO program (name, type, created, manifest, details) VALUES ('half', 'program', '', '', '{}')")
    with search_index.opened(index) as db:
        search_index.seen(db)
        for row in db.execute(f"EXPLAIN QUERY PLAN SELECT r.kind, r.address FROM {search_index._with_records(db)} WHERE words MATCH 'pump' AND r.program = 1"):
            asked.append(row[3])
    assert any("COVERING INDEX record_facts" in row for row in asked)
    # An index from before gives the same answers, and gets it from the server.
    with sqlite3.connect(index) as db:
        db.execute("DROP INDEX record_facts")
    assert search_index.search(index, "return pump")["hits"] == with_facts["hits"] and with_facts["hits"]
    search_index.prepare(index)
    with sqlite3.connect(index) as db:
        assert db.execute("SELECT 1 FROM sqlite_master WHERE name = 'record_facts'").fetchone()


def test_the_sample_of_a_program_does_not_read_all_of_its_functions(tmp_path):
    index = tmp_path / "index.sqlite"
    search_index.add(index, export(tmp_path / "one", [pump(number) for number in range(20)]))
    ask = "SELECT id FROM record WHERE program = 1 AND kind = 'function' ORDER BY digest LIMIT 4"
    with sqlite3.connect(index) as db:
        first = db.execute(ask).fetchall()
        assert len(first) == 4 and "COVERING INDEX record_kind" in db.execute("EXPLAIN QUERY PLAN " + ask).fetchone()[3]
        db.execute("DROP INDEX record_kind")
        assert db.execute(ask).fetchall() == first
    search_index.prepare(index)
    with sqlite3.connect(index) as db:
        assert "COVERING INDEX record_kind" in db.execute("EXPLAIN QUERY PLAN " + ask).fetchone()[3]


def test_each_damaged_block_of_the_words_is_noticed(tmp_path):
    index = tmp_path / "index.sqlite"
    search_index.add(index, export(tmp_path / "one", [pump(number) for number in range(400)]))
    search_index.add(index, export(tmp_path / "two", [pump(number) for number in range(30)], name="two"))
    search_index.remove(index, "station@" + "a" * 12)
    assert search_index.fault(index) is None
    with sqlite3.connect(index) as db:
        blocks = db.execute("SELECT id, block FROM words_data").fetchall()
    assert {1, 10} < {number for number, _ in blocks}
    for number, block in blocks:
        for statement, values in (("DELETE FROM words_data WHERE id = ?", (number,)),
                                  ("UPDATE words_data SET block = zeroblob(length(block)) WHERE id = ?", (number,))):
            with contextlib.closing(sqlite3.connect(index)) as db, db:
                db.execute(statement, values)
            assert search_index.fault(index), (number, statement)
            with contextlib.closing(sqlite3.connect(index)) as db, db:
                db.execute("REPLACE INTO words_data (id, block) VALUES (?, ?)", (number, block))
    assert search_index.fault(index) is None


def test_the_numbers_of_the_word_index():
    assert search_index._varints(bytes((5, 0x83, 0x10, 0))) == [5, 400, 0]
    assert search_index._varints(b"\xff" * 9) == [2**64 - 1]


def test_writes_beside_the_check_do_not_make_an_index_damaged(tmp_path):
    index = tmp_path / "index.sqlite"
    search_index.add(index, export(tmp_path / "one", [pump(number) for number in range(200)]))
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r}); from commands import search_index\nwhile True: print(search_index.fault({str(index)!r}), flush=True)"
    with subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True) as check:
        said = [check.stdout.readline().strip()]        # It can take a while to start.
        for size in range(1, 25):
            search_index.add(index, export(tmp_path / f"e{size}", [pump(number) for number in range(size)], name=f"p{size}"))
        check.terminate()
        said += check.stdout.read().split("\n")[:-1]
    assert set(said) == {"None"}


def test_what_makes_searches_quick_may_fail(tmp_path, monkeypatch, capsys):
    def full(_):
        raise search_index.Problem("INDEX_FULL")
    monkeypatch.setattr(search_index, "prepare", full)
    search_jobs._prepare(tmp_path / "index.sqlite")
    assert "INDEX_FULL" in capsys.readouterr().err


def test_a_program_that_became_whole_meanwhile_is_not_dropped(tmp_path, monkeypatch):
    index = tmp_path / "index.sqlite"
    search_index.add(index, export(tmp_path / "one", [pump(1)]))
    with sqlite3.connect(index) as db:
        manifest = db.execute("SELECT manifest FROM program").fetchone()[0]
        db.execute("UPDATE program SET manifest = ''")
    real = search_index.transaction

    def late(db):
        with sqlite3.connect(index) as other:
            other.execute("UPDATE program SET manifest = ?", (manifest,))
        return real(db)
    monkeypatch.setattr(search_index, "transaction", late)
    search_index.drop_unfinished(index)
    assert len(search_index.collections(index)) == 1


@pytest.mark.parametrize("version", [False, True])
def test_a_name_in_one_program_is_looked_for_in_the_index_of_names(tmp_path, monkeypatch, version):
    """An index of a program would have it read every record of that program."""
    index, asked = tmp_path / "index.sqlite", []
    search_index.add(index, export(tmp_path / "one", [pump(number) for number in range(20)]))
    if version:
        with sqlite3.connect(index) as db:
            db.execute("INSERT INTO program (name, type, created, manifest, details) VALUES ('code@b', 'version', '', 'b', '{}')")
    real = search_index._by_name

    def traced(db, *rest):
        found = []
        db.set_trace_callback(lambda statement: found.append(statement) if " ORDER BY " in statement else None)
        try:
            return real(db, *rest)
        finally:
            db.set_trace_callback(None)
            asked.extend(" ".join(row[3] for row in db.execute(f"EXPLAIN QUERY PLAN {statement}")) for statement in found)
    monkeypatch.setattr(search_index, "_by_name", traced)
    assert [hit["name"] for hit in search_index.search(index, "mp_0003", collection=PROGRAM, kind="function")["hits"]] == ["pump_0003"]
    plans = asked
    assert len(plans) == 3 and "record_name" in plans[0] and "record_address" in plans[1] and "COVERING INDEX record_name" in plans[2], plans
