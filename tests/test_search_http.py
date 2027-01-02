"""The always-running search server: its tools, its HTTP paths and the process that indexes."""

import asyncio
import gzip
import hashlib
import json
import lzma
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands import answer, program_search, search_http, search_index, search_jobs, search_text, server_state
from containers import source_sample
from containers.export_sample import export, function
from tests import answers
from tests.test_search_index import damage

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "t" * 43
PROGRAM = "station@" + "a" * 12
linux = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")


def call(service, name, arguments):
    async def main():
        return await service.call(name, arguments)

    reply = answers.check(asyncio.run(main()))
    Draft7Validator(answer.OUTPUT).validate(reply)
    assert reply["data_schema"] == search_http.KINDS[name]
    return reply


@pytest.fixture
def service(tmp_path):
    export(tmp_path / "exports/station")
    index = tmp_path / "index.sqlite"
    search_jobs.scan(index, tmp_path / "exports")
    search_jobs.work(index, tmp_path / "exports")
    (tmp_path / "looked").touch()   # As the indexing process does when nothing is left to do.
    return search_http.Service(index, tmp_path / "exports")


def test_schemas_are_valid_and_name_the_limits():
    for schema in (*search_http.INPUTS.values(), answer.OUTPUT, search_http.IMPORT_INPUT, search_http.JOB_INPUT):
        Draft7Validator.check_schema(schema)
    assert search_http.INPUTS.keys() == search_http.DESCRIPTIONS.keys() == {"collection_status", "search", "get_evidence"}


@pytest.mark.parametrize("name, arguments, code", [
    ("search", None, "INVALID_ARGUMENTS"), ("search", {}, "INVALID_ARGUMENTS"), ("search", {"query": "x", "path": "/etc"}, "INVALID_ARGUMENTS"),
    ("search", {"query": "x", "limit": 1000}, "INVALID_ARGUMENTS"), ("search", {"query": "->"}, "INVALID_QUERY"),
    ("search", {"query": "x", "collection": "no such"}, "COLLECTION_UNKNOWN"), ("collection_status", {"x": 1}, "INVALID_ARGUMENTS"),
    ("get_evidence", {"evidence": "x"}, "INVALID_ARGUMENTS"), ("get_evidence", {"evidence": PROGRAM + "#" + "0" * 16}, "EVIDENCE_UNKNOWN"),
    ("import", {"export": "../station"}, "EXPORT_UNKNOWN"), ("job", {"job": "0" * 64}, "JOB_UNKNOWN"),
])
def test_wrong_calls_get_a_code_and_no_path(service, tmp_path, name, arguments, code):
    reply = call(service, name, arguments)
    assert (reply["status"], reply["error"]["code"], reply["data"]) == ("error", code, None) and str(tmp_path) not in json.dumps(reply)


def test_an_unexpected_failure_stays_in_the_log(service, monkeypatch, capsys):
    monkeypatch.setattr(search_index, "search", lambda *_, **__: 1 / 0)
    reply = call(service, "search", {"query": "x"})
    assert reply["error"]["code"] == "SEARCH_FAILED" and "division" not in json.dumps(reply)
    assert "ZeroDivisionError" in capsys.readouterr().err


def gaps(reply):
    return {gap["code"]: (gap.get("count"), gap.get("at")) for gap in reply["gaps"]}


# The samples are not whole exports, and the check of an export says so.
NOT_WHOLE = {"COLLECTION_NOT_WHOLE": (1, [PROGRAM])}


def test_only_a_search_that_looked_at_everything_says_empty(tmp_path):
    index, exports, documents = tmp_path / "index.sqlite", tmp_path / "exports", tmp_path / "documents"
    exports.mkdir()
    documents.mkdir()
    (documents / "notes.md").write_text("# Notes\n\nThe sensor is old.\n")
    running = [True]
    service = search_http.Service(index, exports, lambda: running[0], documents=documents)

    def index_all():
        search_jobs.look(index, documents=documents)
        search_jobs.scan(index, exports)
        search_jobs.work(index, exports, documents=documents)
        (tmp_path / "looked").touch()
        service._folders.ended = None

    def ask(query="nothing", **more):
        reply = call(service, "search", {"query": query, **more})
        return reply["status"], gaps(reply).keys()

    with search_index.opened(index, write=True):
        pass
    index_all()
    assert (ask("sensor"), ask(), ask(collection="documents/")) == (("ok", set()), ("empty", set()), ("empty", set()))
    (documents / "scan.pdf").write_bytes(b"%PDF")
    index_all()
    assert (ask("sensor"), ask()) == (("partial", {"COLLECTION_IN_DOUBT"}), ("unknown", {"COLLECTION_IN_DOUBT"}))
    # No program is in question here, and no PDF holds source.
    assert ask(kind="function") == ask(kind="source_function") == ("empty", set())
    (documents / "scan.pdf").unlink()
    (documents / "large.txt").write_text("zebraword\n" * 500_000)
    index_all()
    assert ask("zebraword") == ask("zebraword", collection="documents/") == ("unknown", {"COLLECTION_NOT_WHOLE"})
    (documents / "large.txt").unlink()
    index_all()
    assert ask() == ("empty", set())
    (tmp_path / "missing").write_text('["documents"]')
    running[0] = False
    assert ask() == ("unknown", {"FOLDER_MISSING", "INDEXER_DOWN"})
    (tmp_path / "missing").write_text("[]")
    running[0] = True
    # Exports that nobody can index.
    (exports / "half/records").mkdir(parents=True)
    (exports / "half/checkpoint.json").write_text("{}")
    export(exports / "a/b/c/d/deep")
    manifest = export(exports / "memory", []) / "manifest.json"
    manifest.write_text(json.dumps(json.loads(manifest.read_text()) | {"kinds": [], "counts": {}, "parts": []}))
    index_all()
    assert ask() == ("unknown", {"EXPORT_UNFINISHED", "EXPORT_TOO_DEEP", "EXPORT_REFUSED"})
    status = call(service, "collection_status", {})
    assert gaps(status) == {"EXPORT_UNFINISHED": (1, ["half"]), "EXPORT_TOO_DEEP": (1, ["a/b/c/d/deep"]), "EXPORT_REFUSED": (1, ["memory"])}
    # They are not in the collection that was asked for.
    assert ask(collection="documents/") == ("empty", set())
    service._folders.ended -= 1000
    service._folders._function = lambda: time.sleep(1)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(search_http, "FOLDERS_WAIT", 0.01)
        assert ask() == ("unknown", {"FOLDERS_NOT_CHECKED", "EXPORT_REFUSED"})


def test_an_answer_says_what_it_could_not_look_at(service, tmp_path, monkeypatch, capsys):
    assert gaps(call(service, "search", {"query": "sensor"})) == NOT_WHOLE
    export(tmp_path / "exports/next", sha="b" * 64)
    damage(export(tmp_path / "exports/bad", sha="c" * 64), "part")
    search_jobs.scan(tmp_path / "index.sqlite", tmp_path / "exports")
    waits = {"NOT_INDEXED_YET": 2, "COLLECTION_NOT_WHOLE": 1}

    def counts(reply):
        return {code: count for code, (count, _) in gaps(reply).items()}

    reply = call(service, "search", {"query": "sensor"})
    assert (reply["status"], counts(reply)) == ("partial", waits) and reply["data"]["hits"]
    # Nothing found is not the same as nothing there.
    assert call(service, "search", {"query": "nothing"})["status"] == "unknown"
    # What the command finds in the index of a server lacks the same.
    assert program_search.main(["--index", str(tmp_path / "index.sqlite"), "search", "nothing"]) == 0
    assert counts(answers.check(json.loads(capsys.readouterr().out))) == waits | {"FOLDERS_NOT_CHECKED": None}
    # What waits is another program than the one that was asked for.
    assert gaps(call(service, "search", {"query": "nothing", "collection": "A" * 12})) == NOT_WHOLE
    # A program that waits is not unknown for ever.
    reply = call(service, "search", {"query": "nothing", "collection": "b" * 12})
    assert (reply["error"]["code"], reply["error"]["retry"], counts(reply)) == ("COLLECTION_UNKNOWN", "same", {"NOT_INDEXED_YET": 1})
    # An import that ends right after the search was not in it.
    find = search_index.search
    monkeypatch.setattr(search_index, "search", lambda *args, **options: (
        find(*args, **options), search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports"))[0])
    assert counts(call(service, "search", {"query": "nothing"})) == waits
    whole = {"IMPORT_FAILED": (1, ["bad"]), "COLLECTION_NOT_WHOLE": (2, [PROGRAM, "station@" + "b" * 12])}
    assert gaps(call(service, "search", {"query": "nothing"})) == whole
    reply = call(service, "collection_status", {})
    assert [row["collection"] for row in reply["data"]["collections"]] == [PROGRAM, "station@" + "b" * 12]
    assert [(job["source"], job["error"]["code"]) for job in reply["data"]["jobs"]] == [("bad", "EXPORT_INVALID")]
    assert reply["status"] == "partial" and gaps(reply) == whole
    (tmp_path / "looked").unlink()
    assert "FIRST_LOOK_RUNNING" in gaps(call(service, "search", {"query": "nothing"})).keys() & gaps(call(service, "collection_status", {})).keys()
    monkeypatch.undo()
    # A damaged list of imports does not take the hits away.
    (tmp_path / "jobs.sqlite").write_bytes(b"no database" * 1000)
    reply = call(service, "search", {"query": "sensor"})
    assert "JOBS_UNAVAILABLE" in gaps(reply) and reply["data"]["hits"]
    reply = call(service, "collection_status", {})
    assert "JOBS_UNAVAILABLE" in gaps(reply) and len(reply["data"]["collections"]) == 2 and reply["data"]["jobs"] == []


def test_what_health_knows_about_new_files_is_in_the_answers_too(service, tmp_path, monkeypatch):
    def codes(**asked):
        reply = call(service, "search", {"query": "nothing", **asked})
        if not asked:
            assert gaps(call(service, "collection_status", {})).keys() == gaps(reply).keys()
        return gaps(reply).keys() - NOT_WHOLE.keys()

    assert codes() == set()
    service._frozen = lambda: True
    assert codes() == codes(collection=PROGRAM) == {"INDEXER_STUCK"}
    with monkeypatch.context() as patch:        # It waits for the drive, and that has its own gap.
        patch.setattr(search_index, "doubted", lambda _: "stopped")
        assert codes() == {"INDEX_BEING_CHECKED"}
    service._frozen = lambda: False
    os.utime(tmp_path / "looked", (1, 1))
    assert codes() == {"LAST_LOOK_OLD"}
    (tmp_path / "looked").touch()
    monkeypatch.setattr(search_http, "FOLDERS_KEEP", 0)
    service._look._function = lambda: ["documents"]
    assert codes() == {"FOLDER_MISSING"}
    # Only where the folder counts.
    assert codes(kind="function") == codes(collection=PROGRAM) == set()
    monkeypatch.setattr(search_http, "FOLDERS_WAIT", 0.05)
    service._look._function = lambda: time.sleep(0.5)
    assert codes(collection=PROGRAM) == {"FOLDER_SILENT"}


def test_an_export_that_nobody_finishes_does_not_look_like_one_at_work(service, tmp_path):
    folder = tmp_path / "exports/half"
    (folder / "records").mkdir(parents=True)
    (folder / "checkpoint.json").write_text("{}")
    (tmp_path / "exports/going/records").mkdir(parents=True)
    (tmp_path / "exports/going/checkpoint.json").write_text("{}")
    os.utime(folder / "checkpoint.json", (1, 1))
    for name, arguments in (("collection_status", {}), ("search", {"query": "nothing"})):
        reply = call(service, name, arguments)
        assert gaps(reply).items() >= {"EXPORT_UNFINISHED": (1, ["going"]), "EXPORT_STOPPED": (1, ["half"])}.items()
        text, = (gap["message"] for gap in reply["gaps"] if gap["code"] == "EXPORT_STOPPED")
        assert "--fill-gaps" in text and "--resume" in text and "waiting does not help" in text
    assert call(service, "collection_status", {})["data"]["unfinished"] == ["going", "half"]
    assert "EXPORT_STOPPED" not in gaps(call(service, "search", {"query": "nothing", "kind": "document"}))


def test_an_import_that_stands_still_says_so(service, tmp_path):
    export(tmp_path / "exports/late", name="other", sha="c" * 64)
    search_jobs.scan(tmp_path / "index.sqlite", tmp_path / "exports")

    def told(moved, state="running", **asked):
        with search_jobs._opened(tmp_path / "index.sqlite") as db:
            db.execute("UPDATE job SET state = ?, step = 'Reading the records', done = 3, updated = ? WHERE source = 'late'", (state, search_jobs._now(-moved)))
        reply = call(service, "search", {"query": "nothing", **asked})
        return " ".join([*(gap["message"] for gap in reply["gaps"] if gap["code"] == "NOT_INDEXED_YET"), (reply["error"] or {}).get("message", "")])

    assert "late: Reading the records, 3 of 5. Ask again in a while." in told(5) and "not moved" not in told(5)
    for asked in ({}, {"collection": "other"}):
        text = told(200, **asked)
        assert "late: Reading the records, 3 of 5. That has not moved for 3 min 2" in text and "spt servers" in text and "Ask again" not in text
    # One that waits for its turn does not stand still.
    assert "not moved" not in told(200, "queued")


def test_a_gap_is_about_what_was_asked(service, tmp_path):
    index, exports = tmp_path / "index.sqlite", tmp_path / "exports"
    (exports / "half/records").mkdir(parents=True)
    (exports / "half/checkpoint.json").write_text("{}")
    damage(export(exports / "bad", name="other", sha="c" * 64), "part")
    search_jobs.scan(index, exports)
    search_jobs.work(index, exports)

    def codes(**asked):
        return gaps(call(service, "search", {"query": "nothing", **asked})).keys()

    assert codes(kind="function") == {"EXPORT_UNFINISHED", "IMPORT_FAILED", "COLLECTION_NOT_WHOLE"}
    assert codes(kind="document") == set()
    # A program that is not there because its import failed. Nobody knows the program of the other one.
    reply = call(service, "search", {"query": "nothing", "collection": "other"})
    assert (reply["error"]["code"], reply["error"]["retry"], gaps(reply)) == ("COLLECTION_UNKNOWN", "no", {"IMPORT_FAILED": (1, ["bad"]), "EXPORT_UNFINISHED": (1, ["half"])})


def test_an_export_that_was_imported_by_name_does_not_lie_too_deep(service, tmp_path):
    export(tmp_path / "exports/a/b/c/d/deep", sha="b" * 64)
    assert gaps(call(service, "collection_status", {}))["EXPORT_TOO_DEEP"] == (1, ["a/b/c/d/deep"])
    call(service, "import", {"export": "a/b/c/d/deep"})
    search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    assert "EXPORT_TOO_DEEP" not in gaps(call(service, "collection_status", {}))


def whole(monkeypatch):
    """The samples are not whole exports. Let the check find nothing, so that nothing hides behind that."""
    monkeypatch.setattr(search_index.export_check, "for_search", lambda folder, progress=None: ({"verdict": "nothing_found", "headline": "", "findings": []}, {}, []))


@pytest.fixture
def clean(tmp_path, monkeypatch):
    """A service, a function that indexes what is in its folders, and one that returns the status and codes of a search."""
    whole(monkeypatch)
    monkeypatch.setattr(search_http, "FOLDERS_KEEP", 0)
    index, exports, projects, documents = (tmp_path / name for name in ("index.sqlite", "exports", "projects", "documents"))
    for folder in (exports, projects, documents):
        folder.mkdir()
    service = search_http.Service(index, exports, projects=projects, documents=documents)

    def update(work=True):
        search_jobs.settle(index)
        lost = search_jobs.look(index, projects, documents)
        (tmp_path / "missing").write_text(json.dumps(lost))
        search_jobs.scan(index, exports)
        if work:
            search_jobs.work(index, exports, projects, documents)
        (tmp_path / "looked").touch()

    def ask(query="nothing", **more):
        reply = call(service, "search", {"query": query, **more})
        return reply["status"], *sorted(gaps(reply))
    return service, update, ask


def test_who_finds_no_program_hears_that_the_folder_for_exports_is_empty(clean, tmp_path):
    """Its drive can have come after the server started. Who finds something, or asks for other things, needs no such doubt."""
    _, update, ask = clean
    (tmp_path / "documents/a.md").write_text("The sensor is old.\n")
    update()
    (tmp_path / "missing").write_text(json.dumps([search_jobs.NO_EXPORTS]))
    assert ask() == ask(kind="function") == ("unknown", "EXPORTS_MAY_BE_AWAY")
    assert ask("sensor") == ("ok",) and ask(kind="document") == ask(kind="source") == ask(collection="documents/") == ("empty",)


def test_a_part_of_a_name_can_mean_something_that_is_not_indexed(clean, tmp_path):
    _, update, ask = clean
    export(tmp_path / "exports/fw")
    update()
    assert ask() == ask(collection="station") == ("empty",)
    source_sample.history(tmp_path / "projects")
    (tmp_path / "projects/original").rename(tmp_path / "projects/station")
    update(work=False)
    assert ask(collection="station") == ("unknown", "NOT_INDEXED_YET")
    # The full name leaves no doubt.
    assert ask(collection=PROGRAM) == ("empty",)
    update()
    # The sample repository has files that are not read, but none has the word.
    assert ask(collection="station") == ("empty",)
    (tmp_path / "projects/other").mkdir()
    (tmp_path / "projects/other/.git").write_text("damaged")
    update()
    assert ask(collection="station") == ("empty",) and ask(collection="othe") == ("error", "REPOSITORY_NOT_READABLE")
    assert ask() == ("unknown", "REPOSITORY_NOT_READABLE") and ask(kind="function") == ("empty",)


def test_a_file_that_is_not_read_counts_only_if_it_can_matter(clean, tmp_path):
    service, update, ask = clean
    repository = tmp_path / "projects/valve"

    def commit(files):
        for name, raw in files.items():
            (repository / name).parent.mkdir(parents=True, exist_ok=True)
            (repository / name).write_bytes(raw)
        git = ["git", "-C", str(repository), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-qm", "x"], check=True)
        update()

    def notes(query, **more):
        reply = call(service, "search", {"query": query, **more})
        return reply["status"], gaps(reply).get("FILES_NOT_READ"), len(reply["data"]["hits"])

    commit({"valve.c": b"int open_valve(void)\n{\n    return 1;\n}\n\nint shut_valve(void)\n{\n    return 0;\n}\n", "logo.png": b"\x89PNG\0lever"})
    assert ask("lever") == ("empty",) and ask("valve") == ("ok",)
    commit({"rules.g4": b"rule : zebra ;\n", "fax.g3": b"\0" + hashlib.sha512(b"1").digest() * 3})
    assert notes("zebra") == ("unknown", (1, ["valve/rules.g4"]), 0) and ask("nowhere") == ("empty",)
    # Of a picture only the name counts.
    assert notes("logo") == ("unknown", (1, ["valve/logo.png"]), 0)
    commit({"config.h.in": b"#define leverCount 0x1f40\n#define low -7 /* \xc3\x84pfelBaum */\n", "valve.man": b"open the lever, or the valve\n"})
    one, two = ["valve/config.h.in"], ["valve/config.h.in", "valve/valve.man"]
    assert notes("lever") == ("unknown", (2, two), 0) == notes("lever", collection="valve")
    # As in the files that it reads: a number in any notation, a phrase, the beginning of a word, and a part of a name.
    assert notes("8000") == notes("verCou") == notes("lever*  count") == ("unknown", (1, one), 0) and notes('"the lever"') == ("unknown", (1, two[1:]), 0)
    assert notes("-7") == notes("ÄpfelB") == notes("config") == ("unknown", (1, one), 0)
    # A word that no hit has is in one of the files.
    assert notes("valve lever") == ("partial", (1, two[1:]), 2) and notes("shut leverCount") == ("partial", (1, one), 1) and ask("valve nowhere") == ("ok",)
    # Nothing has both words, but one file has one of them.
    assert notes("count nowhere") == ("unknown", (1, one), 0)
    assert notes("valve") == ("partial", (1, two[1:]), 2) and notes("lever", kind="function") == ("empty", None, 0)
    # A mention elsewhere is no function. It only counts if there is no other answer.
    assert notes("valve", kind="source_function") == ("ok", None, 2) and notes("lever", kind="source_function") == ("unknown", (2, two), 0)
    # Another page says itself that there is more. The data names the file already.
    first = call(service, "search", {"query": "valve", "limit": 1})
    assert (first["status"], first["gaps"]) == ("ok", []) and first["data"]["files_not_read"]["files"] == two[1:]
    commit({"more.tar.gz": b"\x1f\x8b\0"})
    assert ask("nowhere") == ("unknown", "COLLECTION_IN_DOUBT") and ask("nowhere", kind="source") == ("empty",)
    (repository / "more.tar.gz").unlink()
    commit({os.fsdecode(b"odd\xff.x"): b"x"})
    assert ask("nowhere") == ("unknown", "COLLECTION_IN_DOUBT")
    (repository / os.fsdecode(b"odd\xff.x")).unlink()
    (repository / "valve.man").unlink()
    commit({"config.h.in": b"#define other 1\n"})
    assert ask("lever") == ask("8000") == ("empty",)
    status = call(service, "collection_status", {})
    assert gaps(status) == {"COLLECTION_IN_DOUBT": (1, ["valve"])} and status["data"]["collections"][0]["missing"]["closed_count"] == 0


def test_the_text_of_any_file_counts_or_the_file_is_in_doubt():
    packed = bytes(hashlib.sha256(bytes([number % 256, number // 256])).digest()[0] for number in range(3000))
    for raw in (b"a lever\n", b"\0\1lever\0", "a lever".encode("utf-16"), "\1a lever".encode("utf-16-le"), "a lever".encode("utf-16-be"), b"\xe9 lever",
                b"\0" * 5000 + b"lever", "Größe lever\0".encode()):
        text, whole = search_text.seen(raw)
        assert "lever" in text and whole, raw
    assert "Größe" in search_text.seen("Größe lever\0".encode())[0] and "i2c" in search_text.seen(b"\0\0\1i2c\0\xff")[0]
    # What stands beside packed data still counts.
    assert search_text.seen(b"\0lever\0" + b"\0" * 5000 + packed) == ("lever\n" + search_text.seen(b"\0" + b"\0" * 5005 + packed)[0], False)
    for raw in (b"PK\3\4", b"\n%PDF-1.4\n", gzip.compress(b"lever"), lzma.compress(b"lever", format=lzma.FORMAT_ALONE), packed, packed[:200], b"\0" * 20_000 + packed):
        assert not search_text.seen(raw)[1], raw[:20]


def test_a_strange_file_of_another_kind_keeps_nothing_out(clean, tmp_path):
    service, update, ask = clean
    repository, git = tmp_path / "projects/valve", ["git", "-C", str(tmp_path / "projects/valve"), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    repository.mkdir()
    (repository / "valve.c").write_text("int open_valve(void)\n{\n    return 1;\n}\n")
    (repository / "good.dat").write_text("lever\n")
    (repository / "gone.dat").write_text("pump\n")
    (repository / "large.dat").write_text("tank\n" * 1_000_000)
    for command in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"]):
        subprocess.run([*git, *command], check=True)
    blob = subprocess.run([*git, "rev-parse", "HEAD:gone.dat"], check=True, capture_output=True, text=True).stdout.strip()
    (repository / ".git/objects" / blob[:2] / blob[2:]).unlink()
    update()
    assert ask("valve") == ("partial", "COLLECTION_IN_DOUBT") and ask("lever") == ("unknown", "COLLECTION_IN_DOUBT", "FILES_NOT_READ")
    missing = call(service, "collection_status", {})["data"]["collections"][0]["missing"]
    assert (missing["closed"], missing["closed_count"], missing["other_files"]) == (["gone.dat", "large.dat"], 2, 3)
    shutil.rmtree(repository)
    # A log that is written all the time is in doubt, and the folder is not read again for it.
    documents, index, old = tmp_path / "documents", tmp_path / "index.sqlite", time.time() - 3600
    (documents / "notes.md").write_text("The sensor is old.\n")
    (documents / "server.log").write_text("lever\n")
    update()
    assert ask("sensor", collection="documents/") == ("partial", "COLLECTION_IN_DOUBT")
    search_jobs.look(index, tmp_path / "projects", documents)
    (documents / "server.log").write_text("lever\nlever\n")
    search_jobs.look(index, tmp_path / "projects", documents)
    assert not [job for job in search_jobs.jobs(index) if job["state"] == "queued"]
    os.utime(documents / "server.log", (old, old))
    (documents / ".secret").write_text("password hunter\n")
    os.utime(documents / ".secret", (old, old))
    update()
    assert ask("sensor", collection="documents/") == ("ok",) and ask("lever", collection="documents/") == ("unknown", "FILES_NOT_READ")
    # A hidden file is nobody's document. Its text is not kept.
    assert ask("hunter", collection="documents/") == ("empty",) and not [path for path in tmp_path.glob("index.sqlite*") if b"hunter" in path.read_bytes()]


def test_a_search_says_what_lacks_only_one_word(clean, tmp_path):
    service, update, _ = clean
    folder = tmp_path / "documents"
    for name, text in {"a": "red green blue", "b": "red green", "c": "red green", "d": "green blue", "e": "red"}.items():
        (folder / f"{name}.md").write_text(text + "\n")
    update()

    def ask(query, **more):
        reply = call(service, "search", {"query": query, **more})
        assert reply["status"] == "ok"
        nearly = reply["data"].get("nearly")
        return len(reply["data"]["hits"]), nearly and [(row["word"], row["records"]) for row in nearly["without"]]

    assert ask("red green blue") == (1, [("red", 1), ("blue", 2)])
    assert ask("red green blue", field="code", kind="document") == ask("red green blue")
    # With two words, a record with one of them has not most of them. If no record has all, matched says it.
    assert ask("red blue") == (1, None) and ask("red green yellow")[1] is None
    (folder / "f.md").write_text("blue green red\n")
    update()
    assert ask("red green blue", limit=1) == (1, None) and ask("red green blue", limit=2) == (2, [("red", 1), ("blue", 2)])


def test_notes_that_take_too_long_leave_the_hits(clean, tmp_path, monkeypatch):
    service, update, _ = clean
    (tmp_path / "documents/a.md").write_text("red green blue\n")
    update()

    def late(*_):
        raise sqlite3.OperationalError("interrupted")

    monkeypatch.setattr(search_index, "_in_unread", late)
    reply = call(service, "search", {"query": "red green blue"})
    assert (reply["status"], len(reply["data"]["hits"])) == ("partial", 1) and reply["gaps"][0]["message"] == search_index.UNREAD_LATE
    assert reply["data"]["nearly"] == {"text": search_index.NEARLY_LATE}


def test_an_index_from_before_the_words_of_other_files_stays_in_doubt(clean, tmp_path):
    _, update, ask = clean
    source_sample.history(tmp_path / "projects")
    update()
    index = tmp_path / "index.sqlite"
    with sqlite3.connect(index) as db:
        db.execute("DROP TABLE unread")
        for number, details in db.execute("SELECT id, details FROM program").fetchall():
            details = json.loads(details)
            del details["missing"]["closed_count"]
            db.execute("UPDATE program SET details = ?, manifest = 'old' WHERE id = ?", (json.dumps(details), number))
    assert ask() == ("unknown", "COLLECTION_IN_DOUBT")
    with sqlite3.connect(tmp_path / "jobs.sqlite") as db:
        db.execute("DELETE FROM job")
    update()
    assert ask() == ("empty",)


def test_an_import_that_ends_during_a_status_is_somewhere(clean, tmp_path, monkeypatch):
    service, update, _ = clean
    export(tmp_path / "exports/fw")
    update(work=False)
    folders = program_search.folders
    monkeypatch.setattr(program_search, "folders", lambda *args: (update(), folders(*args))[1])
    reply = call(service, "collection_status", {})
    assert (reply["status"], *gaps(reply)) == ("unknown", "NOT_INDEXED_YET") and reply["data"]["collections"] == []


def test_a_manifest_of_another_program_hides_no_export(clean, tmp_path):
    service, update, ask = clean
    export(tmp_path / "exports/web/fw")
    (tmp_path / "exports/web/manifest.json").write_text('{"name": "site"}')
    update()
    assert ask("sensor") == ("ok",)
    # An export without a folder of its own has no name, and others still count.
    export(tmp_path / "exports", sha="d" * 64)
    export(tmp_path / "exports/second", sha="b" * 64)
    export(tmp_path / "exports/third", sha="c" * 64)
    (tmp_path / "exports/third/records").rename(tmp_path / "records")
    update()
    reply = call(service, "collection_status", {})
    assert len(reply["data"]["collections"]) == 2
    assert gaps(reply) == {"EXPORT_UNREADABLE": (1, ["."]), "EXPORT_UNFINISHED": (1, ["third"])}
    assert ask() == ("unknown", "EXPORT_UNFINISHED", "EXPORT_UNREADABLE")


def test_a_new_export_that_lies_too_deep_is_named_again(clean, tmp_path):
    service, update, ask = clean
    update()
    deep = export(tmp_path / "exports/a/b/c/d/deep")
    call(service, "import", {"export": "a/b/c/d/deep"})
    update()
    assert ask() == ("empty",)
    shutil.rmtree(deep)
    export(deep, [function("brand_new", "00100000", "void brand_new(void)\n{\n}")], created="2027-01-01T00:00:00Z")
    update()
    assert ask("brand_new") == ("unknown", "EXPORT_TOO_DEEP")


def test_a_part_of_a_name_looks_at_the_program_in_an_export(clean, tmp_path):
    service, update, ask = clean
    exports = tmp_path / "exports"
    update()
    export(exports / "a/b/c/d/station-old", name="firmware", sha="c" * 64)
    call(service, "import", {"export": "a/b/c/d/station-old"})
    export(exports / "fw")
    (tmp_path / "documents/a.md").write_text("# Notes\n")
    update()
    # What the index has is not too deep, also after the list of imports was made again.
    assert ask() == ask(collection="station") == ("empty",)
    (tmp_path / "jobs.sqlite").unlink()
    asyncio.run(service.details())
    assert ask(collection=PROGRAM) == ("unknown", "FIRST_LOOK_RUNNING")
    update()
    assert ask() == ("empty",)
    # No part of the name of a program can mean the documents.
    (tmp_path / "documents/a.md").unlink()
    update()
    assert ask(collection="station") == ("empty",) and ask(collection="docu") == ("unknown", "FOLDER_MISSING")
    export(exports / "a/b/c/d/x", sha="b" * 64)
    (export(exports / "y", sha="b" * 64) / "records").rename(tmp_path / "records")
    for asked in ("station", "station@bbb"):
        reply = call(service, "search", {"query": "nothing", "collection": asked})
        assert gaps(reply) == {"EXPORT_TOO_DEEP": (1, ["a/b/c/d/x"]), "EXPORT_UNFINISHED": (1, ["y"])}
    assert ask(collection="firmware") == ("empty",)
    assert ask(collection=PROGRAM) == ("empty",) and ask(collection="firmware@cccccccccccc") == ("empty",)
    # A longer list of failures stands before the format.
    manifest = json.loads((exports / "y/manifest.json").read_text())
    (exports / "y/manifest.json").write_text(json.dumps({"decompile_errors": ["x" * 100] * 2000, **manifest}))
    for number in range(120):
        (exports / f"half{number}").mkdir()
        (exports / f"half{number}/checkpoint.json").write_text("{}")
    count, _ = gaps(call(service, "search", {"query": "nothing", "collection": "station"}))["EXPORT_UNFINISHED"]
    assert count == 121 and len(call(service, "collection_status", {})["data"]["unfinished"]) == 100


def test_an_export_counts_by_its_program_and_only_if_it_is_later(clean, tmp_path):
    service, update, ask = clean
    exports = tmp_path / "exports"
    update()
    export(exports / "a/b/c/d/r1", revision=1)
    call(service, "import", {"export": "a/b/c/d/r1"})
    update()
    assert ask() == ("empty",)
    export(exports / "r2", revision=2)
    update()
    (tmp_path / "jobs.sqlite").unlink()
    update()
    # The index has a later one, whatever the list of imports knows.
    assert ask() == ask(collection="weather") == ("empty",)

    def begin(folder, program, identity):
        (exports / folder).mkdir(exist_ok=True)
        (exports / folder / "checkpoint.json").write_text(json.dumps({"identity": {"program": identity}, "program": program}))

    source = json.loads((exports / "r2/manifest.json").read_text())["source"]
    begin("run", None, {"source": source | {"revision": 1}})
    assert ask() == ("empty",)
    begin("run", None, {"source": source | {"revision": 3}})
    assert ask() == ask(collection="weather") == ("unknown", "EXPORT_UNFINISHED")
    for wrong in ("3", None, -1):
        begin("run", None, {"source": source | {"revision": wrong}})
        assert ask() == ("unknown", "EXPORT_UNFINISHED")
    begin("run", {"name": "other", "sha256": "e" * 64}, {"sha256": "e" * 64})
    assert ask() == ("unknown", "EXPORT_UNFINISHED") and ask(collection="weather") == ("empty",)
    # At its start, a run knows no name.
    begin("run", None, {"sha256": "e" * 64})
    assert ask(collection="weather") == ("unknown", "EXPORT_UNFINISHED")
    assert ask(collection="lab/Weather/v1/station") == ("empty",)


def test_many_exports_that_lie_too_deep_are_all_found(clean, tmp_path):
    service, update, ask = clean
    update()
    for number in range(103):
        export(tmp_path / f"exports/a/b/c/{number:03}/deep", sha=f"{number:064x}"[::-1])
    reply = call(service, "collection_status", {})
    assert gaps(reply)["EXPORT_TOO_DEEP"][0] == 103 and len(reply["data"]["too_deep"]) == 100 and len(gaps(reply)) == 1


def test_a_record_that_ghidra_did_not_finish_is_a_gap(clean, tmp_path):
    service, update, _ = clean
    export(tmp_path / "exports/fw", [{"format": search_index.FORMAT, "kind": "data_type", "id": "data_type:/late", "name": "late_type",
                                      "status": "timed_out"}])
    update()
    hit, = call(service, "search", {"query": "late_type"})["data"]["hits"]
    for field in ({}, {"field": "name"}):
        reply = call(service, "get_evidence", {"evidence": hit["evidence"], **field})
        assert (reply["status"], *gaps(reply)) == ("partial", "RECORD_NOT_EXPORTED")


def test_a_wrong_field_gets_the_names_of_the_right_ones(service):
    hit, = [hit for hit in call(service, "search", {"query": "station_report"})["data"]["hits"] if hit["name"] == "station_report"]
    error = call(service, "get_evidence", {"evidence": hit["evidence"], "field": "code"})["error"]
    assert error["code"] == "FIELD_UNKNOWN" and "choices" in error["message"]
    assert {"decompiled.c", "strings"} <= set(error["choices"])
    assert call(service, "get_evidence", {"evidence": hit["evidence"], "field": "decompiled.c"})["status"] == "ok"


def test_a_lost_list_of_imports_and_a_failed_look_are_said(clean, tmp_path):
    service, update, ask = clean
    (tmp_path / "exports/half/records").mkdir(parents=True)
    (tmp_path / "exports/half/checkpoint.json").write_text("{}")
    export(tmp_path / "exports/fw")
    (tmp_path / "documents/a.md").write_text("# Notes\n")
    update()
    assert ask() == ("unknown", "EXPORT_UNFINISHED")
    (tmp_path / "jobs.sqlite").write_bytes(b"no database" * 1000)
    details = asyncio.run(service.details())
    assert details["collections"] == 2 and details["problem"]["code"] == details["details_problem"]["code"] == "JOBS_UNAVAILABLE"
    (tmp_path / "jobs.sqlite").unlink()
    assert ask() == ("unknown", "EXPORT_UNFINISHED", "JOBS_UNAVAILABLE")
    # A new list says nothing until the folders were looked at.
    search_jobs.settle(tmp_path / "index.sqlite")
    assert ask() == ("unknown", "EXPORT_UNFINISHED", "FIRST_LOOK_RUNNING")
    update()
    (tmp_path / "missing").write_text(json.dumps([search_jobs.LOOK_FAILED]))
    assert ask(kind="document") == ("unknown", "LOOK_FAILED") and ask(collection=PROGRAM) == ("empty",)
    assert asyncio.run(service.details())["problem"]["code"] == "LOOK_FAILED"
    # A drive that is not there leaves an empty folder.
    (tmp_path / "documents/a.md").unlink()
    update()
    assert ask("notes", kind="document") == ("partial", "FOLDER_MISSING")


def test_a_word_is_no_address(clean, tmp_path, monkeypatch):
    _, update, ask = clean
    absent = [{"address": "00000a00", "bytes": 0x100000}]
    monkeypatch.setattr(search_index.export_check, "for_search",
                        lambda folder, progress=None: ({"verdict": "nothing_found", "headline": "", "findings": []}, {}, absent))
    export(tmp_path / "exports/fw")
    update()
    assert ask("add") == ask("decade") == ask("3000") == ask("0xadd", field="code") == ("empty",)
    assert ask("0xadd") == ask("00000add") == ("unknown", "FUNCTION_NOT_DETECTED")


def test_a_look_at_too_many_folders_is_said(service, tmp_path, monkeypatch):
    for number in range(8):
        (tmp_path / f"exports/x{number}/y").mkdir(parents=True)
    assert "TOO_MANY_FOLDERS" not in gaps(call(service, "collection_status", {}))
    monkeypatch.setattr(search_jobs, "MAX_FOLDERS", 3)
    reply = call(service, "collection_status", {})
    assert "TOO_MANY_FOLDERS" in gaps(reply) and "cut" not in reply["data"]


def test_a_count_covers_more_than_the_names(service, tmp_path):
    with search_jobs._opened(tmp_path / "index.sqlite") as db:
        db.executemany(f"INSERT INTO job ({', '.join(search_jobs.COLUMNS[:13])}) VALUES ({', '.join('?' * 13)})", [
            (f"{number:064x}", "program", f"e{number}", "\u00dcber@1", None, "2026-01-01T00:00:00Z", "queued", 0, 1, None, None,
             "2026-01-01T00:00:00Z", 0) for number in range(230)])
    count, names = gaps(call(service, "collection_status", {}))["NOT_INDEXED_YET"]
    assert (count, len(names)) == (230, 20)
    # Names are compared as search compares them, also outside ASCII.
    assert len(search_jobs.pending(tmp_path / "index.sqlite", "\u00fcber")["waiting"]) == 230
    known = {"cut": True, "unfinished": [f"e{number}" for number in range(100)]}
    _, gap = program_search.lacks(known, ())
    assert "count" not in gap and "can be more" in gap["message"]


def test_next_has_all_arguments_of_the_next_page(service, tmp_path):
    found, asked = [], {"query": "sensor", "kind": "program", "limit": 1}
    whole = [hit["evidence"] for hit in call(service, "search", {**asked, "limit": 50})["data"]["hits"]]
    while asked:
        reply = call(service, "search", asked)
        found += [hit["evidence"] for hit in reply["data"]["hits"]]
        asked = reply["next"]
    assert found == whole and len(found) > 2

    lines = [f"  step({number});" for number in range(9000)]
    export(tmp_path / "exports/long", [function("run", "00100000", "\n".join(lines))], name="long", sha="d" * 64)
    search_jobs.scan(tmp_path / "index.sqlite", tmp_path / "exports")
    search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    evidence = call(service, "search", {"query": "run", "kind": "function", "collection": "long"})["data"]["hits"][0]["evidence"]
    asked, read = {"evidence": evidence, "field": "decompiled.c"}, []
    while asked:
        reply = call(service, "get_evidence", asked)
        read, asked = read + reply["data"]["record"]["decompiled.c"], reply["next"]
    assert read == lines


def test_code_that_cannot_be_trusted_is_a_gap_of_its_evidence(service, tmp_path):
    code = [{"address": f"{0x100000 + number:08x}", "bytes": "90", "text": "MOV EAX,EBX"} for number in range(50)]
    export(tmp_path / "exports/blank", [function("blank", "00100000", "void blank(void)\n{\n  return;\n}", disassembly=code)],
           name="blank", sha="d" * 64)
    search_jobs.scan(tmp_path / "index.sqlite", tmp_path / "exports")
    search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    reply = call(service, "search", {"query": "blank", "collection": "blank"})
    hit, = reply["data"]["hits"]
    assert hit["trust"]["grade"] == "unusable"
    reply = call(service, "get_evidence", {"evidence": hit["evidence"]})
    assert (reply["status"], [gap["code"] for gap in reply["gaps"]]) == ("partial", ["C_UNUSABLE"]) and reply["data"]["trust"]["reasons"] == ["blank"]
    # The instructions are all there.
    assert call(service, "get_evidence", {"evidence": hit["evidence"], "field": "disassembly"})["status"] == "ok"


@pytest.mark.parametrize("trust, code", [
    ({"grade": "good", "reasons": ["listing_cut"]}, "RECORD_CUT"), ({"grade": "partial", "reasons": ["cut_short"]}, "RECORD_CUT"),
    ({"grade": "timed_out", "reasons": ["timed_out"]}, "FUNCTION_NOT_EXPORTED"), ({"grade": "partial", "reasons": ["lost_calls"]}, None),
    ({"grade": "good", "reasons": ["after_exception"]}, "RECORD_CUT"), ({"grade": "good", "reasons": ["lost_jump"]}, "RECORD_CUT")])
def test_a_field_that_stops_early_is_a_gap_too(trust, code):
    reply = program_search.opened({"source": {}, "trust": trust, "record": {"strings": []}, "omitted": {}, "offset": 0, "next_offset": None},
                                  {"evidence": "x", "field": "strings"})
    assert [gap["code"] for gap in reply["gaps"]] == ([code] if code else []) and reply["status"] == ("partial" if code else "ok")


@pytest.mark.parametrize("field, reasons, codes", [
    (None, ["no_memory_uses"], ["MEMORY_USES_MISSING"]), ("memory", ["no_memory_uses"], ["MEMORY_USES_MISSING"]),
    ("memory", ["lost_calls", "no_memory_uses"], ["MEMORY_USES_MISSING"]), ("memory", ["lost_calls"], []), ("strings", ["no_memory_uses"], []),
    ("decompiled.c", ["lost_calls", "no_memory_uses"], ["C_PARTIAL", "MEMORY_USES_MISSING"]), (None, ["no_types"], ["TYPES_LEFT_OUT"]),
    ("memory", ["no_types"], ["TYPES_LEFT_OUT"]), ("decompiled.c", ["lost_calls", "no_types"], ["C_PARTIAL", "TYPES_LEFT_OUT"]),
    ("disassembly", ["no_types"], [])])
def test_memory_uses_that_were_lost_are_a_gap_of_their_own(field, reasons, codes):
    reply = program_search.opened({"source": {}, "trust": {"grade": "partial", "reasons": reasons}, "record": {"memory": {"accesses": []}},
                                   "omitted": {}, "offset": 0, "next_offset": None}, {"evidence": "x"} | ({"field": field} if field else {}))
    assert [gap["code"] for gap in reply["gaps"]] == codes and reply["status"] == ("partial" if codes else "ok")


def test_code_that_nobody_could_judge_is_not_called_good(service, tmp_path):
    record = function("odd", "00100000", "void odd(void)\n{\n  step();\n}")
    del record["is_external"]
    export(tmp_path / "exports/odd", [record], name="odd", sha="d" * 64)
    search_jobs.scan(tmp_path / "index.sqlite", tmp_path / "exports")
    search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    hit, = call(service, "search", {"query": "odd", "collection": "odd"})["data"]["hits"]
    reply = call(service, "get_evidence", {"evidence": hit["evidence"]})
    assert reply["status"] == "partial" and "NOT_JUDGED" in gaps(reply) and "trust" not in reply["data"]


def test_an_import_says_how_far_it_is_and_why_it_failed(service, tmp_path):
    export(tmp_path / "exports/next", sha="b" * 64)
    reply = call(service, "import", {"export": "next"})
    assert (reply["status"], reply["data"]["state"], reply["data"]["progress"]["percent"]) == ("running", "queued", None)
    wanted = {"job": reply["data"]["job"]}
    seen = []

    def progress(*_):
        seen.append(call(service, "job", wanted))

    add = search_index._add
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(search_index, "_add", lambda *args: progress() or add(*args))
        search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    assert {(reply["status"], reply["data"]["state"], reply["data"]["progress"]["total"]) for reply in seen} == {("running", "running", 5)}
    reply = call(service, "job", wanted)
    assert gaps(reply) == {"COLLECTION_NOT_WHOLE": (1, ["station@" + "b" * 12])} and reply["data"]["result"]["added"] == 5 and "progress" not in reply["data"]
    damage(export(tmp_path / "exports/bad", sha="c" * 64), "part")
    wanted = {"job": call(service, "import", {"export": "bad"})["data"]["job"]}
    search_jobs.work(tmp_path / "index.sqlite", tmp_path / "exports")
    reply = call(service, "job", wanted)
    assert (reply["status"], reply["error"]["code"], reply["data"]["state"]) == ("error", "EXPORT_INVALID", "failed")
    # The question was a good one, so it is no error of HTTP and none of the server's calls.
    http = asyncio.run(service.routes()["/v1/job"](json.dumps(wanted).encode()))
    assert http == (200, reply) and server_state.outcome(http) is None
    http = asyncio.run(service.routes()["/v1/job"](json.dumps({"job": "0" * 64}).encode()))
    assert http[0] == 404 and server_state.outcome(http) == "JOB_UNKNOWN"


@pytest.fixture
def server(tmp_path):
    """The real server with the process that watches it and the one that indexes."""
    pytest.importorskip("mcp")
    (tmp_path / "exports").mkdir()
    (tmp_path / "token").write_text(TOKEN)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen(
        [sys.executable, "-B", "-m", "commands.search_http", "--exports", str(tmp_path / "exports"), "--index",
         str(tmp_path / "index.sqlite"), "--token-file", str(tmp_path / "token"), "--port", str(port)], cwd=ROOT)
    url = f"http://127.0.0.1:{port}"

    def post(path, body=None, token=TOKEN, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body or {}).encode()
        request = urllib.request.Request(url + path, data, {"Authorization": f"Bearer {token}", "Content-Type": kind})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=20) as reply:
                return reply.status, answers.check(json.loads(reply.read()))
        except urllib.error.HTTPError as exc:
            return exc.code, answers.check(json.loads(exc.read()))

    wait(lambda: post("/v1/status")[0] == 200)
    yield process, url, post
    process.terminate()
    process.wait(20)


def wait(condition, seconds=40):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if found := condition():
                return found
        except OSError:
            pass
        time.sleep(0.2)
    raise AssertionError("Nothing happened in time.")


def children(pid):
    # Linux lists a child under the thread that started it.
    return [int(child) for path in Path(f"/proc/{pid}/task").glob("*/children") for child in path.read_text().split()]


@linux
def test_an_export_that_appears_is_found_by_agents_and_programs(server, tmp_path):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    process, url, post = server
    assert post("/v1/search", {"query": "readSensorValue"})[1]["data"]["hits"] == []
    export(tmp_path / "exports/station")
    status, reply = post("/v1/import", {"export": "station"})
    assert status == 200 and reply["data"]["state"] in ("queued", "running", "done")
    number = reply["data"]["job"]
    wait(lambda: post("/v1/job", {"job": number})[1]["data"]["state"] == "done")

    async def agent():
        async with streamablehttp_client(url + "/mcp", headers={"Authorization": f"Bearer {TOKEN}"}) as (rx, tx, _):
            async with ClientSession(rx, tx) as client:
                await client.initialize()
                names = [tool.name for tool in (await client.list_tools()).tools]
                hit = (await client.call_tool("search", {"query": "readSensorValue"})).structuredContent["data"]["hits"][0]
                record = (await client.call_tool("get_evidence", {"evidence": hit["evidence"]})).structuredContent
                wrong = await client.call_tool("search", {"query": "->"})
                return names, hit, record["data"]["record"], wrong.isError

    names, hit, record, wrong = asyncio.run(agent())
    # An agent cannot start an import.
    assert names == ["collection_status", "search", "get_evidence", "server_status"] and wrong is True
    assert record["address"] == hit["address"] == "00101000"
    assert post("/v1/search", {"query": "readSensorValue"})[1]["data"]["hits"][0].items() >= {**hit, "excerpts": [{"field": "name", "text": "readSensorValue"}, *hit["excerpts"]]}.items()
    # A program gets every field, and an agent what it needs first.
    whole = post("/v1/evidence", {"evidence": hit["evidence"]})[1]["data"]["record"]
    assert whole["entry"] == "00101000" and "entry" not in record and whole["decompiled.c"] == record["decompiled.c"]

    # The process that indexes comes back by itself, and searches work meanwhile.
    service, = children(process.pid)
    indexer, = children(service)
    os.kill(indexer, signal.SIGKILL)
    wait(lambda: post("/v1/status")[1]["data"]["indexing"] is False)
    assert post("/v1/search", {"query": "station_report"})[1]["data"]["hits"]
    wait(lambda: post("/v1/status")[1]["data"]["indexing"] is True)


@linux
def test_http_requests_need_the_token_and_json(server):
    post = server[2]
    def refused(*args, **options):
        status, reply = post(*args, **options)
        return status, reply["error"]["code"], reply["data_schema"]

    assert refused("/v1/status", token="x" * 43) == (401, "WRONG_TOKEN", None)
    assert refused("/v1/status", kind="text/plain") == (415, "NOT_JSON", None)
    assert post("/v1/search", b"[" * 200_000)[1]["error"]["code"] == "INVALID_ARGUMENTS"
    assert post("/v1/search", {"query": "x", "limit": 1.0})[0] == 200
    assert post("/v1/search", b"{")[0] == 400 and post("/v1/search", b"[]")[0] == 400
    assert post("/v1/search", {"query": "x", "collection": "none"})[0] == 404
    assert refused("/v1/search", b'{"query": "' + b"x" * (1 << 20) + b'"}') == (413, "TOO_LONG", None)
    assert refused("/v1/other") == (404, "PATH_UNKNOWN", None)
    assert refused("/v1/health") == (404, "PATH_UNKNOWN", None)


@linux
def test_an_import_that_ends_its_process_fails_and_a_deleted_index_is_made_again(tmp_path, monkeypatch):
    """The real loop, with an import that kills its process. The index is new, so no import has succeeded yet."""
    export(tmp_path / "exports/poison", name="poison", created="2026-09-09T00:00:00Z")
    export(tmp_path / "exports/station")
    index = tmp_path / "index.sqlite"
    code = ("import os, sys; from pathlib import Path; from commands import search_index, search_jobs; add = search_index.add\n"
            "def fatal(path, folder, progress, check=True): return os._exit(9) if folder.name == 'poison' else add(path, folder, progress)\n"
            "search_index.add = fatal; search_jobs.watch(Path(sys.argv[1]), Path(sys.argv[2]), 0.1)")
    started = []

    class Process(subprocess.Popen):
        def __init__(self, _):
            started.append(self)
            if len(started) == 1:
                self.returncode = 1
                raise BlockingIOError(11, "Resource temporarily unavailable")
            super().__init__([sys.executable, "-B", "-c", code, str(index), str(tmp_path / "exports")], cwd=ROOT)

    def states():
        return {job["source"]: job["state"] for job in search_jobs.jobs(index)}

    monkeypatch.setattr(search_http.subprocess, "Popen", Process)
    monkeypatch.setattr(search_http, "RESTART_SECONDS", 0.1)
    indexer = search_http.Indexer(index, tmp_path / "exports")
    try:
        wait(lambda: states() == {"poison": "failed", "station": "done"})
        assert len(started) == 1 + search_jobs.ATTEMPTS + 1 and indexer.running()
        # The running process notices that the index is gone.
        (tmp_path / "exports/poison/manifest.json").unlink()
        for path in tmp_path.glob("index.sqlite*"):
            path.unlink(missing_ok=True)  # SQLite removes its own two when it closes the index
        wait(lambda: index.exists() and states() == {"station": "done"} and search_index.collections(index))
        assert len(started) == 1 + search_jobs.ATTEMPTS + 1
    finally:
        monkeypatch.setattr(search_http, "RESTART_SECONDS", 1000)
        started[-1].kill()
        started[-1].wait()
