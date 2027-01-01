"""Keyword search over full Ghidra exports: the index, its jobs and the command."""

import asyncio
import hashlib
import json
import os
import shutil
import signal
import sqlite3
import sys
import threading
import time
import types
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commands import program_search, search_http, search_index, search_jobs  # noqa: E402
from commands.ghidra_reader import facts  # noqa: E402
from containers import source_sample  # noqa: E402
from containers.export_sample import STATION, export, function, text  # noqa: E402
from tests import answers  # noqa: E402

@pytest.fixture
def index(tmp_path):
    path = tmp_path / "data/index.sqlite"
    path.parent.mkdir()
    search_index.add(path, export(tmp_path / "exports/station"))
    return path


def names(index, query, **options):
    return [hit["name"] for hit in search_index.search(index, query, **options)["hits"]]


@pytest.mark.parametrize("query, expected", [
    ("readSensorValue", ["readSensorValue", "station_report"]),
    ("sensor value", ["readSensorValue", "station_report"]),       # The parts of a camelCase name.
    ("STATION_REPORT", ["station_report"]),
    ("ensorVal", ["readSensorValue"]),                              # A part of a name.
    ('"sensor lost"', ["station_report", "s_sensor"]),
    ('"lost sensor"', []),
    ("0x1f40", ["readSensorValue"]), ("8000", ["readSensorValue"]), ("0x00001F40u", ["readSensorValue"]),
    ("-1", ["FUN_00101200"]), ("4294967295", ["FUN_00101200"]),
    ("millivolts", ["Station"]), ("calibration offset", ["Station"]),
    ("00101100", ["station_report"]), ("0x101100", ["station_report"]),
    ("0x101120", ["station_report"]),                               # An address inside the function.
    ("probe", ["station_report"]), ("calib*", ["Station"]), ("calib", []),
    ("adc -> channel", ["readSensorValue"]),
    ("printf zebra", ["station_report"]),
])
def test_each_kind_of_question_finds_its_records(index, query, expected):
    found = names(index, query)
    assert sorted(found) == sorted(expected) and found[:1] == expected[:1]


def test_a_reply_says_when_no_record_has_every_word(index):
    assert search_index.search(index, "printf")["matched"] == "all_words"
    assert search_index.search(index, "printf zebra")["matched"] == "any_word"


def test_kind_field_and_program_narrow_a_search(index, tmp_path):
    assert names(index, "sensor", kind="string") == ["s_sensor"]
    assert names(index, "printf", field="name") == [] and names(index, "printf", field="code") == ["station_report"]
    search_index.add(index, export(tmp_path / "exports/new", [function("readSensorValue", "00200000")], sha="b" * 64))
    assert names(index, "readSensorValue", collection="station@bbbb") == ["readSensorValue"]
    with pytest.raises(search_index.Problem, match="COLLECTION_AMBIGUOUS") as caught:
        search_index.search(index, "sensor", collection="station")
    assert caught.value.details == {"choices": ["station@" + "a" * 12, "station@" + "b" * 12]}
    with pytest.raises(search_index.Problem, match="COLLECTION_UNKNOWN"):
        search_index.search(index, "sensor", collection="other")


@pytest.mark.parametrize("query, start, end", [
    ("0x5a31", 1, 1), ("QUIETLIM", 1, 1), ("about", 0, 1), ("QUIETLIM 0x5a31", 1, 1), ("about QUIETLIM 0x5a31", 1, 1), ("quietl*", 1, 1),
    ("sensor", 1, 1), ('"last one"', 1, 0), ("nothing", 0, 1)])
def test_an_excerpt_of_a_long_line_shows_the_words_that_were_found(query, start, end):
    line = f"| About {'this register ' * 20}| QUIETLIM | 0x5a31 | readSensorValue {'and more ' * 30}| last one"
    text = search_index._part(line, search_index._terms(query))
    assert (text[0] == "…", text[-1] == "…") == (start, end) and len(text) <= search_index.LINE_CHARS + 2 and text.strip("…") in line
    if query not in ("nothing", "about QUIETLIM 0x5a31"):
        assert all(word.strip('"*').lower() in text.lower() for word in (query.split() if '"' not in query else [query]))


def test_an_excerpt_of_a_very_long_match_shows_its_beginning():
    word, far = "w" * 180, "alpha" + " " * 180 + "beta"
    for query, line in ((word, "x " * 200 + word), ('"alpha beta"', "x " * 200 + far)):
        assert word[:100] in (text := search_index._part(line, search_index._terms(query))) or "alpha" in text


def test_an_excerpt_shows_the_line_and_its_number(index):
    hit, = search_index.search(index, "printf")["hits"]
    assert hit["excerpts"] == [{"field": "code", "text": 'printf("sensor lost");', "line": 4}]
    hit, = search_index.search(index, "0x1f40")["hits"]
    assert {"field": "number", "text": "8000 (0x1f40)"} in hit["excerpts"]
    assert (hit["collection"], hit["revision"], hit["address"], hit["kind"]) == ("station@" + "a" * 12, None, "00101000", "function")


def test_evidence_is_the_whole_record_with_its_source(index):
    hit = search_index.search(index, "station_report")["hits"][0]
    reply = search_index.evidence(index, hit["evidence"])
    assert reply["source"]["sha256"] == "a" * 64 and reply["omitted"] == {}
    assert reply["record"]["strings"] == STATION[1]["strings"] and "  int v = readSensorValue(3);" in reply["record"]["decompiled.c"]
    with pytest.raises(search_index.Problem, match="FIELD_UNKNOWN") as wrong:
        search_index.evidence(index, hit["evidence"], field="nothing")
    # Each name that the error gives can be read, and none that the whole record has is missing.
    choices = wrong.value.details["choices"]
    for field in choices:
        assert search_index.evidence(index, hit["evidence"], field=field)["record"][field], field
    assert {key for key, value in reply["record"].items() if value} <= set(choices) and "code" not in choices
    with pytest.raises(search_index.Problem, match="EVIDENCE_UNKNOWN"):
        search_index.evidence(index, hit["evidence"][:-16] + "0" * 16)


def test_long_fields_are_named_and_read_in_parts(tmp_path):
    index = tmp_path / "index.sqlite"
    code = [f"  step({number});" for number in range(9_000)]
    rows = [{"address": f"{number:08x}", "bytes": "90", "text": "NOP"} for number in range(3_000)]
    search_index.add(index, export(tmp_path / "e", [function("long_one", "00100000", "\n".join(code), disassembly=rows)]))
    reference = search_index.search(index, "long_one")["hits"][0]["evidence"]
    reply = search_index.evidence(index, reference)
    assert reply["omitted"].keys() == {"decompiled.c", "disassembly"} and len(json.dumps(reply)) < 1.2 * search_index.PAGE_CHARS
    for field, whole in (("decompiled.c", code), ("disassembly", rows)):
        parts, offset = [], 0
        while offset is not None:
            page = search_index.evidence(index, reference, field=field, offset=offset)
            assert len(json.dumps(page)) < 1.2 * search_index.PAGE_CHARS
            parts += page["record"][field]
            offset = page["next_offset"]
        assert parts == whole


def test_pages_have_every_hit_once(tmp_path):
    index = tmp_path / "index.sqlite"
    rows = [function(f"motor_{number}", f"{0x100000 + number * 64:08x}") for number in range(70)]
    rows += [function(f"other_{number}", f"{0x200000 + number * 64:08x}", "  motor(1);") for number in range(40)]
    search_index.add(index, export(tmp_path / "e", rows))
    found, cursor = [], None
    while True:
        page = search_index.search(index, "motor", limit=7, cursor=cursor)
        found += [hit["name"] for hit in page["hits"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert len(found) == 110 and len(set(found)) == 110 and all(name.startswith("motor") for name in found[:70])
    first = search_index.search(index, "motor", limit=7)["next_cursor"]
    search_index.add(index, export(tmp_path / "f", rows[:1], sha="c" * 64))
    with pytest.raises(search_index.Problem, match="INDEX_CHANGED"):
        search_index.search(index, "motor", limit=7, cursor=first)


def test_later_pages_go_on_in_the_same_way(tmp_path):
    index = tmp_path / "index.sqlite"
    search_index.add(index, export(tmp_path / "e", [
        function(f"f_{number}", f"{0x100000 + number * 64:08x}", "  alpha();" if number % 2 else "") for number in range(30)]))
    first = search_index.search(index, "alpha zebra", limit=10)
    second = search_index.search(index, "alpha zebra", limit=10, cursor=first["next_cursor"])
    assert (first["matched"], second["matched"], len(second["hits"]), second["next_cursor"]) == ("any_word", "any_word", 5, None)


def test_a_cut_list_of_names_is_said(tmp_path, monkeypatch):
    index = tmp_path / "index.sqlite"
    search_index.add(index, export(tmp_path / "e", [function(f"xmotor{n}", f"{0x100000 + n * 64:08x}") for n in range(12)]))
    assert search_index.search(index, "moto")["incomplete"] is False
    monkeypatch.setattr(search_index, "MAX_NAMES", 5)
    assert search_index.search(index, "moto")["incomplete"] is True and len(names(index, "moto")) == 5


def test_camel_case_parts_and_long_runs_of_letters(tmp_path):
    index = tmp_path / "index.sqlite"
    rows = [function(name, f"{0x100000 + n * 64:08x}") for n, name in enumerate(
        ["Timer3Handler", "uartRx1Buffer", "readADC2Value", "HTTPServerInit"])]
    rows.append(text("a" * 300_000 + " needle", "00200000"))
    begin = time.monotonic()
    search_index.add(index, export(tmp_path / "e", rows))
    for query, name in (("timer handler", "Timer3Handler"), ("rx buffer", "uartRx1Buffer"), ("rx1 buffer", "uartRx1Buffer"),
                        ("adc value", "readADC2Value"), ("http server", "HTTPServerInit")):
        reply = search_index.search(index, query)
        assert ([hit["name"] for hit in reply["hits"]], reply["matched"]) == ([name], "all_words"), query
    assert len(names(index, "needle")) == 1 and time.monotonic() - begin < 5


def test_text_that_is_not_unicode_can_be_found_and_opened(tmp_path):
    index = tmp_path / "index.sqlite"
    search_index.add(index, export(tmp_path / "e", [text("broken \ud800 half", "00200000")]))
    assert search_index.load(b'{"a": "\xed\xa0\x80"}') == {"a": "\\ud800"} and search_index.load('{"a": "\ud55c"}'.encode()) == {"a": "\ud55c"}
    hit, = search_index.search(index, "broken half")["hits"]
    reply = search_index.evidence(index, hit["evidence"])
    assert reply["record"]["value"] == "broken \\ud800 half" and json.dumps(reply, ensure_ascii=False).encode("utf-8")


def test_a_long_object_is_read_in_parts(tmp_path):
    index = tmp_path / "index.sqlite"
    listing = [{"address": f"{n:08x}", "type": "EOL", "text": "note " * 20} for n in range(2_000)]
    search_index.add(index, export(tmp_path / "e", [
        function("noted", "00100000", comments={"function": "short", "repeatable": None, "listing": listing})]))
    reply = search_index.evidence(index, search_index.search(index, "noted")["hits"][0]["evidence"])
    assert reply["record"]["comments.function"] == "short" and reply["omitted"].keys() == {"comments.listing"}


@pytest.mark.parametrize("query, options, code", [
    ("", {}, "INVALID_QUERY"), ("-> _ *", {}, "INVALID_QUERY"), ("a " * 17, {}, "INVALID_QUERY"), ("x" * 501, {}, "INVALID_QUERY"),
    ("a\0b", {}, "INVALID_QUERY"), (None, {}, "INVALID_QUERY"),
    ("a", {"limit": 0}, "INVALID_ARGUMENTS"), ("a", {"limit": 51}, "INVALID_ARGUMENTS"), ("a", {"limit": True}, "INVALID_ARGUMENTS"),
    ("a", {"kind": "x"}, "INVALID_ARGUMENTS"), ("a", {"field": "name} : x"}, "INVALID_ARGUMENTS"),
    ("a", {"cursor": "x"}, "INVALID_CURSOR"), ("a", {"cursor": "2-all-99999-0123456789ab"}, "INVALID_CURSOR"), ("\ud800", {}, "INVALID_QUERY"),
])
def test_wrong_questions_get_a_code(index, query, options, code):
    with pytest.raises(search_index.Problem, match=code):
        search_index.search(index, query, **options)


@pytest.mark.parametrize("query", ["a\"b", "AND OR NOT", "NEAR(a b)", "name:x", "{name}", "a^b", "'); DROP TABLE record;--",
                                   "é", "日本語", "0x", "0xffffffffffffffffff", "9" * 40])
def test_signs_of_the_query_language_are_only_text(index, query):
    search_index.search(index, query)
    assert names(index, "station_report")


def snapshot(index):
    with sqlite3.connect(index) as db:
        words = db.execute("SELECT rowid FROM words WHERE words MATCH 'int OR sensor OR undefined OR a*' ORDER BY rowid").fetchall()
        return (db.execute("SELECT p.name, kind, key, digest FROM record JOIN program p ON p.id = program ORDER BY 1, 2, 3").fetchall(),
                len(words), db.execute("SELECT count(*) FROM span").fetchone())


def test_a_new_revision_changes_only_what_differs(tmp_path):
    index, other = tmp_path / "index.sqlite", tmp_path / "other.sqlite"
    search_index.add(index, export(tmp_path / "e", revision=3))
    again = [function("readTemperature", "00101000", "  return adc[channel];"), *STATION[1:3], STATION[4], function("added_one", "00103000")]
    reply = search_index.add(index, export(tmp_path / "f", again, revision=4))
    assert {key: reply[key] for key in ("collection", "revision", "state", "added", "updated", "kept", "removed")} == {
        "collection": "lab/Weather/v1/station", "revision": 4, "state": "updated", "added": 1, "updated": 1, "kept": 3, "removed": 1}
    assert names(index, "0x1f40") == [] and names(index, "millivolts") == [] and names(index, "readTemperature") == ["readTemperature"]
    # The result is the same as that of an index made from the new revision alone.
    search_index.add(other, tmp_path / "f")
    assert snapshot(index) == snapshot(other)
    # The check itself is wrong for this kind of table in older versions, such as that of Rocky 8.
    if sqlite3.sqlite_version_info >= (3, 45):
        with sqlite3.connect(index) as db:
            db.execute("INSERT INTO words (words) VALUES ('integrity-check')")
    with pytest.raises(search_index.Problem, match="EXPORT_OLDER"):
        search_index.add(index, tmp_path / "e")
    assert search_index.add(index, tmp_path / "f")["state"] == "unchanged"


def test_another_build_is_another_program(index, tmp_path):
    search_index.add(index, export(tmp_path / "exports/new", sha="b" * 64))
    assert [row["collection"] for row in search_index.collections(index)] == ["station@" + "a" * 12, "station@" + "b" * 12]
    search_index.remove(index, "station@" + "a" * 12)
    assert {hit["collection"] for hit in search_index.search(index, "sensor")["hits"]} == {"station@" + "b" * 12}


def test_two_builds_with_one_file_name_are_told_apart_in_one_call(tmp_path):
    """T8 of 2.1.2: by what the program files say about themselves. An export from before that says that nobody noted it."""
    index, made = tmp_path / "index.sqlite", {}
    for sha, build_id, debug in (("a", "11" * 20, {"in_file": True, "versions": [5], "elsewhere": False, "separate": None, "used": True}),
                                 ("b", "22" * 20, {"in_file": False, "versions": [], "elsewhere": False, "separate": None, "used": False}), ("c", None, None)):
        folder = export(tmp_path / sha, sha=sha * 64)
        if build_id:
            manifest = json.loads((folder / "manifest.json").read_bytes())
            manifest["tools"]["spt"] = "2.1.2"
            manifest["program"]["facts"] = facts.nothing(9) | {"build_id": build_id, "debug_info": debug, "stripped": not debug["in_file"], "compilers": ["GCC 8.5.0"],
                                                               "languages": {"names": ["C"], "source_files": {"C": 2}, "likely": ["C++"]}}
            (folder / "manifest.json").write_text(json.dumps(manifest))
        search_index.add(index, folder)
    for row in search_index.collections(index):
        made[row["sha256"][0]] = row
    assert {row["file"] for row in made.values()} == {"station"}
    both = {"version": None, "languages": ["C"], "probably_languages": ["C++"], "compilers": ["GCC 8.5.0"]}
    assert made["a"]["facts"] == both | {"build_id": "11" * 20, "debug_info": "DWARF 5, used by Ghidra", "stripped": False}
    assert made["b"]["facts"] == both | {"build_id": "22" * 20, "debug_info": "none", "stripped": True}
    assert (made["a"]["spt"], made["c"]["spt"], made["c"]["facts"]) == ("2.1.2", "not recorded", "not recorded")
    answers = Draft7Validator(json.loads((ROOT / "schemas/answers/spt.collections.1.json").read_bytes())["properties"]["collections"]["items"])
    assert not [error.message for row in made.values() for error in answers.iter_errors(row)]
    # What an older SPT indexed has neither.
    with sqlite3.connect(index) as db:
        db.execute("UPDATE program SET details = json_remove(details, '$.facts', '$.spt')")
    assert {(row["facts"], row["spt"]) for row in search_index.collections(index)} == {("not recorded", "not recorded")}


def damage(folder, how):
    manifest, part = folder / "manifest.json", folder / "records/function-00001.jsonl"
    data = json.loads(manifest.read_text())
    if how == "part":
        part.write_bytes(part.read_bytes().replace(b"printf", b"sprint"))
    elif how == "short":
        part.write_bytes(b"".join(part.read_bytes().splitlines(keepends=True)[:-1]))
    elif how == "missing":
        part.unlink()
    elif how == "format":
        manifest.write_text(json.dumps(dict(data, format="other/1")))
    elif how == "path":
        data["parts"][0]["path"] = "../../secret"
        manifest.write_text(json.dumps(data))
    elif how == "json":
        manifest.write_text("{")
    elif how == "record":
        line = b'{"format": "spt.ghidra-verbose/1-draft", "kind": "function", "id": "x", "name": "x", "status": "complete"}\n'
        part.write_bytes(line)
        data["parts"][-1].update(sha256=hashlib.sha256(line).hexdigest(), records=1)
        manifest.write_text(json.dumps(data))


@pytest.mark.parametrize("how", ["part", "short", "missing", "format", "path", "json", "record"])
def test_a_wrong_export_changes_nothing(index, tmp_path, how):
    before = snapshot(index)
    bad = export(tmp_path / "bad", [*STATION, function("extra", "00105000")], created="2026-02-02T00:00:00Z")
    damage(bad, how)
    with pytest.raises(search_index.Problem, match="EXPORT_INVALID"):
        search_index.add(index, bad)
    assert snapshot(index) == before


def test_items_that_ghidra_did_not_finish_are_counted_and_keep_their_name(tmp_path):
    index = tmp_path / "index.sqlite"
    late = {"format": search_index.FORMAT, "kind": "function", "id": "function:00100000", "name": "slow_one", "status": "timed_out",
            "stage": "decompile", "limit_seconds": 120}
    search_index.add(index, export(tmp_path / "e", [late]))
    row, = search_index.collections(index)
    assert row["missing"]["timed_out"] == 1 and names(index, "slow_one") == ["slow_one"]


def test_jobs_run_once_and_take_the_latest_revision(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "old", revision=3)
    export(root / "team/new", revision=4, created="2026-02-01T00:00:00Z")
    (root / "running").mkdir()
    (root / "running/checkpoint.json").write_text("{}")
    damage(export(root / "bad"), "json")
    damage(export(root / "changed", name="other"), "part")
    search_jobs.scan(index, root)
    assert len(search_jobs.pending(index)["waiting"]) == 3 and len(search_jobs.work(index, root)) == 3
    states = {job["source"]: (job["state"], (job["error"] or {}).get("code")) for job in search_jobs.jobs(index)}
    assert states == {"old": ("skipped", "EXPORT_OLDER"), "team/new": ("done", None), "changed": ("failed", "EXPORT_INVALID")}
    assert search_jobs.problems(root) == (["running"], ["bad"])
    # A second look, or a repeated request, gives the same job and does nothing.
    search_jobs.scan(index, root)
    first = search_jobs.submit(index, root, "team/new")
    assert first == search_jobs.job(index, first["job"]) and first["state"] == "done" and not search_jobs.work(index, root)
    # Asked for by name, a failed export and a program that was removed are tried again.
    export(root / "changed", name="other")
    assert search_jobs.submit(index, root, "changed")["state"] == "queued"
    search_index.remove(index, "lab/Weather/v1/station")
    assert search_jobs.submit(index, root, "team/new")["state"] == "queued"
    search_jobs.work(index, root)
    assert len(search_index.collections(index)) == 2


@pytest.mark.parametrize("name, code", [("..", "EXPORT_UNKNOWN"), ("../secret", "EXPORT_UNKNOWN"), ("/etc", "EXPORT_UNKNOWN"),
                                        ("none", "EXPORT_UNKNOWN"), (".", "EXPORT_UNKNOWN"), ("", "INVALID_ARGUMENTS"),
                                        ("link", "EXPORT_UNKNOWN"), ("empty", "EXPORT_INCOMPLETE")])
def test_only_exports_in_the_folder_can_be_imported(tmp_path, name, code):
    export(tmp_path / "secret")
    (tmp_path / "exports/empty").mkdir(parents=True)
    (tmp_path / "exports/link").symlink_to(tmp_path / "secret")
    with pytest.raises(search_index.Problem, match=code):
        search_jobs.submit(tmp_path / "index.sqlite", tmp_path / "exports", name)


def test_an_export_that_lies_too_deep_is_named(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "a/b/c/reachable")
    export(root / "a/b/c/d/e/deep")
    search_jobs.scan(index, root)
    assert [job["source"] for job in search_jobs.jobs(index)] == ["a/b/c/reachable"]
    assert list(search_jobs.too_deep(root)) == ["a/b/c/d/e/deep"] == program_search.status(index, root)["too_deep"]


def test_a_missing_folder_is_told_and_its_old_records_stay(tmp_path):
    index, projects, documents = tmp_path / "index.sqlite", tmp_path / "projects", tmp_path / "documents"
    documents.mkdir()
    projects.mkdir()
    (documents / "notes.md").write_text("The meter prints a report.\n")
    source_sample.history(projects)
    (projects / "meter.bundle").unlink()
    with search_index.opened(index, write=True):
        pass
    assert search_jobs.look(index, projects, documents) == []
    search_jobs.work(index, tmp_path, projects, documents)
    before = [row["collection"] for row in search_index.collections(index)]
    assert len(before) == 2
    projects.rename(tmp_path / "away")
    assert search_jobs.look(index, projects, documents) == ["projects"]
    projects.mkdir()   # A drive that is not mounted leaves an empty folder.
    documents.rename(tmp_path / "gone")
    assert search_jobs.look(index, projects, documents) == ["projects", "documents"]
    assert [row["collection"] for row in search_index.collections(index)] == before
    index.with_name("missing").write_text('["projects", "documents"]')
    problem = asyncio.run(search_http.Service(index, tmp_path, projects=projects).details())["problem"]
    assert problem["code"] == "FOLDER_MISSING" and "for projects and for documents" in problem["message"]
    assert program_search.status(index, tmp_path)["collections"]
    # What goes away while the indexing process is busy shows at once.
    index.with_name("missing").unlink()
    projects.rmdir()
    problem = asyncio.run(search_http.Service(index, tmp_path, projects=projects, documents=tmp_path).details())["problem"]
    assert "the folder for projects. " in problem["message"]


def test_a_drive_that_does_not_answer_hides_nothing_else(tmp_path, monkeypatch):
    index, release = tmp_path / "index.sqlite", threading.Event()
    with search_index.opened(index, write=True):
        pass
    monkeypatch.setattr(search_http.os, "access", lambda *_: release.wait(10))
    service = search_http.Service(index, tmp_path, frozen=lambda: True)

    async def main():
        try:
            return [(await service.details())["problem"]["code"] for _ in range(2)]
        finally:
            release.set()
    assert asyncio.run(main()) == ["INDEXER_STUCK"] * 2


def test_a_drive_that_stays_silent_is_told_instead_of_what_was_found_before(tmp_path, monkeypatch):
    index, release = tmp_path / "index.sqlite", threading.Event()
    with search_index.opened(index, write=True):
        pass
    service = search_http.Service(index, tmp_path, projects=tmp_path / "none")

    async def main():
        codes = [(await service.details())["problem"]["code"]]
        monkeypatch.setattr(search_http.os, "access", lambda *_: release.wait(10))
        monkeypatch.setattr(search_http, "SILENT_SECONDS", 0.5)
        try:
            codes.append((await service.details())["problem"]["code"])
        finally:
            release.set()
        monkeypatch.setattr(search_http, "SILENT_SECONDS", 30)
        await service.details()
        return codes, (await service.details())["state"]
    assert asyncio.run(main()) == (["FOLDER_MISSING", "FOLDER_SILENT"], "ready")


def test_an_indexing_process_that_does_nothing_is_told(tmp_path, monkeypatch):
    index = tmp_path / "index.sqlite"
    monkeypatch.setattr(search_http, "LOOK_SECONDS", 0.05)
    monkeypatch.setattr(search_http, "FROZEN_SECONDS", 1)
    monkeypatch.setattr(search_http, "RESTART_SECONDS", 3600)
    with search_index.opened(index, write=True):
        pass
    indexer = search_http.Indexer(index, tmp_path)
    try:
        end = time.monotonic() + 20
        while search_jobs.looked(index) is None and time.monotonic() < end:
            time.sleep(0.05)
        os.kill(indexer._child.pid, signal.SIGSTOP)
        service = search_http.Service(index, tmp_path, indexer.running, frozen=indexer.frozen)
        assert asyncio.run(service.details())["state"] == "ready"
        while not indexer.frozen() and time.monotonic() < end:
            time.sleep(0.05)
        assert asyncio.run(service.details())["problem"]["code"] == "INDEXER_STUCK"
    finally:
        indexer._child.kill()
        indexer._child.wait()
        time.sleep(0.2)


def test_an_export_that_is_still_copied_is_indexed_when_it_is_complete(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "station")
    part = root / "station/records/function-00001.jsonl"
    whole = part.read_bytes()
    part.write_bytes(whole[:100])
    search_jobs.scan(index, root)
    assert search_jobs.jobs(index) == [] and search_jobs.problems(root) == (["station"], [])
    with pytest.raises(search_index.Problem, match="EXPORT_INCOMPLETE"):
        search_jobs.submit(index, root, "station")
    part.write_bytes(whole)
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    assert names(index, "station_report") == ["station_report"]


@pytest.mark.skipif(sys.platform != "linux", reason="needs names that are not UTF-8, and pipes")
def test_one_bad_folder_does_not_stop_the_others(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "deep")
    (root / "deep/manifest.json").write_text("[" * 200_000)
    export(root / os.fsdecode(b"a\xe9"), name="latin")
    part = export(root / "pipe", name="pipe") / "records/function-00001.jsonl"
    part.unlink()
    os.mkfifo(part)
    export(root / "station")
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    assert [job["source"] for job in search_jobs.jobs(index)] == ["station"] and names(index, "station_report")
    waiting, broken = search_jobs.problems(root)
    assert waiting == ["pipe"] and sorted(broken) == ["a?", "deep"]


def test_a_failed_export_is_tried_again_later_but_not_for_ever(tmp_path, monkeypatch):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "station")
    monkeypatch.setattr(search_index, "add", lambda *_: 1 / 0)
    for count in range(1, 6):
        search_jobs.scan(index, root)
        ran = search_jobs.work(index, root)
        assert len(ran) == (count == 1)
    monkeypatch.setattr(search_jobs, "RETRY_SECONDS", -5)
    for count in range(2, 6):
        search_jobs.scan(index, root)
        assert len(search_jobs.work(index, root)) == (count <= search_jobs.ATTEMPTS)
    monkeypatch.undo()
    assert search_jobs.submit(index, root, "station")["state"] == "queued"
    search_jobs.work(index, root)
    assert search_jobs.jobs(index)[0]["state"] == "done"


def test_an_export_that_ends_the_process_does_not_keep_the_others_waiting(tmp_path, monkeypatch):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "big", name="big", created="2026-05-05T00:00:00Z")
    export(root / "station")
    search_jobs.scan(index, root)
    add = search_index.add

    def killed(path, folder, progress, check=True):
        if folder.name == "big":
            raise KeyboardInterrupt
        return add(path, folder, progress, check)

    monkeypatch.setattr(search_index, "add", killed)
    # A normal stop, such as a reboot, does not count.
    for number in range(2 * search_jobs.ATTEMPTS):
        with pytest.raises(KeyboardInterrupt):
            search_jobs.work(index, root)
        if number >= search_jobs.ATTEMPTS:
            search_jobs.cut_off(index, crashed=True)
    search_jobs.work(index, root)
    assert {job["source"]: job["state"] for job in search_jobs.jobs(index)} == {"big": "failed", "station": "done"}


def test_only_the_import_that_ran_is_blamed_for_a_crash(tmp_path, monkeypatch):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "innocent", name="innocent")
    search_jobs.scan(index, root)
    # A stop cut this import off.
    with sqlite3.connect(tmp_path / "jobs.sqlite") as db:
        db.execute("UPDATE job SET state = 'running'")
    export(root / "poison", name="poison", created="2026-05-05T00:00:00Z")
    add = search_index.add

    def killed(path, folder, progress, check=True):
        if folder.name == "poison":
            raise KeyboardInterrupt
        return add(path, folder, progress, check)

    monkeypatch.setattr(search_index, "add", killed)
    for _ in range(search_jobs.ATTEMPTS):
        with pytest.raises(KeyboardInterrupt):
            search_jobs.watch(index, root)
        search_jobs.cut_off(index, crashed=True)
    search_jobs.work(index, root)
    assert {job["source"]: job["state"] for job in search_jobs.jobs(index)} == {"innocent": "done", "poison": "failed"}
    # The process can end after the import and before the note about it.
    with sqlite3.connect(tmp_path / "jobs.sqlite") as db:
        db.execute("UPDATE job SET state = 'queued', attempts = ? WHERE source = 'innocent'", (search_jobs.ATTEMPTS,))
    search_jobs.work(index, root)
    assert {job["source"]: job["state"] for job in search_jobs.jobs(index)} == {"innocent": "done", "poison": "failed"}


def test_an_older_copy_of_the_index_is_brought_up_to_date(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"

    def cycle():
        search_jobs.settle(index)
        search_jobs.scan(index, root)
        search_jobs.work(index, root)
        search_jobs.settle(index)
        return [row["collection"].split("@")[0] for row in search_index.collections(index)]

    export(root / "one", name="one")
    assert cycle() == ["one"]
    with sqlite3.connect(index) as db, sqlite3.connect(tmp_path / "copy") as copy:
        db.backup(copy)
    export(root / "two", name="two")
    assert cycle() == cycle() == ["one", "two"]
    for path in tmp_path.glob("index.sqlite*"):
        path.unlink()
    (tmp_path / "copy").rename(index)
    assert cycle() == ["one", "two"]
    # A program that was taken out stays out.
    search_index.remove(index, search_index.collections(index)[0]["collection"])
    assert cycle() == ["two"]


@pytest.mark.parametrize("change", [
    {"created": None}, {"created": ["x"]}, {"parts": [{"path": "records/function-00001.jsonl"}]}, {"counts": {}},
    {"source": {"server": "a", "repository": "b", "program_path": "/c", "revision": [1]}},
    {"source": {"server": "a", "repository": "b", "program_path": "/c", "revision": 1 << 70}}, {"decompile_errors": 1},
    {"counts": dict.fromkeys(search_index.KINDS, {"total": float("inf"), "timed_out": 0, "error": 0})}])
def test_a_manifest_that_makes_no_sense_is_named(tmp_path, change):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    path = export(root / "odd") / "manifest.json"
    path.write_text(json.dumps(json.loads(path.read_text()) | change))
    export(root / "good")
    search_jobs.scan(index, root)
    assert [job["source"] for job in search_jobs.jobs(index)] == ["good"] and search_jobs.problems(root) == ([], ["odd"])
    with pytest.raises(search_index.Problem, match="EXPORT_INVALID"):
        search_jobs.submit(index, root, "odd")


def test_kinds_of_a_later_export_are_left_out_and_named(tmp_path):
    path = export(tmp_path / "later") / "manifest.json"
    data = json.loads(path.read_text())
    data["kinds"].append("memory")
    data["counts"]["memory"] = {"total": 7}
    for name in ("records/memory-00001.jsonl", "derived/global_access-00001.jsonl"):
        data["parts"].append({"path": name, "kind": "memory", "bytes": 1, "records": 7, "sha256": "0"})
    path.write_text(json.dumps(data))
    index = tmp_path / "index.sqlite"
    assert search_index.add(index, tmp_path / "later")["added"] == len(STATION)
    (details,) = search_index.collections(index)
    assert details["missing"]["not_indexed"] == ["memory"] and "memory" not in details["records"]


@pytest.mark.parametrize("change", [
    lambda data: data["kinds"].append({"a": 1}), lambda data: data["parts"].pop(),
    lambda data: data["parts"][-1].update(path="records/functions-00001.jsonl"),
    lambda data: data["parts"][-1].update(path="derived/function-00001.jsonl"),
    lambda data: data["parts"][-1].update(kind="memory"), lambda data: data["counts"]["function"].update(total=99)])
def test_a_known_kind_is_never_dropped_or_miscounted(tmp_path, change):
    path = export(tmp_path / "odd") / "manifest.json"
    data = json.loads(path.read_text())
    assert data["parts"][-1]["kind"] == "function"
    change(data)
    path.write_text(json.dumps(data))
    with pytest.raises(search_index.Problem, match="EXPORT_INVALID"):
        search_index.add(tmp_path / "index.sqlite", tmp_path / "odd")


def test_half_a_character_in_a_manifest_is_written_as_an_escape(tmp_path):
    path = export(tmp_path / "odd") / "manifest.json"
    data = json.loads(path.read_text())
    data["program"]["file_name"] = "a\ud800"
    path.write_text(json.dumps(data))
    search_index.add(tmp_path / "index.sqlite", tmp_path / "odd")
    assert search_index.collections(tmp_path / "index.sqlite")[0]["file"] == "a\\ud800"


def test_a_number_in_a_name_is_no_word(tmp_path):
    assert "7" not in search_index._camel("iVar7 readSensor2Value").split()


def test_a_full_disk_is_said_and_tried_again_until_there_is_room(tmp_path, monkeypatch):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "one", [function(f"motor_{number}", f"{0x100000 + number * 64:08x}", "  x = 1;" * 500) for number in range(300)])
    monkeypatch.setattr(search_jobs, "RETRY_SECONDS", -1)
    with search_index.opened(index, write=True) as db:
        pages = db.execute("PRAGMA page_count").fetchone()[0]
    connect = search_index.sqlite3.connect

    def small(*arguments, **options):
        db = connect(*arguments, **options)
        db.execute(f"PRAGMA max_page_count = {pages + 5}")
        return db

    monkeypatch.setattr(search_index.sqlite3, "connect", small)
    for _ in range(search_jobs.ATTEMPTS + 1):
        search_jobs.scan(index, root)
        search_jobs.work(index, root)
        assert [(job["state"], job["error"]["code"]) for job in search_jobs.jobs(index)] == [("failed", "INDEX_FULL")]
    monkeypatch.setattr(search_index.sqlite3, "connect", connect)
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    assert search_jobs.jobs(index)[0]["state"] == "done" and names(index, "motor_7")[0] == "motor_7"


def test_with_no_room_at_all_an_unreadable_index_is_not_called_damaged(tmp_path, monkeypatch):
    index = tmp_path / "index.sqlite"
    index.write_bytes(b"no database" * 1000)
    (tmp_path / "jobs.sqlite").write_bytes(b"no database" * 1000)
    for free, codes in ((1 << 30, ("INDEX_DAMAGED", "JOBS_UNAVAILABLE")), (16 << 10, ("INDEX_FULL", "INDEX_FULL"))):
        monkeypatch.setattr(shutil, "disk_usage", lambda _, free=free: types.SimpleNamespace(free=free))
        for ask, code in zip((lambda: search_index.search(index, "motor"), lambda: search_jobs.jobs(index)), codes):
            with pytest.raises(search_index.Problem, match=code):
                ask()


def test_a_damaged_list_of_imports_is_made_again_and_the_index_stays(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "station")
    search_jobs.settle(index)
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    shutil.rmtree(root / "station")   # The index has the only copy now.
    (tmp_path / "jobs.sqlite").write_bytes(b"no database" * 1000)
    with pytest.raises(search_index.Problem, match="JOBS_UNAVAILABLE"):
        search_jobs.pending(index)
    # What the message says to do.
    for path in tmp_path.glob("jobs.sqlite*"):
        path.unlink()
    search_jobs.settle(index)
    assert not any(found for key, found in search_jobs.pending(index).items() if key != "imported") and names(index, "station_report") == ["station_report"]


def test_an_export_made_again_or_closed_takes_its_failure_away(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    for name in ("again", "closed"):
        damage(export(root / name, name=name), "part")
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    assert {job["state"] for job in search_jobs.jobs(index)} == {"failed"}
    export(root / "again", name="again", created="2026-03-03T00:00:00Z")
    export(root / "good")
    manifest = json.loads((root / "closed/manifest.json").read_text())
    del manifest["parts"][0]["bytes"]
    (root / "closed/manifest.json").write_text(json.dumps(manifest))
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    assert {job["source"]: job["state"] for job in search_jobs.jobs(index)} == {"again": "done", "good": "done"}
    assert search_jobs.problems(root) == ([], ["closed"])


@pytest.mark.skipif(sys.platform != "linux" or os.getuid() == 0, reason="root can read every file")
def test_a_failed_export_that_becomes_unreadable_does_not_stop_the_others(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    damage(export(root / "bad", name="bad"), "part")
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    export(root / "good")
    export(root / "parts", name="parts")
    (root / "bad").chmod(0)
    (root / "parts/records").chmod(0)
    part = export(root / "part", name="part") / "records/function-00001.jsonl"
    part.chmod(0)
    try:
        search_jobs.scan(index, root)
        search_jobs.work(index, root)
        assert [job["source"] for job in search_jobs.jobs(index)] == ["good"]
        assert sorted(search_jobs.problems(root)[1]) == ["bad", "part", "parts"]
        for name in ("bad", "part", "parts"):
            with pytest.raises(search_index.Problem, match="EXPORT_UNREADABLE"):
                search_jobs.submit(index, root, name)
        with pytest.raises(search_index.Problem, match="EXPORT_UNKNOWN"):
            search_jobs.submit(index, root, "x" * 300)
        part.chmod(0o600)
        search_jobs.scan(index, root)
        search_jobs.work(index, root)
        assert {job["source"]: job["state"] for job in search_jobs.jobs(index)} == {"good": "done", "part": "done"}
    finally:
        (root / "bad").chmod(0o700)
        (root / "parts/records").chmod(0o700)


def test_an_older_revision_comes_back_by_name_after_a_removal(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "r4", revision=4)
    export(root / "r5", revision=5)
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    assert search_jobs.submit(index, root, "r4")["state"] == "skipped"
    search_index.remove(index, "lab/Weather/v1/station")
    assert search_jobs.submit(index, root, "r4")["state"] == "queued"
    search_jobs.work(index, root)
    assert search_index.collections(index)[0]["revision"] == 4


def only(folder, *kinds):
    """Leave only these kinds in an export, as `--kinds` does."""
    path = folder / "manifest.json"
    data = json.loads(path.read_text())
    data.update(kinds=list(kinds), counts={kind: data["counts"][kind] for kind in kinds},
                parts=[part for part in data["parts"] if part["kind"] in kinds])
    path.write_text(json.dumps(data))
    return folder


@pytest.mark.parametrize("order", [("full", "strings"), ("strings", "full"), ("both",)])
@pytest.mark.parametrize("created", ["2025-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"])
@pytest.mark.parametrize("revision", [None, 3])
def test_an_export_with_fewer_kinds_does_not_take_the_others_away(tmp_path, order, created, revision):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    search_jobs.settle(index)
    for step in order:
        if step != "strings":
            export(root / "full", revision=revision)
        if step != "full":
            only(export(root / "strings", revision=revision, created=created), "string")
        search_jobs.scan(index, root)
        search_jobs.work(index, root)
    assert names(index, "0x1f40") == ["readSensorValue"]
    assert search_index.collections(index)[0]["missing"]["kinds"] == []
    states = {job["source"]: job["state"] for job in search_jobs.jobs(index)}
    assert states["full"] == "done" and states["strings"] == ("done" if order[0] == "strings" else "skipped")


def test_a_later_revision_with_fewer_kinds_waits_until_you_ask_for_it(tmp_path):
    root, index, name = tmp_path / "exports", tmp_path / "index.sqlite", "lab/Weather/v1/station"
    export(root / "r3", revision=3)
    only(export(root / "r4", revision=4), "string", "function")
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    job = search_jobs.submit(index, root, "r4")
    assert (job["state"], job["error"]["code"]) == ("skipped", "EXPORT_NARROWER")
    assert search_index.collections(index)[0]["revision"] == 3
    search_index.remove(index, name)
    assert search_jobs.submit(index, root, "r4")["state"] == "queued"
    search_jobs.work(index, root)
    assert search_index.collections(index)[0]["revision"] == 4
    # An older revision does not replace a later one, whatever it has. The next one with as many kinds does.
    with pytest.raises(search_index.Problem, match="EXPORT_OLDER"):
        search_index.add(index, root / "r3")
    shutil.rmtree(root / "r4")
    search_index.remove(index, name)
    search_index.add(index, root / "r3")
    only(export(root / "r4", revision=4, created="2027-01-01T00:00:00Z"), "string")
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    refused = [job for job in search_jobs.jobs(index) if (job["error"] or {}).get("code") in search_jobs.REFUSED]
    assert [job["source"] for job in refused] == search_jobs.pending(index)["refused"] == ["r4"]
    assert search_jobs.pending(index, types={"repository"})["refused"] == []
    # It is named until the export is gone.
    shutil.rmtree(root / "r4")
    search_jobs.scan(index, root)
    assert not [job for job in search_jobs.jobs(index) if job["error"] and job["error"]["code"] in search_jobs.REFUSED]
    search_index.remove(index, name)
    search_index.add(index, only(export(tmp_path / "r4", revision=4), "string", "function"))
    assert search_index.add(index, only(export(tmp_path / "r5", STATION[1:], revision=5), "string", "function"))["removed"] == 1


def analysis(folder, **program):
    """Change what an export says about Ghidra's analysis."""
    path = folder / "manifest.json"
    data = json.loads(path.read_text())
    data["program"].update(program)
    path.write_text(json.dumps(data))
    return folder


CUT, NONE = {"analyzed": False, "analysis_timed_out": True}, {"analyzed": False}


@pytest.mark.parametrize("less", [CUT, NONE])
@pytest.mark.parametrize("order", [("full", "less"), ("less", "full"), ("both",)])
@pytest.mark.parametrize("created", ["2025-01-01T00:00:00Z", "2027-01-01T00:00:00Z"])
@pytest.mark.parametrize("revision", [None, 3])
def test_an_analysis_that_was_cut_short_does_not_take_functions_away(tmp_path, less, order, created, revision):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    search_jobs.settle(index)
    for step in order:
        if step != "less":
            analysis(export(root / "full", revision=revision), analyzed=True)
        if step != "full":
            analysis(export(root / "less", STATION[1:], revision=revision, created=created), **less)
        search_jobs.scan(index, root)
        search_jobs.work(index, root)
    assert names(index, "0x1f40") == ["readSensorValue"]
    assert search_index.collections(index)[0]["analysis_timed_out"] is False
    jobs = {job["source"]: job for job in search_jobs.jobs(index)}
    assert jobs["full"]["state"] == "done"
    if order[0] == "less":
        assert jobs["less"]["state"] == "done"
    else:
        code = "EXPORT_OLDER" if created < "2026" else "EXPORT_LESS_ANALYZED"
        assert (jobs["less"]["state"], jobs["less"]["error"]["code"]) == ("skipped", code)
        # The index has more of this very revision, so it lacks nothing.
        assert search_jobs.pending(index)["refused"] == []


def test_an_export_that_was_cut_short_is_used_where_it_is_the_best(tmp_path):
    index = tmp_path / "index.sqlite"
    first = analysis(export(tmp_path / "none", STATION[3:], revision=3, created="2027-01-01T00:00:00Z"), **NONE)
    search_index.add(index, first)
    search_index.add(index, analysis(export(tmp_path / "cut", STATION[1:], revision=3), **CUT))
    assert names(index, "station_report") == ["station_report"] and not names(index, "0x1f40")
    # A later run that was cut short too, and a later revision, are what the user has now.
    again = analysis(export(tmp_path / "again", STATION[2:], revision=3, created="2028-01-01T00:00:00Z"), **CUT)
    assert search_index.add(index, again)["removed"] == 1
    search_index.add(index, export(tmp_path / "full", revision=3))
    assert search_index.add(index, analysis(export(tmp_path / "r4", STATION[1:], revision=4), **CUT))["removed"] == 1
    # More kinds count for more than a whole analysis.
    other = tmp_path / "other.sqlite"
    search_index.add(other, only(export(tmp_path / "strings"), "string"))
    search_index.add(other, analysis(export(tmp_path / "all"), **CUT))
    assert names(other, "0x1f40") == ["readSensorValue"]


def test_a_cut_export_can_still_be_chosen_by_name(tmp_path):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "full", revision=3)
    analysis(export(root / "cut", STATION[1:], revision=3, created="2027-01-01T00:00:00Z"), **CUT)
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    assert [job["source"] for job in search_jobs.jobs(index)][0] == "cut"   # Someone has to know.
    search_index.remove(index, "lab/Weather/v1/station")
    assert search_jobs.submit(index, root, "cut")["state"] == "queued"
    search_jobs.work(index, root)
    search_jobs.scan(index, root)
    assert not search_jobs.work(index, root) and not names(index, "0x1f40")


@pytest.mark.parametrize("seen_first", [False, True])
@pytest.mark.parametrize("less", ["cut", "strings"])
def test_a_fuller_export_that_was_skipped_before_does_not_undo_the_choice(tmp_path, less, seen_first):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "january", revision=3, created="2026-01-01T00:00:00Z")
    export(root / "february", revision=3, created="2026-02-01T00:00:00Z")

    def turn():
        search_jobs.scan(index, root)
        return search_jobs.work(index, root)

    def make():
        chosen = export(root / less, STATION[1:], revision=3, created="2027-01-01T00:00:00Z")
        analysis(chosen, **CUT) if less == "cut" else only(chosen, "string")

    if not seen_first:
        make()
    turn()
    search_index.remove(index, "lab/Weather/v1/station")
    if seen_first:   # The server can find the export before the user asks for it.
        make()
        turn()
    search_jobs.submit(index, root, less)
    turn()
    assert not turn() and not names(index, "0x1f40")
    assert {job["source"]: job["state"] for job in search_jobs.jobs(index)} == {
        "january": "skipped", "february": "done", less: "done"}
    # Asked for by name, or made after the choice, a full one counts again.
    search_jobs.submit(index, root, "january")
    assert turn() and names(index, "0x1f40") == ["readSensorValue"]


@pytest.mark.parametrize("less", ["cut", "strings"])
@pytest.mark.parametrize("state, error", [("skipped", "EXPORT_OLDER"), ("done", None)])
def test_a_fuller_export_that_an_earlier_version_skipped_or_replaced_comes_back(tmp_path, less, state, error):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    held = export(root / less, STATION[1:], revision=3, created="2027-01-01T00:00:00Z")
    search_index.add(index, analysis(held, **CUT) if less == "cut" else only(held, "string"))
    export(root / "full", revision=3)
    search_jobs.submit(index, root, "full")
    with sqlite3.connect(tmp_path / "jobs.sqlite") as db:
        db.execute("UPDATE job SET state = ?, error = ?", (state, error))
        db.execute("PRAGMA user_version = 2")
    search_jobs.scan(index, root)
    search_jobs.work(index, root)
    assert names(index, "0x1f40") == ["readSensorValue"]
    search_jobs.scan(index, root)
    assert not search_jobs.work(index, root)


def test_an_update_leaves_the_jobs_of_repositories(tmp_path):
    """Without its job, a repository that the user took out would come back."""
    index = tmp_path / "index.sqlite"
    search_jobs.jobs(index)
    with sqlite3.connect(tmp_path / "jobs.sqlite") as db:
        for type_ in ("program", "repository", "documents"):
            db.execute(f"INSERT INTO job ({', '.join(search_jobs.COLUMNS[:13])}) VALUES ({', '.join('?' * 13)})",
                       (type_, type_, type_, type_, None, "", "done", 0, 0, None, None, "", 0))
        db.execute("PRAGMA user_version = 2")
    assert {job["type"] for job in search_jobs.jobs(index)} == {"repository", "documents"}
    with sqlite3.connect(tmp_path / "jobs.sqlite") as db:
        db.execute("PRAGMA user_version = 1")
    assert not search_jobs.jobs(index)


def test_an_export_without_anything_to_search_is_no_program(index, tmp_path):
    before = snapshot(index)
    for sha in ("a" * 64, "c" * 64):
        with pytest.raises(search_index.Problem, match="EXPORT_NOTHING"):
            search_index.add(index, only(export(tmp_path / sha[0], sha=sha, created="2027-01-01T00:00:00Z")))
    assert snapshot(index) == before


def test_a_cursor_belongs_to_one_question_and_one_index(index, tmp_path):
    cursor = search_index.search(index, "sensor", limit=1)["next_cursor"]
    assert len(search_index.search(index, "sensor", limit=2, cursor=cursor)["hits"]) == 2
    other = tmp_path / "other.sqlite"
    search_index.add(other, export(tmp_path / "again"))
    for path, query, options in ((index, "station", {}), (index, "sensor", {"kind": "string"}), (index, "sensor", {"field": "code"}),
                                 (index, "sensor", {"collection": "station@" + "a" * 12}), (other, "sensor", {})):
        with pytest.raises(search_index.Problem, match="INVALID_CURSOR"):
            search_index.search(path, query, limit=1, cursor=cursor, **options)


def test_what_arrives_during_a_long_import_is_listed(tmp_path, monkeypatch):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "station")
    search_jobs.scan(index, root)
    export(root / "late", sha="b" * 64)
    monkeypatch.setattr(search_jobs, "PAUSE", -1)
    seen = []
    add = search_index.add

    def slow(path, folder, progress, check=True):
        progress(0)
        seen.append(len(search_jobs.pending(index)["waiting"]))
        return add(path, folder, progress, check)

    monkeypatch.setattr(search_index, "add", slow)
    search_jobs.work(index, root)
    assert seen == [2, 1]


def test_a_job_that_was_cut_off_runs_again(tmp_path, monkeypatch):
    root, index = tmp_path / "exports", tmp_path / "index.sqlite"
    export(root / "station")
    search_jobs.scan(index, root)
    monkeypatch.setattr(search_index, "_add", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        search_jobs.work(index, root)
    monkeypatch.undo()
    assert search_jobs.jobs(index)[0]["state"] == "running" and search_index.collections(index) == []
    search_jobs.work(index, root)
    assert search_jobs.jobs(index)[0]["state"] == "done" and names(index, "station_report") == ["station_report"]


def test_the_command_covers_the_whole_way(tmp_path, capsys):
    def run(*arguments):
        code = program_search.main(["--index", str(tmp_path / "new/index.sqlite"), *map(str, arguments)])
        return code, answers.check(json.loads(capsys.readouterr().out))

    code, reply = run("status")
    assert (code, reply["status"], reply["data"]["collections"]) == (0, "empty", [])
    assert run("search", "sensor")[1]["error"]["code"] == "INDEX_UNAVAILABLE"
    code, reply = run("import", export(tmp_path / "e"))
    # This sample is not a whole export, and the import says so.
    assert (code, reply["data"]["collections"][0]["added"], [gap["code"] for gap in reply["gaps"]]) == (0, 5, ["COLLECTION_NOT_WHOLE"])
    code, reply = run("search", "readSensorValue", "--limit", 1)
    assert code == 0 and run("evidence", reply["data"]["hits"][0]["evidence"])[1]["data"]["record"]["address"] == "00101000"
    after = run("search", "readSensorValue", "--limit", 1, "--cursor", reply["next"]["cursor"])[1]
    assert (after["data"]["hits"][0]["name"], after["next"], reply["next"]["limit"]) == ("station_report", None, 1)
    assert run("remove", "station")[1]["error"]["code"] == "COLLECTION_UNKNOWN"
    assert run("remove", "station@" + "a" * 12)[0] == 0 and run("status")[1]["status"] == "empty"
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes/a.md").write_text("# Sensor\n\nIt is old.\n")
    code, reply = run("import-files", "--documents", tmp_path / "notes", "--projects", tmp_path / "none")
    assert (code, reply["status"], reply["gaps"][0]["code"]) == (0, "partial", "PROJECTS_UNAVAILABLE")
    code, reply = run("import-files", "--documents", tmp_path / "typo")
    assert (reply["status"], reply["gaps"][0]["code"], reply["gaps"][0]["at"]) == ("unknown", "FOLDER_MISSING", ["documents"])
    with pytest.raises(SystemExit, match="2"):
        program_search.main(["search"])
    assert answers.check(json.loads(capsys.readouterr().out))["error"]["code"] == "INVALID_ARGUMENTS"


def test_the_indexing_process_ends_when_its_server_is_already_gone(tmp_path):
    (tmp_path / "exports").mkdir()
    search_jobs.watch(tmp_path / "index.sqlite", tmp_path / "exports", 0.1, parent=2 ** 30)


@pytest.mark.parametrize(("has_program", "lost"), [(True, ["exports"]), (False, [search_jobs.NO_EXPORTS])])
def test_an_empty_folder_of_exports_counts_as_away_if_the_index_has_programs(tmp_path, monkeypatch, has_program, lost):
    """A drive that is not mounted leaves an empty folder."""
    index, exports = tmp_path / "index.sqlite", tmp_path / "exports"
    exports.mkdir()
    if has_program:
        search_index.add(index, export(tmp_path / "e", [function("run", "00100000", "  step();")]))
    parents = iter([1, 2])
    monkeypatch.setattr(search_jobs, "time", types.SimpleNamespace(**{**vars(time), "sleep": lambda _: None}))
    monkeypatch.setattr(search_jobs.os, "getppid", lambda: next(parents, 2))
    search_jobs.watch(index, exports, 0, parent=1)
    assert json.loads((tmp_path / "missing").read_text()) == lost


def test_the_short_answer_for_agents_names_what_it_leaves_out(tmp_path):
    index = tmp_path / "index.sqlite"
    calls = [{"call_site": f"0010000{n}", "is_external": False, "is_thunk": False, "name": "step", "target": "00200000"} for n in range(3)]
    search_index.add(index, export(tmp_path / "e", [function(
        "run", "00100000", "  step();\n  step();", callees=calls, callers=[], no_return=True, is_inline=False, body_size=0, memory={"accesses": [{"at": n} for n in range(200)]},
        comments={"function": "Runs it.", "listing": [], "repeatable": None}, stack_frame={"frame_size": 0}, constants=[{"count": 1, "hex": "0x7", "signed": 7}])]))
    reply = search_index.search(index, "run")
    hit, = search_index.brief_hits(reply)["hits"]
    assert "revision" not in hit and hit["links_total"] == 0 and all(row["field"] != "name" for row in hit["excerpts"])
    short, whole = (search_index.evidence(index, hit["evidence"], brief=brief) for brief in (True, False))
    record = short["record"]
    # An empty list of callers is an answer. Other empty fields say nothing.
    assert record["callees"] == ["step 00200000 (3 times)"] and record["callers"] == [] and record["no_return"] is True and "is_inline" not in record
    assert record["comments"]["function"] == "Runs it." and record["decompiled.c"] == whole["record"]["decompiled.c"]
    assert short["omitted"]["constants"] and "constants" not in record
    # Nothing that says something goes missing without a name, and each name can be read.
    gone = whole["record"].keys() - record.keys() - short["omitted"].keys()
    assert gone == {"id", "status", "is_external", "thunk_target", "data_references", "entry", "qualified_name", "namespace", "external", "is_inline", "locals", "strings", "tags",
                    "decompiled.error", "decompiled.signature"}
    assert short["omitted"]["body_size"] == 1 and short["omitted"]["memory"] > 1_000
    for key in short["omitted"]:
        assert search_index.evidence(index, hit["evidence"], field=key, brief=True)["record"][key] == whole["record"][key]
    assert search_index.evidence(index, hit["evidence"], field="callees", brief=True)["record"]["callees"] == calls


def test_no_code_is_said_in_the_short_answer(tmp_path):
    index = tmp_path / "index.sqlite"
    row = dict(function("lost", "00100000"), decompiled={"c": None, "error": "timeout", "signature": None}, status="partial")
    search_index.add(index, export(tmp_path / "e", [row]))
    record = search_index.evidence(index, search_index.search(index, "lost")["hits"][0]["evidence"], brief=True)["record"]
    assert record["decompiled.error"] == "timeout" and record["status"] == "partial" and record["signature"]


def test_a_use_outside_every_function_keeps_its_place(tmp_path):
    index = tmp_path / "index.sqlite"
    callers = [{"call_site": site, "function": None, "name": None} for site in ("00300004", "00300008")]
    callees = [{"call_site": "00100004", "is_external": False, "is_thunk": False, "name": None, "target": "00400000"}]
    search_index.add(index, export(tmp_path / "e", [function("run", "00100000", callers=callers, callees=callees)]))
    record = search_index.evidence(index, search_index.search(index, "run")["hits"][0]["evidence"], brief=True)["record"]
    assert record["callers"] == ["(outside a function) 00300004", "(outside a function) 00300008"]
    assert record["callees"] == ["(no name) 00400000"]
