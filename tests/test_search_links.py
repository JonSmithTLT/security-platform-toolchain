"""Links between programs, source and documents in one index."""

import os
import re
import shutil
import signal
import subprocess
import time

import pytest

from commands import program_search, search_files, search_index, search_jobs, search_links, search_text
from containers import every_tool
from containers.export_sample import STATION, export, function, text

METER = '''#include "meter.h"
/* Scaled to millivolts. */
int readSensorValue(int channel)
{
    return adc[channel] * 0x1f40;
}

void station_report(void)
{
    readSensorValue(3);
    printf("sensor lost");
}

static int check_battery(int level)
{
    log_event("battery below %d percent");
    log_event("switching to reserve power");
    return level * 4242;
}
'''
HEADER = "typedef struct {\n    int calibrationOffset;\n} Station;\n"
NOTES = """# Alarms

`station_report()` prints a line when the probe fails. The offset is in Station.
The battery alarm comes from `check_battery`.

# Address

See 0x101200 for the default. Save the `sensor lost` lines.
"""
NAMELESS = function("FUN_00101300", "00101300", constants=[{"hex": "0x1092", "signed": 4242, "count": 1}], strings=[
    {"from": "00101308", "address": "00102100", "value": "battery below %d percent"},
    {"from": "0010130c", "address": "00102120", "value": "switching to reserve power"}])


def commit(folder, files, message="x"):
    folder.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="a", GIT_AUTHOR_EMAIL="a@example.com",
               GIT_COMMITTER_NAME="a", GIT_COMMITTER_EMAIL="a@example.com")

    def git(*args):
        return subprocess.run(["git", "-C", str(folder), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()

    if not (folder / ".git").exists():
        git("init", "-q", "-b", "main")
    for name, text in files.items():
        path = folder / name
        if text is None:
            path.unlink()
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git("add", "-A")
    git("commit", "-q", "--allow-empty", "-m", message)
    return git("rev-parse", "HEAD")


@pytest.fixture
def world(tmp_path):
    class World:
        index, exports, projects, documents = (tmp_path / name for name in ("i/index.sqlite", "exports", "projects", "documents"))

        def look(self):
            search_jobs.settle(self.index)
            search_jobs.look(self.index, self.projects, self.documents)
            search_jobs.scan(self.index, self.exports)
            search_jobs.work(self.index, self.exports, self.projects, self.documents)
            search_jobs.settle(self.index)

        def open(self, query, **options):
            hit = search_index.search(self.index, query, limit=1, **options)["hits"][0]
            return search_index.evidence(self.index, hit["evidence"])["record"]

        def links(self, query, **options):
            return {(row["kind"], row["name"]): row for row in self.open(query, **options)["links"]}

    world = World()
    for folder in (world.index.parent, world.exports, world.documents):
        folder.mkdir()
    export(world.exports / "station", [*STATION, NAMELESS])
    world.commit = commit(world.projects / "meter", {"src/meter.c": METER, "src/meter.h": HEADER, "README.md": "Calls `readSensorValue()`.\n"})
    (world.documents / "notes.md").write_text(NOTES)
    world.look()
    return world


def test_a_function_leads_to_its_source_and_its_documents_and_back(world):
    links = world.links("station_report", kind="function")
    source = links["source_function", "station_report"]
    assert (source["certainty"], source["where"], source["collection"], source["commit"]) == ("strong", "src/meter.c:8", "meter", world.commit)
    assert "sensor lost" in " ".join(source["because"])
    note = links["document", "Alarms"]
    # The line that names it, not the heading above.
    assert note["where"] == "notes.md:3" and note["certainty"] == "likely" and note["because"][0] == "the text names station_report"
    assert world.links("station_report", kind="source_function")["function", "station_report"]["certainty"] == "strong"
    back = world.links("alarms", kind="document")
    assert back["function", "station_report"]["certainty"] == back["source_function", "station_report"]["certainty"] == "likely"
    # A document in the repository that defines the name is a surer witness.
    assert world.links("readSensorValue", kind="source_function")["document", "README.md"]["certainty"] == "strong"


def test_a_function_without_a_name_is_found_by_what_it_contains(world):
    links = world.links("FUN_00101300", kind="function")
    source = links["source_function", "check_battery"]
    assert source["certainty"] == "likely" and source["found_by"] == "content" and "no name" in source["because"][0]
    note = links["document", "Alarms"]
    assert note["through"] == "check_battery at src/meter.c:14" and note["certainty"] == "likely"
    assert world.links("check_battery", kind="source_function")["function", "FUN_00101300"]["certainty"] == "likely"
    assert "through" in world.links("alarms", kind="document")["function", "FUN_00101300"]


CALLS = """static int hidden_step(int a)
{
    return a + 1;
}
static void explain(int a)
{
    log_event("cannot open the valve");
}
int open_valve(int a)
{
    explain(a);
    log_event("valve %d is stuck since the last start");
    return 5151;
}
int run_all(int a)
{
    return hidden_step(a) + open_valve(a);
}
"""


def test_callers_and_inlined_functions_help_to_find_the_source(world):
    commit(world.projects / "meter", {"src/valve.c": CALLS})
    call = {"call_site": "00103004", "is_external": False, "is_thunk": False}
    export(world.exports / "valve", [
        function("run_all", "00103000", callees=[dict(call, name="FUN_00103100", target="00103100"), dict(call, name="open_valve", target="00103200")]),
        function("FUN_00103100", "00103100", callers=[{"call_site": "00103004", "function": "00103000", "name": "run_all"}]),
        function("open_valve", "00103200"),
        # The compiler built explain() into its caller.
        function("FUN_00103300", "00103300", constants=[{"hex": "0x141f", "signed": 5151, "count": 1}], strings=[
            {"from": "00103308", "address": "00104000", "value": "cannot open the valve"},
            {"from": "0010330c", "address": "00104020", "value": "valve %d is stuck since the last start"}]),
    ], name="valve", sha="d" * 64)
    world.look()
    hidden = world.links("FUN_00103100", kind="function")["source_function", "hidden_step"]
    assert hidden["certainty"] == "likely" and "called by run_all" in hidden["because"][-1]
    links = world.links("FUN_00103300", kind="function")
    assert links["source_function", "open_valve"]["certainty"] == "likely"


def _unfinished(record, status):
    """What an export holds of a function that Ghidra did not finish: none of its lists, and no address but in the ID."""
    kept = {key: record[key] for key in ("format", "kind", "id", "name")}
    return {**kept, "status": status, "stage": "decompile", **({"limit_seconds": 60.0} if status == "timed_out" else {"error": {"type": "x", "message": None}})}


VALVE = [
    function("run_all", "00103000", callees=[
        {"call_site": f"0010300{at}", "is_external": False, "is_thunk": False, "name": name, "target": target}
        for at, (name, target) in enumerate((("FUN_00103100", "00103100"), ("open_valve", "00103200"), ("FUN_00103400", "00103400")))]),
    function("FUN_00103100", "00103100", callers=[{"call_site": "00103000", "function": "00103000", "name": "run_all"}]),
    function("open_valve", "00103200", callers=[{"call_site": "00103001", "function": "00103000", "name": "run_all"}]),
    # Two functions have this text, so only a neighbour can tell which of them it is.
    function("FUN_00103400", "00103400", callers=[{"call_site": "00103002", "function": "00103000", "name": "run_all"}],
             callees=[{"call_site": "00103404", "is_external": False, "is_thunk": False, "name": "FUN_00103500", "target": "00103500"}],
             strings=[{"from": "00103408", "address": "00104000", "value": "cannot open the valve"}]),
    function("FUN_00103500", "00103500", callers=[{"call_site": "00103404", "function": "00103400", "name": "FUN_00103400"}],
             strings=[{"from": "00103508", "address": "00104020", "value": "valve %d is stuck since the last start"}]),
    function("FUN_00103600", "00103600", strings=[{"from": "00103608", "address": "00104000", "value": "cannot open the valve"}])]


@pytest.mark.parametrize("status", ["timed_out", "error"])
@pytest.mark.parametrize("lost", [row["name"] for row in VALVE])
def test_a_function_that_ghidra_did_not_finish_stops_no_search(world, lost, status):
    commit(world.projects / "meter", {"src/valve.c": CALLS})
    export(world.exports / "valve", [_unfinished(row, status) if row["name"] == lost else row for row in VALVE], name="valve", sha="d" * 64)
    world.look()
    for name in (row["name"] for row in VALVE):
        found = search_index.search(world.index, name, limit=1, kind="function")["hits"][0]
        answer = search_index.evidence(world.index, found["evidence"])
        assert found["name"] == name and answer["record"]["links"] is not None
        assert answer.get("unfinished") == (status if name == lost else None)
        if name == lost and name.startswith("FUN_"):
            assert answer["record"]["links"] == []


@pytest.mark.parametrize("finished", [True, False])
def test_an_unfinished_caller_is_no_sign_of_which_function_this_is(world, finished):
    commit(world.projects / "meter", {"src/valve.c": CALLS})
    caller, *others = VALVE[:3]
    caller = {**caller, "callees": caller["callees"][:2]}
    export(world.exports / "valve", [caller if finished else _unfinished(caller, "timed_out"), *others], name="valve", sha="d" * 64)
    world.look()
    found = world.links("FUN_00103100", kind="function").get(("source_function", "hidden_step"))
    # Nobody knows what else an unfinished function calls.
    assert (found and found["certainty"]) == ("likely" if finished else None)


def test_types_strings_and_addresses_link_too(world):
    station = world.links("Station", kind="data_type")["source_type", "Station"]
    assert station["certainty"] == "strong" and "1 of 1 members" in station["because"][1]
    assert world.links("Station", kind="source_type")["data_type", "Station"]["certainty"] == "strong"
    text = world.links('"sensor lost"', kind="string")
    assert text["source_function", "station_report"]["certainty"] == "strong"
    place = world.links("0x101200", kind="document")["function", "FUN_00101200"]
    assert place["found_by"] == "address" and place["certainty"] == "likely"
    assert world.links("FUN_00101200", kind="function")["document", "Address"]["found_by"] == "address"


def test_two_definitions_and_ordinary_words_are_only_possible(world):
    commit(world.projects / "meter", {"src/other.c": "void station_report(void)\n{\n}\nint save(void)\n{\n  return 1;\n}\n"})
    (world.documents / "more.md").write_text("# More\n\nPress `save` now. Then `save()` again? No: `save`.\n\n# Word\n\nPress `save` now.\n")
    world.look()
    rows = [row for row in world.open("station_report", kind="function")["links"] if row["kind"] == "source_function"]
    # The string tells which of the two it is.
    assert [(row["where"], row["certainty"]) for row in rows] == [("src/meter.c:8", "strong"), ("src/other.c:1", "possible")]
    assert "one of 2 definitions" in rows[0]["because"][0]
    save = world.links("save", kind="source_function")
    assert save["document", "Word"]["certainty"] == "possible" and save["document", "More"]["certainty"] == "likely"


def test_the_same_name_with_other_strings_is_only_possible(world):
    export(world.exports / "other", [function("station_report", "00101000", strings=[
        {"from": "00101008", "address": "00102000", "value": "nothing alike"}])], name="other", sha="c" * 64)
    world.look()
    links = world.links("station_report", collection="other")
    assert links["source_function", "station_report"]["certainty"] == "possible"


def test_a_search_shows_each_side_in_turn_with_the_best_links(world):
    reply = search_index.search(world.index, "station_report")
    assert [hit["kind"] for hit in reply["hits"][:3]] == ["function", "source_function", "document"]
    first = reply["hits"][0]
    assert first["links_total"] == 2 and [row["kind"] for row in first["links"]] == ["source_function", "document"]
    source = reply["hits"][1]
    assert (source["path"], source["line"], source["commit"]) == ("src/meter.c", 8, world.commit)
    assert {hit["kind"] for hit in search_index.search(world.index, "sensor", kind="source")["hits"]} <= set(search_index.SOURCE)
    hit, = search_index.search(world.index, "sensor lost", kind="source_function", field="code")["hits"]
    assert hit["excerpts"][0]["line"] == 11


def test_a_version_that_reads_html_in_another_way_reads_those_files_again(world, monkeypatch):
    page = {"docs/states.html": every_tool.STATES}
    (world.documents / "states.html").write_text(every_tool.STATES, encoding="utf-8")
    commit(world.projects / "meter", page)
    for name in ("READING", "READING_HTML"):
        monkeypatch.setattr(search_text, name, 1)
    world.look()
    monkeypatch.undo()
    world.look()
    read = {job["type"]: (job["result"]["files_read"], job["result"]["files_kept"]) for job in search_jobs.jobs(world.index) if job["type"] != "program"}
    assert read == {"repository": (1, 3), "documents": (1, 1)}
    done = [job["job"] for job in search_jobs.jobs(world.index)]
    world.look()
    assert [job["job"] for job in search_jobs.jobs(world.index)] == done
    hits = search_index.search(world.index, "frostbitten")["hits"]
    assert len(hits) == 2 and all([(row["line"], row["text"].strip()) for row in hit["excerpts"]] == [(6, "| 0x5a | cold | frostbitten")] for hit in hits), hits


def test_a_new_commit_reads_only_what_changed_and_leaves_no_old_link(world):
    before = search_index.collections(world.index)
    now = commit(world.projects / "meter", {"src/meter.c": METER.replace("station_report", "station_print")})
    world.look()
    (job,) = [job for job in search_jobs.jobs(world.index) if job["type"] == "repository"]
    assert job["state"] == "done" and (job["result"]["files_read"], job["result"]["files_kept"]) == (1, 2)
    assert {row["collection"]: row.get("commit") for row in search_index.collections(world.index)}["meter"] == now != before
    assert ("source_function", "station_report") not in world.links("station_report", kind="function")
    with search_index.opened(world.index) as db:
        assert db.execute("SELECT count(*) FROM term WHERE record NOT IN (SELECT id FROM record)").fetchone() == (0,)
    again = search_index.collections(world.index)
    world.look()
    assert search_index.collections(world.index) == again


def test_documents_and_repositories_that_go_away_leave_the_index(world, tmp_path):
    (world.documents / "notes.md").write_text("# Alarms\n\nNothing.\n")
    (world.documents / "scan.pdf").write_bytes(b"%PDF")
    world.look()
    (row,) = [row for row in search_index.collections(world.index) if row["type"] == "documents"]
    assert row["records"] == {"document": 1} and row["missing"]["examples"] == ["scan.pdf"]
    assert ("document", "Alarms") not in world.links("station_report", kind="function")
    commit(world.projects / "second", {"a.md": "text\n"})
    world.look()
    (world.projects / "second").rename(tmp_path / "elsewhere")
    (world.documents / "scan.pdf").unlink()
    (world.documents / "other.md").write_text("# Other\n")
    (world.documents / "notes.md").unlink()
    world.look()
    assert search_index.search(world.index, "nothing", kind="document")["hits"] == []
    assert {row["collection"] for row in search_index.collections(world.index)} == {"station@" + "a" * 12, "documents/", "meter"}
    # A drive that is missing looks like an empty folder. That is no reason to forget everything.
    (world.projects / "meter").rename(tmp_path / "meter")
    (world.documents / "other.md").unlink()
    assert search_jobs.look(world.index, world.projects, world.documents) == ["projects", "documents"]
    assert {"meter", "documents/"} <= {row["collection"] for row in search_index.collections(world.index)}


def test_links_in_the_documents_folder_are_not_followed(world, tmp_path):
    (tmp_path / "secret.md").write_text("# Secret\n")
    (world.documents / "link.md").symlink_to(tmp_path / "secret.md")
    (world.documents / "folder").symlink_to(tmp_path)
    world.look()
    assert search_index.search(world.index, "secret")["hits"] == []


def test_a_document_that_names_much_is_read_in_parts(world):
    code = "".join(f"int step_number_{number}(void)\n{{\n  return {number};\n}}\n" for number in range(600))
    commit(world.projects / "meter", {"src/steps.c": code})
    (world.documents / "all.md").write_text("# All\n" + "\n".join(f"step_number_{number}" for number in range(100)))
    world.look()
    record = world.open("All", kind="document", field="name")
    assert len(record["links"]) == 100


def test_the_command_indexes_folders_too(world, tmp_path, capsys):
    index = tmp_path / "own/index.sqlite"
    assert program_search.main(["--index", str(index), "import-files", "--projects", str(world.projects),
                                "--documents", str(world.documents)]) == 0
    capsys.readouterr()
    assert [row["collection"] for row in search_index.collections(index)] == ["documents/", "meter"]


def test_an_index_of_the_first_version_keeps_programs_without_an_export(world, tmp_path):
    index = tmp_path / "old/index.sqlite"
    index.parent.mkdir()
    search_index.add(index, world.exports / "station")
    with search_index.sqlite3.connect(index) as db:
        # What the first version wrote.
        for statement in ("DROP TABLE term", "DROP TABLE file", "DROP INDEX record_file", "DROP INDEX record_facts", "ALTER TABLE record DROP COLUMN file",
                          "ALTER TABLE program DROP COLUMN type", "PRAGMA user_version = 1"):
            db.execute(statement)
        (details,), = db.execute("SELECT details FROM program")
        details = search_index.json.loads(details)
        db.execute("UPDATE program SET details = ?", (search_index.json.dumps({"program": details.pop("collection"), **details}),))
    with pytest.raises(search_index.Problem, match="INDEX_UPGRADING"):
        search_index.search(index, "station")
    world.index = index
    shutil.rmtree(world.exports / "station")
    world.look()
    assert [row["collection"] for row in search_index.collections(index)] == ["documents/", "station@" + "a" * 12, "meter"]
    assert world.links("FUN_00101300", kind="function")["source_function", "check_battery"]["certainty"] == "likely"


def test_one_odd_file_does_not_keep_out_the_others(world, monkeypatch):
    real = search_index.search_text.records

    def records(path, raw, **options):
        if path == "slow.md":
            # Its limit is set. Only here it is cut short: another file must not reach a short one on a busy machine.
            left = signal.getitimer(signal.ITIMER_PROF)[0]
            assert 0 < left < search_index.FILE_SECONDS + 1  # The system rounds it up.
            signal.setitimer(signal.ITIMER_PROF, 0.2)
            while True:
                pass
        for count, record in enumerate(real(path, raw, **options)):
            if path == "own.md" and count:
                raise IndexError("list index out of range")   # Somewhere in the middle.
            yield record

    monkeypatch.setattr(search_index.search_text, "records", records)
    (world.documents / "own.md").write_text("# Ostrich\n\ntext\n\n# Second\n\ntext\n")
    (world.documents / "slow.md").write_text("# Slow\n")
    (world.documents / "many.md").write_text("# a\n" * 30_000)
    (world.documents / "z.md").write_text("# Zebra\n")
    (world.documents / "nul.txt").write_bytes(b"a\0b")
    world.look()
    (row,) = [row for row in search_index.collections(world.index) if row["type"] == "documents"]
    assert row["missing"]["not_understood"] == ["many.md: too many parts", "nul.txt: not readable as text", "own.md: SPT failed to cut it into parts", "slow.md: too slow to read"]
    assert search_index.search(world.index, "zebra")["hits"] and not search_index.search(world.index, "ostrich")["hits"] and world.links("station_report", kind="function")["document", "Alarms"]


def test_a_class_that_stopped_the_import_is_read_after_the_update(world, monkeypatch):
    """`cells[{a, b}]` in one class kept a whole project out of the search, and after three tries nothing tried it again."""
    commit(world.projects / "meter", {"src/table.hpp": "struct table { int find(int a, int b) { int v = cells[{a, b}]; return v; } };\n"})
    real, state = search_index._add_file, lambda: next(job["state"] for job in search_jobs.jobs(world.index) if job["type"] == "repository")

    def before(*args, **options):
        if args[3] == "src/table.hpp":
            raise IndexError("list index out of range")
        return real(*args, **options)
    monkeypatch.setattr(search_index, "_add_file", before)
    monkeypatch.setattr(search_text, "READING", 2)
    monkeypatch.setattr(search_jobs, "RETRY_SECONDS", -2)
    for _ in range(4):
        world.look()
    assert state() == "failed"
    monkeypatch.undo()
    world.look()
    row = next(row for row in search_index.collections(world.index) if row["collection"] == "meter")
    assert state() == "done" and not row["missing"].get("not_understood_count")
    assert [hit["path"] for hit in search_index.search(world.index, "find table", kind="source_type")["hits"]] == ["src/table.hpp"]


def test_a_projects_folder_that_is_empty_or_unreadable_removes_nothing(world, tmp_path, monkeypatch):
    names = [row["collection"] for row in search_index.collections(world.index)]
    monkeypatch.setattr(search_files.source_http, "MAX_FOLDERS", 0)
    world.look()
    assert [row["collection"] for row in search_index.collections(world.index)] == names
    monkeypatch.undo()
    (world.projects / "meter").rename(tmp_path / "meter")
    world.look()
    assert [row["collection"] for row in search_index.collections(world.index)] == names


def test_a_repository_named_documents_and_a_submodule_that_arrives_later(world, tmp_path):
    commit(world.projects / "documents", {"a.md": "# Own\n"})
    inner = tmp_path / "inner"
    commit(inner, {"inner.c": "int inner_step(void)\n{\n  return 1;\n}\n"})
    git = ["git", "-c", "protocol.file.allow=always", "-C", str(world.projects / "meter")]
    subprocess.run([*git, "submodule", "add", "-q", str(inner), "lib"], check=True, capture_output=True)
    commit(world.projects / "meter", {})
    subprocess.run([*git, "submodule", "deinit", "-f", "lib"], check=True, capture_output=True)
    shutil.rmtree(world.projects / "meter/.git/modules")
    world.look()
    assert {"documents", "documents/"} <= {row["collection"] for row in search_index.collections(world.index)}
    assert not search_index.search(world.index, "inner_step", kind="source")["hits"]
    subprocess.run([*git, "submodule", "update", "--init", "-q"], check=True, capture_output=True)
    world.look()
    assert search_index.search(world.index, "inner_step", kind="source")["hits"][0]["path"] == "lib/inner.c"


def test_too_many_documents_do_not_stop_the_repositories(world, monkeypatch):
    now = commit(world.projects / "meter", {"b.md": "text\n"})
    (world.documents / "b.md").write_text("b\n")
    monkeypatch.setattr(search_files, "LIMITS", search_files.LIMITS._replace(entries=4))
    monkeypatch.setattr(search_files.source_http, "MAX_FOLDERS", 9)
    for number in range(5):
        (world.documents / f"{number}.md").write_text("text\n")
    world.look()
    states = {job["source"]: job["state"] for job in search_jobs.jobs(world.index) if job["type"] != "program"}
    assert states == {"meter": "done", "documents/": "failed"}
    assert now in {row.get("commit") for row in search_index.collections(world.index)}


def test_a_folder_that_becomes_a_link_is_not_followed(world, tmp_path):
    (world.documents / "part").mkdir()
    (world.documents / "part/a.md").write_text("# Mine\n")
    folder = search_files.Documents(world.documents)
    (tmp_path / "other").mkdir()
    (tmp_path / "other/a.md").write_text("# Secret\n")
    shutil.rmtree(world.documents / "part")
    (world.documents / "part").symlink_to(tmp_path / "other")
    with pytest.raises(search_index.Problem, match="SOURCE_UNREADABLE"):
        list(folder.read(["part/a.md"]))


def test_links_that_take_too_long_do_not_hold_up_the_hits(world, monkeypatch):
    monkeypatch.setattr(search_index, "LINK_SECONDS", -1)
    reply = search_index.search(world.index, "station_report")
    assert reply["links_incomplete"] and reply["hits"] and reply["hits"][0]["links_total"] is None


def test_the_sides_take_turns_for_names_too(world):
    export(world.exports / "many", [function(f"battery_{number}", f"{0x100000 + 64 * number:08x}") for number in range(60)], name="many", sha="e" * 64)
    world.look()
    hits, cursor = [], None
    while True:
        page = search_index.search(world.index, "battery", limit=7, cursor=cursor)
        hits += page["hits"]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert {hit["kind"] for hit in hits[:3]} == {"function", "source_function", "document"}
    assert len(hits) == len({hit["evidence"] for hit in hits}) >= 62


def test_common_calls_and_numbers_do_not_make_strangers_related(world):
    commit(world.projects / "game", {"main.c": "int main(void)\n{\n  load();\n  printf(\"welcome to the game\");\n  exit(1);\n}\n"
                                               "void cleanup(void)\n{\n  free(x);\n}\nint opendir(void)\n{\n  return 1;\n}\n"})
    call = {"call_site": "00101004", "is_external": True, "is_thunk": False, "target": "00109000"}
    calls = [dict(call, name=name) for name in ("printf", "exit", "free")]
    export(world.exports / "weather", [
        function("main", "00101000", callees=calls, strings=[{"from": "00101008", "address": "00102000", "value": "sunny with some rain"}]),
        function("cleanup", "00102000", callees=calls), function("opendir", "00103000", is_external=True),
        *(function(f"weather_{number}", f"{0x104000 + 64 * number:08x}") for number in range(40))], name="weather", sha="9" * 64)
    world.look()
    for name in ("main", "cleanup", "opendir"):
        links = [row for row in world.open(name, collection="weather")["links"] if row["kind"] == "source_function"]
        assert [row["certainty"] for row in links] == ["possible"], name


def test_a_library_call_that_the_repository_also_defines_is_no_proof(world):
    commit(world.projects / "utility", {"main.c": "void free(void *x)\n{\n}\nvoid cleanup(void)\n{\n  free(x);\n}\nint show(void)\n{\n}\n"
                                               "int parse(void)\n{\n}\nint one(void)\n{\n}\nint two(void)\n{\n}\n"})
    call = {"call_site": "00101004", "is_external": True, "is_thunk": False, "target": "00109000", "name": "free"}
    rows = [function("cleanup", "00102000", callees=[call]), *(function(name, f"{0x103000 + 64 * at:08x}") for at, name in enumerate(
        ("show", "parse", "one", "two")))]
    imports = [function(f"import_{at}", f"{0x108000 + 64 * at:08x}", is_external=at % 2 == 0, is_thunk=at % 2 == 1) for at in range(60)]
    export(world.exports / "tool", rows + imports, name="tool", sha="8" * 64)
    export(world.exports / "other", rows + [function(f"weather_{at}", f"{0x108000 + 64 * at:08x}") for at in range(60)], name="other", sha="7" * 64)
    world.look()
    for name, certainty in (("tool", "likely"), ("other", "possible")):
        links = [row for row in world.open("cleanup", collection=name)["links"] if row["kind"] == "source_function"]
        assert [row["certainty"] for row in links] == [certainty], name


def test_calls_and_numbers_of_its_own_outweigh_a_large_program(world):
    commit(world.projects / "small", {"main.c": "int one(void)\n{\n  return 1;\n}\nint two(void)\n{\n  return 2;\n}\n"
                                                "int crunch(void)\n{\n  one();\n  two();\n}\n"})
    # A call can go through a thunk to a function of the same program.
    calls = [{"call_site": "00101004", "is_external": False, "is_thunk": True, "target": "00109000", "name": name} for name in ("one", "two")]
    export(world.exports / "large", [function("crunch", "00102000", callees=calls), *(
        function(f"weather_{at}", f"{0x108000 + 64 * at:08x}") for at in range(60))], name="large", sha="6" * 64)
    world.look()
    assert [row["certainty"] for row in world.open("crunch", collection="large")["links"] if row["kind"] == "source_function"] == ["strong"]


def test_only_the_type_that_fits_better_is_sure(world):
    commit(world.projects / "meter", {"src/other.h": "typedef struct {\n    int calibrationOffset;\n    int more;\n} Station;\n"})
    world.look()
    rows = [row for row in world.open("Station", kind="data_type")["links"] if row["kind"] == "source_type"]
    assert [(row["where"], row["certainty"]) for row in rows] == [("src/meter.h:1", "strong"), ("src/other.h:1", "possible")]


def test_a_slow_index_does_not_use_up_the_time_of_git(world, monkeypatch):
    real = search_index._add_file

    def slow(*arguments):
        search_index.time.sleep(0.3)
        return real(*arguments)

    commit(world.projects / "meter", {f"{number}.md": "text\n" for number in range(6)})
    monkeypatch.setattr(search_index, "_add_file", slow)
    monkeypatch.setattr(search_files, "SECONDS", 1)
    world.look()
    (job,) = [job for job in search_jobs.jobs(world.index) if job["type"] == "repository"]
    assert job["state"] == "done"


def test_shared_names_and_different_strings_are_never_strong(world):
    export(world.exports / "two", [function("check_battery", "00101000"), function("check_battery", "00102000")], name="two", sha="f" * 64)
    world.look()
    (hit, *_) = search_index.search(world.index, "check_battery", collection="two")["hits"]
    link = search_index.evidence(world.index, hit["evidence"])["record"]["links"][0]
    assert link["certainty"] == "possible" and "2 functions with this name" in link["because"][-1]


def test_each_import_looks_only_at_its_own_repository(world, monkeypatch):
    for number in range(4):
        shutil.copytree(world.projects / "meter", world.projects / f"more{number}")
    looked, real = [], search_files.source_http.head
    monkeypatch.setattr(search_files.source_http, "head", lambda folder, *rest: looked.append(folder.name) or real(folder, *rest))
    world.look()
    names = ["meter", *(f"more{number}" for number in range(4))]
    assert sorted(job["source"] for job in search_jobs.jobs(world.index) if job["type"] == "repository" and job["state"] == "done") == names
    # Once in the look at all of them, and once when it is its turn.
    assert [looked.count(name) for name in names[1:]] == [2] * 4


def test_a_repository_that_is_too_large_is_a_failed_job(world, monkeypatch):
    monkeypatch.setattr(search_files, "LIMITS", search_files.source_git.Limits(entries=1))
    commit(world.projects / "meter", {"b.md": "text\n"})
    world.look()
    (job,) = [job for job in search_jobs.jobs(world.index) if job["type"] == "repository"]
    assert (job["state"], job["error"]["code"]) == ("failed", "SOURCE_TOO_LARGE")


TEXTS = [f"station {word} is not ready" for word in (
    "pump valve meter probe relay motor heater cooler filter sensor pipe tank gauge fan lamp door lock bell horn fuse coil".split())]


def _versions(world, *, first="meter-1", second="meter-2"):
    """Two versions of one project. The program was built from the second one."""
    def source(new):
        body = "".join(f'    log_event("{value}");\n' for value in TEXTS[:None if new else -6])
        return ("/* License. */\n" * (3 if new else 1) + "static void check_all(int level)\n{\n" + body + "    note_level(level);\n}\n"
                "void start_station(int level)\n{\n    log_event(\"starting the station at level %d\");\n    check_all(level);\n}\n"
                "void other_place(int level)\n{\n    check_all(level);\n}\n"
                "int scaled(int level)\n{\n    return level * 7919;\n}\n")

    commit(world.projects / first, {"src/station.c": source(False), "NOTES.md": "See `check_all`.\n"})
    commit(world.projects / second, {"src/station.c": source(True)})
    (world.documents / "design.md").write_text("# Checks\n\nIntroduction.\n\nAll parts are looked at in `check_all()`.\n")
    rows = [{"from": f"001013{number:02x}", "address": f"001041{number:02x}", "value": value} for number, value in enumerate(TEXTS)]
    call = {"call_site": "00109104", "is_external": False, "is_thunk": False}
    export(world.exports / "built", [
        function("FUN_00109000", "00109000", strings=rows, callers=[{"call_site": "00109104", "function": "00109100", "name": "FUN_00109100"}]),
        function("FUN_00109100", "00109100", strings=[{"from": "00109108", "address": "00104300", "value": "starting the station at level %d"}],
                 callees=[dict(call, name="FUN_00109000", target="00109000")]),
        # The same text is in another function, so it does not say which of them is start_station().
        function("FUN_00109400", "00109400", strings=[{"from": "00109408", "address": "00104300", "value": "starting the station at level %d"}]),
        # A number that a file of quite another project has too.
        function("FUN_00109200", "00109200", constants=[{"hex": "0x1093", "signed": 4243, "count": 1}]),
        # And one that is in both versions.
        function("FUN_00109300", "00109300", constants=[{"hex": "0x1eef", "signed": 7919, "count": 1}]),
        *(text(row["value"], row["address"]) for row in rows),
    ], name="built", sha="e" * 64)
    world.look()


@pytest.mark.parametrize("names", [{}, {"first": "z-old", "second": "a-new"}], ids=["old first", "new first"])
def test_of_two_versions_the_one_that_fits_the_program_explains_the_link(world, names):
    _versions(world, **names)
    new = names.get("second", "meter-2")
    rows = world.open("FUN_00109000", kind="function")["links"]
    sources = [(row["collection"], row["where"], row["certainty"]) for row in rows if row["kind"] == "source_function"]
    assert sources == [(new, "src/station.c:4", "likely"), (names.get("first", "meter-1"), "src/station.c:2", "possible")]
    worse = next(row for row in rows if row["certainty"] == "possible")
    assert worse["because"][-1] == f"{new} fits this program better, with check_all at src/station.c:4"
    note = next(row for row in rows if row["where"].startswith("design.md"))
    assert (note["where"], note["through"]) == ("design.md:5", "check_all at src/station.c:4")
    # The same from the other side, and from the document.
    back = {row["collection"]: row for row in world.open("Checks", kind="document")["links"] if row["kind"] == "function"}
    assert next(iter(back.values()))["through"] == "check_all at src/station.c:4"
    for place, certainty in ((new, "likely"), (names.get("first", "meter-1"), "possible")):
        source = world.open("check_all", collection=place, kind="source_function")
        assert [row["certainty"] for row in source["links"] if row["kind"] == "function"] == [certainty]


def test_weak_links_start_with_the_version_that_fits_the_program(world):
    _versions(world, first="a-old", second="z-new")
    rows = [row for row in world.open("FUN_00109300", kind="function")["links"] if row["kind"] == "source_function"]
    assert [(row["collection"], row["certainty"]) for row in rows] == [("z-new", "possible"), ("a-old", "possible")]


def test_a_number_alone_is_no_link_to_a_project_that_the_program_is_not_from(world):
    commit(world.projects / "meter", {"src/odd.c": "int odd(int a)\n{\n    return a * 4243;\n}\n"})
    _versions(world)
    assert [row["name"] for row in world.open("odd", kind="source_function")["links"]] == []
    assert [row for row in world.open("FUN_00109200", kind="function")["links"] if row["kind"] == "source_function"] == []
    # In the program that is from there it still counts, and so do texts everywhere.
    assert world.links("FUN_00101300", kind="function")["source_function", "check_battery"]["certainty"] == "likely"


def test_a_neighbour_without_a_name_confirms_a_source_but_does_not_make_one(world):
    _versions(world)
    row = next(row for row in world.open("FUN_00109100", kind="function")["links"] if row["kind"] == "source_function")
    assert (row["name"], row["collection"], row["certainty"]) == ("start_station", "meter-2", "likely")
    assert "calls FUN_00109000, which is likely check_all, as in the source" in row["because"]
    export(world.exports / "alone", [
        function("FUN_00109100", "00109100", strings=[{"from": "00109108", "address": "00104300", "value": "starting the station at level %d"}]),
        function("FUN_00109000", "00109000", strings=[
            {"from": f"001013{number:02x}", "address": f"001041{number:02x}", "value": value} for number, value in enumerate(TEXTS)]),
        function("FUN_00109300", "00109300", callees=[
            {"call_site": "00109304", "is_external": False, "is_thunk": False, "name": "FUN_00109000", "target": "00109000"}]),
        function("FUN_00109400", "00109400", strings=[{"from": "00109408", "address": "00104300", "value": "starting the station at level %d"}])],
        name="alone", sha="f" * 64)
    world.look()
    # A text that two functions have is not enough without the call, and the call without anything else is nothing.
    rows = {name: [row["certainty"] for row in world.open(name, kind="function", collection="alone")["links"] if row["kind"] == "source_function"]
            for name in ("FUN_00109100", "FUN_00109300")}
    assert set(rows["FUN_00109100"]) == {"possible"} and rows["FUN_00109300"] == []


# --- Programs that are made of the code of several repositories ---

FAULTS = [f"unit {number} of the pump station has a fault" for number in range(100)]
LIBRARY = [f"library part {number} could not be opened" for number in range(40)]
FOUR = [f"the {word} thing went wrong here" for word in ("first", "second", "third", "fourth")]
SOCKET = [{"call_site": "00103004", "is_external": True, "is_thunk": False, "name": name, "target": f"0019{number:04x}"}
          for number, name in enumerate(("socket", "bind", "listen", "accept"))]


def _c(name, strings=(), numbers=(), calls=()):
    lines = [*(f'    log_event("{value}");' for value in strings), *(f"    a += {value};" for value in numbers), *(f"    {call}(a);" for call in calls)]
    return "\n".join((f"int {name}(int a)", "{", *lines, "    return a;", "}", ""))


def _bulk(name, strings):
    return "".join(_c(f"{name}_{at}", strings[at:at + 8]) for at in range(0, len(strings), 8))


def _made_of(world, repositories, functions, texts, name="built", document=None):
    for repository, code in repositories.items():
        commit(world.projects / repository, {"a.c": code})
    if document:
        (world.documents / "design.md").write_text(document)
    values = dict.fromkeys([*texts, *(row["value"] for one in functions for row in one["strings"])])
    export(world.exports / name, [*functions, *(text(value, f"{0x900000 + 64 * at:08x}") for at, value in enumerate(values))],
           name=name, sha=name.encode().hex().ljust(64, "0")[:64])
    world.look()


def _strings(*values):
    return [{"from": f"0010{at:04x}", "address": f"0020{at:04x}", "value": value} for at, value in enumerate(values)]


def _number(value):
    return [{"hex": hex(value), "signed": value, "count": 1}]


def _sources(world, name, **options):
    return [(row["collection"], row["name"], row["certainty"]) for row in world.open(name, kind="function", **options)["links"]
            if row["kind"] == "source_function"]


def test_a_library_in_its_own_repository_keeps_its_links(world):
    """Most of the program is from `app`. That says nothing about the functions that are from `lib`."""
    texts = ["library cannot bind the socket", "library cannot listen on port %d"]
    _made_of(world, {
        "app": _bulk("app", FAULTS) + _c("app_console", calls=("socket", "bind", "listen", "accept")) + "void log_init(void)\n{\n}\n",
        "lib": _bulk("lib", LIBRARY) + _c("lib_listen", texts, calls=("socket", "bind", "listen", "accept")) + _c("lib_checksum", numbers=[79191])
        + _c("log_init", FOUR[:2])},
        [function("FUN_00110000", "00110000", strings=_strings(*texts), callees=SOCKET),
         function("FUN_00110100", "00110100", constants=_number(79191)), function("log_init", "00110200", strings=_strings(*FOUR[:2]))],
        FAULTS + LIBRARY[:12], document="# Ports\n\nSee `lib_listen()`.\n")
    assert _sources(world, "FUN_00110000")[0] == ("lib", "lib_listen", "likely")
    ports = next(row for row in world.open("FUN_00110000", kind="function")["links"] if row["kind"] == "document")
    assert ports["through"].startswith("lib_listen")
    assert _sources(world, "FUN_00110100") == [("lib", "lib_checksum", "possible")]
    assert _sources(world, "log_init", collection="built@")[0] == ("lib", "log_init", "strong")


def test_calls_to_a_library_are_no_link_to_an_unrelated_repository(world):
    _made_of(world, {"app": _bulk("app", FAULTS), "stranger": _bulk("game", LIBRARY) + _c("game_server", calls=("socket", "bind", "listen", "accept"))},
             [function("FUN_00110000", "00110000", callees=SOCKET)], FAULTS)
    assert _sources(world, "FUN_00110000") == []


def test_three_versions_do_not_rank_each_other_in_a_circle(world):
    texts = [f"{value} again" for value in (*FAULTS, *LIBRARY)]
    _made_of(world, {f"v{number}": _bulk("unit", texts[:keep]) + _c("odd_one", FOUR[:have]) for number, keep, have in ((1, 134, 4), (2, 137, 3), (3, 140, 2))},
             [function("FUN_00110000", "00110000", strings=_strings(*FOUR))], texts)
    assert _sources(world, "FUN_00110000") == [("v1", "odd_one", "likely"), ("v3", "odd_one", "possible"), ("v2", "odd_one", "possible")]


@pytest.mark.parametrize("right", ["m1", "m2"])
def test_a_number_tells_two_versions_with_the_same_texts_apart(world, right):
    _made_of(world, {name: _bulk("unit", FAULTS) + _c("odd_one", FOUR[:2], [5757 if name == right else 4243]) for name in ("m1", "m2")},
             [function("FUN_00110000", "00110000", strings=_strings(*FOUR[:2]), constants=_number(5757))], FAULTS)
    assert _sources(world, "FUN_00110000") == [(right, "odd_one", "likely"), ({"m1": "m2", "m2": "m1"}[right], "odd_one", "possible")]


def test_a_far_closer_version_stays_first_although_the_compiler_changed_a_call(world):
    _made_of(world, {"old": _bulk("unit", FAULTS[:70]) + _c("odd_one", FOUR[:3], calls=["app_0", "app_8"]), "right": _bulk("unit", FAULTS) + _c("odd_one", FOUR[:3], calls=["app_0"])},
             [function("odd_one", "00110000", strings=_strings(*FOUR[:3]), callees=[
                 {"call_site": "00103004", "is_external": False, "is_thunk": False, "name": name, "target": target}
                 for name, target in (("app_0", "00120000"), ("app_8", "00130000"))])], FAULTS)
    assert _sources(world, "odd_one", collection="built@") == [("right", "odd_one", "strong"), ("old", "odd_one", "likely")]


def test_a_small_library_keeps_links_by_a_neighbor_and_numbers_alone_are_only_possible(world):
    helper = {"call_site": "00103004", "is_external": False, "is_thunk": False, "name": "FUN_00110100", "target": "00110100"}
    _made_of(world, {"app": _bulk("app", FAULTS), "lib": _c("lib_open", FOUR[:2]) + _c("lib_crc", numbers=[79191, 65521, 54321])
                     + _c("lib_mix", numbers=[70001, 70003], calls=["lib_open"])},
             [function("FUN_00110000", "00110000", constants=[*_number(79191), *_number(65521), *_number(54321)]),
              function("FUN_00110100", "00110100", strings=_strings(*FOUR[:2])),
              function("FUN_00110200", "00110200", constants=[*_number(70001), *_number(70003)], callees=[helper])], FAULTS)
    assert _sources(world, "FUN_00110000") == [("lib", "lib_crc", "possible")]
    assert "but only numbers speak for it" in _reasons(world, "FUN_00110000")
    assert _sources(world, "FUN_00110200") == [("lib", "lib_mix", "likely")]


def test_a_neighbor_that_says_little_does_not_make_a_link_sure(world):
    def call(*targets):
        return [{"call_site": "00103004", "is_external": False, "is_thunk": False, "name": f"FUN_{target}", "target": target} for target in targets]

    # Forty functions call write_log(). And one function that the compiler made two of is still one witness.
    own = "one text of its own is here"         # another function of the program has it as well
    _made_of(world, {"app": "".join(_c(f"user_{at}", [value], calls=["write_log"]) for at, value in enumerate(FAULTS[:40]))
                     + _c("write_log", FOUR[:2]) + _c("wanted", [own], [79191], ["write_log"]) + _c("other", numbers=[79191])
                     + _c("helper", FOUR[2:]) + _c("wrong_one", numbers=[65521], calls=["helper"])},
             [function("FUN_00110000", "00110000", strings=_strings(own), constants=_number(79191), callees=call("00120000")),
              function("FUN_00120000", "00120000", strings=_strings(*FOUR[:2])),
              function("FUN_00110100", "00110100", constants=_number(65521), callees=call("00130000", "00140000")),
              function("FUN_00130000", "00130000", strings=_strings(*FOUR[2:])), function("FUN_00140000", "00140000", strings=_strings(*FOUR[2:])),
              function("FUN_00150000", "00150000", strings=_strings(own))],
             FAULTS[:40])
    assert _sources(world, "FUN_00110000")[0] == ("app", "wanted", "possible")
    assert _sources(world, "FUN_00110100")[0] == ("app", "wrong_one", "possible")


def test_facts_are_looked_up_by_their_hash_and_not_by_reading_the_repository(world):
    """The other order took 200 times as long on Redis, and a search then lost all its links."""
    plans = []
    with search_index.opened(world.index) as db:
        links = search_links.Links(db, search_index.load, 60)
        db.set_trace_callback(plans.append)
        repository = links._collections("repository")[0]
        links._sharing("string", "sensor lost", ("source_function",), repository)
        db.set_trace_callback(None)
        steps = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + plans[-1])]
    assert re.search(r"SEARCH (TABLE term AS )?t ", steps[0]), steps


def test_more_documents_than_are_common_are_all_counted(world):
    for number in range(35):
        (world.documents / f"page{number:02}.md").write_text("# Page\n\nSee `check_battery()`.\n")
    world.look()
    rows = world.open("check_battery", kind="source_function")["links"]
    assert sum(row["kind"] == "document" for row in rows) == 36


# --- What a check such as assert() leaves in a program: the file, the line and often the function ---

QUEUE = '''#include <assert.h>

static int ring_bell(struct packet *packet)
{
    assert(packet->bell > 2);
    return packet->bell;
}

int push_packet(struct packet *packet)
{
    assert(packet->size != 0);
    write_log("packet %d waits in the queue", packet->size);
    return 0;
}

int push_loudly(struct packet *packet)
{
    write_log("packet %d is a loud one", packet->size);
    return ring_bell(packet);
}

int push_quietly(struct packet *packet)
{
    return ring_bell(packet);
}

int count_packets(struct packet *packet)
{
    assert(packet->count < 900);
    return packet->count;
}
'''
STORE = '''#include <assert.h>

int store_packet(struct packet *packet)
{
    write_log("packet %d waits in the queue", packet->size);
    return 0;
}

int count_all(struct packet *packet)
{
    return count_packets(packet) * 2;
}

int drop_packet(struct packet *packet)
{
    assert(packet->age > 70);
    return 0;
}
'''


def _at(code, text):
    return code[:code.index(text)].count("\n") + 1


def _check(name, text, code=QUEUE, file="../src/queue.c", line=None):
    """What Ghidra shows for assert(text) in this function. Without a name it is a check of the project's own."""
    end = f',"{name}");' if name else ");"
    return f'__assert_fail("{text}","{file}",{line or _at(code, text):#x}{end}'


def _with_checks(address, *checks, strings=(), **changes):
    code = "{\n  " + "\n  ".join(checks) + "\n}"
    return function(f"FUN_{address}", address, code, strings=_strings(*strings, *dict.fromkeys(re.findall(r'"([^"]+)"', code))), **changes)


def _file_text(value):
    """The record that Ghidra makes for a text."""
    return text(value, "00900000")


def _stations(world, *functions):
    commit(world.projects / "station", {"src/queue.c": QUEUE, "src/store.c": STORE})
    values = dict.fromkeys(row["value"] for one in functions for row in one["strings"])
    export(world.exports / "built", [*functions, *(text(value, f"{0x900000 + 64 * at:08x}") for at, value in enumerate(values))], name="built", sha="b" * 64)
    world.look()


def _reasons(world, name, source=None):
    return "; ".join(next(row for row in world.open(name, kind="function")["links"]
                          if row["kind"] == "source_function" and source in (None, row["name"]))["because"])


@pytest.mark.parametrize("name", ["push_packet", None], ids=["with the name", "without the name"])
def test_a_check_says_which_function_it_is(world, name):
    # store_packet() has the same text, and was listed with the same rating.
    waits = "packet %d waits in the queue"
    _stations(world, _with_checks("00110000", _check(name, "packet->size != 0"), strings=[waits]), _with_checks("00120000", strings=[waits]),
              # Without the name, the checks before and behind it show that the lines are the same.
              _with_checks("00130000", _check(name and "ring_bell", "packet->bell > 2")), _with_checks("00140000", _check(name and "count_packets", "packet->count < 900")))
    assert _sources(world, "FUN_00110000") == [("station", "push_packet", "strong")]
    assert f"names ../src/queue.c line {_at(QUEUE, 'packet->size != 0')}, which is in push_packet" in _reasons(world, "FUN_00110000")
    back = [(row["name"], row["certainty"]) for row in world.open("push_packet", kind="source_function")["links"] if row["kind"] == "function"]
    assert back[0] == ("FUN_00110000", "strong") and {certainty for _, certainty in back[1:]} <= {"possible"}
    # The other function with that text can be either of the two, as far as this shows.
    assert {certainty for _, _, certainty in _sources(world, "FUN_00120000")} == {"possible"}


def test_a_check_of_another_version_is_not_sure(world):
    _stations(world, _with_checks("00110000", _check("push_packet", "packet->size != 0", line=700)),
              _with_checks("00120000", _check(None, "packet->size != 0", line=700)),
              # The line is there, but it is about something else.
              _with_checks("00130000", _check(None, "packet->colour", line=_at(QUEUE, "packet->size != 0"))))
    assert _sources(world, "FUN_00110000") == [("station", "push_packet", "likely")]
    assert "another version of that file" in _reasons(world, "FUN_00110000")
    # Without a name another version can have the text in another function.
    assert _sources(world, "FUN_00120000") == [("station", "push_packet", "possible")]
    assert _sources(world, "FUN_00130000") == []


@pytest.mark.parametrize("moved", [0, 6, 13])
def test_a_check_without_a_name_can_be_that_of_the_next_function_in_another_version(world, moved):
    opened = "void open_queue(struct queue *q)\n{\n    CHECK(q != NULL);\n    q->open = 1;\n}\n\n"
    code = opened + opened.replace("open_queue", "close_queue") + opened.replace("open_queue", "clear_queue")
    commit(world.projects / "station", {"src/queue.c": code})
    export(world.exports / "built", [_with_checks("00110000", _check(None, "q != NULL", code, line=3 + moved)), _file_text("../src/queue.c")],
           name="built", sha="b" * 64)
    world.look()
    found = _sources(world, "FUN_00110000")
    assert ("station", "open_queue", "possible") in found and {certainty for _, _, certainty in found} == {"possible"}


@pytest.mark.parametrize("top", [0, 5])
def test_a_newer_version_can_have_the_same_check_in_another_function(world, top):
    old = ("void open_queue(struct queue *q)\n{\n    q->open = 1;\n}\n\n"
           "void close_queue(struct queue *q)\n{\n    CHECK(q != NULL);\n    q->open = 0;\n}\n")
    new = "\n" * top + old.replace("    q->open = 1;", "    CHECK(q != NULL);\n    q->open = 1;")
    commit(world.projects / "station", {"src/queue.c": old})
    export(world.exports / "built", [_with_checks("00110000", _check(None, "q != NULL", new)), _file_text("../src/queue.c")], name="built", sha="b" * 64)
    world.look()
    assert _sources(world, "FUN_00110000") == [("station", "close_queue", "possible")]


def _same_text(name):
    return f"int {name}(struct queue *q)\n{{\n    CHECK(q != NULL);\n    return q->{name};\n}}\n\n"


@pytest.mark.parametrize("moved, last, certainty", [(0, True, "strong"), (0, False, "possible"), (1, True, "possible"), (6, True, "possible"), (12, True, "possible")])
def test_other_checks_of_the_file_can_show_that_its_lines_are_the_same(world, moved, last, certainty):
    first, end = ("int {0}(struct queue *q)\n{{\n    CHECK(q->{0} > 7);\n    return 0;\n}}\n\n".format(name) for name in ("first_one", "last_one"))
    code = first + "".join(map(_same_text, ("opened", "closed", "cleared", "counted"))) + end
    checks = [_with_checks("00110000", _check(None, "q != NULL", code, line=_at(code, "return q->closed") - 1 + moved)),
              _with_checks("00120000", _check(None, "q->first_one > 7", code, line=_at(code, "q->first_one > 7") + moved))]
    if last:
        checks.append(_with_checks("00130000", _check(None, "q->last_one > 7", code, line=_at(code, "q->last_one > 7") + moved)))
    # A second file, because the checks of one alone do not show whether the linker mixes files.
    checks.append(_with_checks("00170000", _check("drop_packet", "packet->age > 70", STORE, "../src/store.c")))
    commit(world.projects / "station", {"src/queue.c": code, "src/store.c": STORE})
    export(world.exports / "built", [*checks, _file_text("../src/queue.c"), text("../src/store.c", "00900040")], name="built", sha="b" * 64)
    world.look()
    found = _sources(world, "FUN_00110000")
    if certainty == "strong":
        assert found == [("station", "closed", "strong")]
    else:
        assert len(found) > 1 and {certainty for _, _, certainty in found} == {"possible"}


ALARM = '''static int ring_alarm(struct packet *packet)
{
    assert(packet->alarm > 2);
    return packet->alarm;
}

int push_alarm(struct packet *packet)
{
    if (packet->size > 900)
        die("packet %d is much too large for the queue", packet->size);
    return ring_alarm(packet) * 3;
}
'''


def _alarm(world, *functions, files=None, code=ALARM):
    commit(world.projects / "station", {"src/alarm.c": code, "src/store.c": STORE, **(files or {})})
    export(world.exports / "built", [
        _with_checks("00110000", _check("ring_alarm", "packet->alarm > 2", code, "../src/alarm.c")),
        # The checks of two files, each in its own function.
        _with_checks("00170000", _check("drop_packet", "packet->age > 70", STORE, "../src/store.c")),
        *functions, _file_text("../src/alarm.c"), text("../src/store.c", "00900040")], name="built", sha="b" * 64)
    world.look()
    return next(certainty for _, name, certainty in _sources(world, "FUN_00110000") if name == "ring_alarm")


@pytest.mark.parametrize("caller, jump, first, certainty", [
    ("00120000", "CALL 0x00190000", "PUSH RBP", "strong"),
    (None, None, "PUSH RBP", "strong"),
    # Rare code of a function, which the compiler put somewhere else. The function itself can still be this one.
    ("00110000", "JMP 0x00190000", "MOV RDI,RBX", "possible"),
    (None, None, "MOV RDI,RBX", "possible"),
], ids=["called", "used by its address", "jumped to", "nothing known"])
def test_a_part_of_a_caller_does_not_show_that_the_caller_is_somewhere_else(world, caller, jump, first, certainty):
    row = [{"address": "00110004", "bytes": "", "text": jump}] if jump and caller == "00110000" else []
    calls = [{"call_site": f"{caller[:-1]}4", "function": caller, "name": f"FUN_{caller}"}] if caller else []
    part = function("FUN_00190000", "00190000", strings=_strings("packet %d is much too large for the queue"), callers=calls,
                    disassembly=[{"address": "00190000", "bytes": "", "text": first}])
    commit(world.projects / "station", {"src/alarm.c": ALARM, "src/store.c": STORE})
    others = [function("FUN_00120000", "00120000", disassembly=[{"address": "00120004", "bytes": "", "text": jump}])] if caller == "00120000" else []
    export(world.exports / "built", [
        _with_checks("00110000", _check("ring_alarm", "packet->alarm > 2", ALARM, "../src/alarm.c"), disassembly=[
            {"address": "00110000", "bytes": "", "text": "PUSH RBX"}, *row]),
        _with_checks("00170000", _check("drop_packet", "packet->age > 70", STORE, "../src/store.c")), part, *others,
        _file_text("../src/alarm.c"), text("../src/store.c", "00900040")], name="built", sha="b" * 64)
    world.look()
    assert _sources(world, "FUN_00110000")[0] == ("station", "ring_alarm", certainty)


@pytest.mark.parametrize("files, code, certainty", [
    ({}, ALARM.split("int push_alarm")[0], "strong"),
    ({"src/loud.c": "int push_far(struct packet *packet)\n{\n    return ring_alarm(packet) * 3;\n}\n"}, ALARM.split("int push_alarm")[0], "strong"),
    ({"src/loud.c": '#include "alarm.c"\nint push_far(struct packet *packet)\n{\n    return ring_alarm(packet) * 3;\n}\n'},
     ALARM.split("int push_alarm")[0], "possible"),
    ({}, "#define RUN(what, p) ring_##what(p)\n" + ALARM.split("int push_alarm")[0] + "int push_far(struct packet *packet)\n{\n    return RUN(alarm, packet);\n}\n",
     "possible"),
    ({}, "#define JOIN(a, b) a##b\n#define RUN(what, p) JOIN(ring_, what)(p)\n" + ALARM.split("int push_alarm")[0] +
     "int push_far(struct packet *packet)\n{\n    return RUN(alarm, packet);\n}\n", "possible"),
    ({}, "#define ALL_BELLS(V) V(alarm) V(clock)\n#define ADD(what) sum += ring_##what(packet);\n" + ALARM.split("int push_alarm")[0] +
     "int push_far(struct packet *packet)\n{\n    int sum = 0;\n    ALL_BELLS(ADD)\n    return sum;\n}\n", "possible"),
    ({}, "#define JOIN(a, b) a##b\n#define USUAL alarm\n" + ALARM.split("int push_alarm")[0] +
     "int push_far(struct packet *packet)\n{\n    return JOIN(ring_, USUAL)(packet);\n}\n", "possible"),
    ({}, "#define RUN(what, p) ring_ \\\n    ## what(p)\n" + ALARM.split("int push_alarm")[0] +
     "int push_far(struct packet *packet)\n{\n    return RUN(alarm, packet);\n}\n", "possible"),
    ({}, "#define RUN0(what, p) ring_##what(p)\n" + "".join(f"#define RUN{at}(what, p) RUN{at - 1}(what, p)\n" for at in range(1, 1500)) +
     ALARM.split("int push_alarm")[0] + "int push_far(struct packet *packet)\n{\n    return RUN1499(alarm, packet);\n}\n", "possible"),
    # It puts other names together.
    ({}, "#define RUN(what, p) ring_##what(p)\n" + ALARM.split("int push_alarm")[0] + "int push_far(struct packet *packet)\n{\n    return RUN(clock, packet);\n}\n",
     "strong"),
], ids=["no caller", "another file", "included", "name put together", "put together by two", "put together from a list",
        "part is a macro", "two lines", "many macros", "another name"])
def test_callers_are_also_found_where_the_source_hides_them(world, files, code, certainty):
    assert _alarm(world, files=files, code=code) == certainty


def test_an_operator_and_a_destructor_can_be_used_without_their_name(world):
    code = ("Queue::~Queue()\n{\n    assert(size_ == 0);\n}\n\nMoney operator+(Money a, Money b)\n{\n    assert(a.unit == b.unit);\n    return Money(a.cents + b.cents);\n}\n\n"
            "int run_all(int size)\n{\n    Queue queue(size);\n    return queue.push(size);\n}\n")
    commit(world.projects / "station", {"src/queue.cpp": code, "src/store.c": STORE})
    export(world.exports / "built", [
        _with_checks("00110000", _check("Queue::~Queue()", "size_ == 0", code, "../src/queue.cpp")),
        _with_checks("00120000", _check("Money operator+(Money, Money)", "a.unit == b.unit", code, "../src/queue.cpp")),
        _with_checks("00170000", _check("drop_packet", "packet->age > 70", STORE, "../src/store.c")),
        _file_text("../src/queue.cpp"), text("../src/store.c", "00900040")], name="built", sha="b" * 64)
    world.look()
    for name in ("FUN_00110000", "FUN_00120000"):
        assert {certainty for _, _, certainty in _sources(world, name)} == {"possible"}


def test_a_short_check_of_another_project_is_no_match(world):
    code = "int main(int argc, char **argv)\n{\n" + "    step();\n" * 20 + "    free(s);\n    return 0;\n}\n"
    commit(world.projects / "station", {"src/main.c": code})
    export(world.exports / "built", [_with_checks("00110000", _check("main", "s", file="../src/main.c", line=23)), _file_text("../src/main.c")],
           name="built", sha="b" * 64)
    world.look()
    assert _sources(world, "FUN_00110000") == []


def test_a_check_of_a_helper_does_not_name_the_function_that_it_is_built_into(world):
    bell = _check("ring_bell", "packet->bell > 2")
    _stations(world, _with_checks("00110000", bell, strings=["packet %d is a loud one"]), _with_checks("00120000", bell))
    for name in ("FUN_00110000", "FUN_00120000"):
        assert ("station", "ring_bell", "possible") in _sources(world, name)
        assert not any(certainty != "possible" and source != "push_loudly" for _, source, certainty in _sources(world, name))
    assert "push_loudly has, so ring_bell may be built into that one" in _reasons(world, "FUN_00110000", "ring_bell")


def test_checks_of_two_functions_that_do_not_call_each_other_settle_nothing(world):
    _stations(world, _with_checks("00110000", _check("push_packet", "packet->size != 0"), _check("count_packets", "packet->count < 900")))
    assert sorted(_sources(world, "FUN_00110000")) == [("station", "count_packets", "possible"), ("station", "push_packet", "possible")]


@pytest.mark.parametrize("mixed", [False, True])
def test_where_the_linker_mixes_files_a_caller_in_another_file_can_have_the_check(world, mixed):
    push, drop = _check("push_packet", "packet->size != 0"), _check("drop_packet", "packet->age > 70", STORE, "../src/store.c")
    _stations(world, _with_checks("00110000", _check("count_packets", "packet->count < 900")), *(
        [_with_checks("00120000", push, drop)] if mixed else [_with_checks("00120000", push), _with_checks("00130000", drop)]))
    assert _sources(world, "FUN_00110000")[0] == ("station", "count_packets", "possible" if mixed else "strong")


def test_a_function_with_its_name_in_the_program_is_not_found_a_second_time(world):
    _stations(world, _with_checks("00110000", _check("count_packets", "packet->count < 900")), function("count_packets", "00120000"))
    assert _sources(world, "FUN_00110000")[0] == ("station", "count_packets", "possible")
    assert "the program has another function with the name count_packets" in _reasons(world, "FUN_00110000")


def test_numbers_alone_do_not_make_a_link_likely(world):
    """The table of a generated parser shares many numbers with any function, and so does a way to count bits."""
    shared = [79191, 65521, 54321, 70001]
    numbers = [value for each in shared for value in _number(each)]
    _made_of(world, {"app": _bulk("app", FAULTS) + _c("long_table", numbers=[*shared, *range(90001, 90101, 5)]) + _c("short_one", numbers=[80021, 80023, 80029, 80033])
                     + _c("with_a_text", ["the pump of the shorter one stands still"], [80121, 80123, 80129])},
             [function("FUN_00110000", "00110000", constants=numbers),
              function("FUN_00120000", "00120000", constants=[value for each in (80021, 80023, 80029, 80033) for value in _number(each)]),
              function("FUN_00130000", "00130000", strings=_strings("the pump of the shorter one stands still"),
                       constants=[value for each in (80121, 80123, 80129) for value in _number(each)])], FAULTS)
    assert _sources(world, "FUN_00110000") == [("app", "long_table", "possible")]
    assert _sources(world, "FUN_00120000") == [("app", "short_one", "possible")]
    assert _sources(world, "FUN_00130000") == [("app", "with_a_text", "likely")]


def test_numbers_with_a_named_caller_or_the_texts_of_a_built_in_helper_are_still_enough(world):
    numbers = [value for each in (79191, 65521, 54321) for value in _number(each)]
    others = [value for each in (80021, 80023, 80029) for value in _number(each)]
    call = {"call_site": "00103004", "is_external": False, "is_thunk": False, "name": "FUN_00110000", "target": "00110000"}
    caller = {"name": "open_the_valve", "function": "00100000", "call_site": "00103004"}
    helper = ["the pump is out of coolant now", "valve seven refuses to close"]
    _made_of(world, {"app": _bulk("app", FAULTS) + _c("wanted", numbers=[79191, 65521, 54321]) + _c("open_the_valve", FOUR[:2], calls=["wanted"])
                     + _c("small_helper", helper).replace("int", "static int", 1) + _c("big_one", numbers=[80021, 80023, 80029], calls=["small_helper"])},
             [function("open_the_valve", "00100000", strings=_strings(*FOUR[:2]), callees=[call]),
              function("FUN_00110000", "00110000", constants=numbers, callers=[caller]),
              function("FUN_00120000", "00120000", strings=_strings(*helper), constants=others)], FAULTS)
    assert _sources(world, "FUN_00110000") == [("app", "wanted", "likely")]
    assert _sources(world, "FUN_00120000")[0] == ("app", "big_one", "likely")
    assert "only numbers" not in _reasons(world, "FUN_00120000")


def test_a_function_that_fits_by_numbers_alone_still_speaks_against_one_that_fits_no_better(world):
    """Neither is sure: the closer repository has as many of the numbers, and the other one an ordinary text."""
    shared = [79191, 65521, 54321, 70001, 80021, 80023, 80029, 80033]
    _made_of(world, {"app": _bulk("app", FAULTS) + _c("closer", numbers=shared),
                     "far": _bulk("far", FAULTS[:80]) + _c("long_table", ["out of memory", "a text that the program does not have"], shared)},
             [function("FUN_00110000", "00110000", strings=_strings("out of memory"), constants=[value for each in shared for value in _number(each)])], FAULTS)
    assert sorted(_sources(world, "FUN_00110000")) == [("app", "closer", "possible"), ("far", "long_table", "possible")]


def test_masks_that_code_everywhere_uses_are_no_link_to_an_unrelated_repository(world):
    masks = [0xff00, 0xff0000, 0xff000000]
    _made_of(world, {"app": _bulk("app", FAULTS), "far": _bulk("far", LIBRARY) + _c("swap_bytes", numbers=masks)},
             [function("FUN_00110000", "00110000", constants=[value for each in masks for value in _number(each)])], FAULTS)
    assert _sources(world, "FUN_00110000") in ([], [("far", "swap_bytes", "possible")])


def test_a_text_that_only_two_functions_have_is_enough_unless_it_can_be_built_in(world):
    code = ('static int inner(int a)\n{\n    log_event("the inner pump is slow");\n    return a;\n}\n'
            'int outer(int a)\n{\n    return inner(a);\n}\n' + _c("alone", ["the outer pump is slow"]))
    _made_of(world, {"app": _bulk("app", FAULTS) + code, "far": _bulk("far", LIBRARY) + _c("stranger", ["out of memory"])},
             [function("FUN_00110000", "00110000", strings=_strings("the outer pump is slow")),
              function("FUN_00120000", "00120000", strings=_strings("the inner pump is slow")),
              function("FUN_00130000", "00130000", strings=_strings("out of memory")),
              function("FUN_00140000", "00140000", strings=_strings("the outer pump is slow, not", "two more texts", "that nothing there has"))], FAULTS)
    assert _sources(world, "FUN_00110000") == [("app", "alone", "likely")]
    assert _sources(world, "FUN_00120000")[0] == ("app", "inner", "possible")
    # Many projects have a text such as this one, and the program is not from that one.
    assert _sources(world, "FUN_00130000") == [("far", "stranger", "possible")]


BELL = '''#include <assert.h>
%s
static int ring_bell(struct packet *packet)
{
    assert(packet->bell > 2);
    return packet->bell;
}

int push_loudly(struct packet *packet)
{
    int size = packet->size;
%s
}
'''


@pytest.mark.parametrize("above, inside", [
    ("#define RING(p) ring_bell(p)", "    return RING(packet) * size;"),
    ("", '#ifdef DEBUG_QUEUE\n    write_log("packet %d is a loud one", size);\n#endif\n    return ring_bell(packet) * size;'),
    # The compiler knows that this one holds, because the line above it read from there.
    ("", "    assert(packet != 0);\n    return ring_bell(packet) * size;"),
    ("static int each(int (*what)(struct packet *), struct packet *packet)\n{\n    return what(packet);\n}", "    return each(ring_bell, packet) * size;"),
], ids=["by a macro", "with a text that is not built", "with a check that is always true", "by its address"])
def test_a_helper_is_not_sure_if_its_caller_can_have_it_inside(world, above, inside):
    code = BELL % (above, inside)
    commit(world.projects / "station", {"src/queue.c": code})
    export(world.exports / "built", [_with_checks("00110000", _check("ring_bell", "packet->bell > 2", code))], name="built", sha="b" * 64)
    world.look()
    assert ("station", "ring_bell", "possible") in _sources(world, "FUN_00110000")
    assert {certainty for _, _, certainty in _sources(world, "FUN_00110000")} == {"possible"}


def test_a_helper_that_other_files_can_call_is_not_sure_either(world):
    """The linker can remove the separate copy, so that only the caller has the check."""
    code = BELL.replace("static int ring_bell", "int ring_bell") % ("", "    return ring_bell(packet) * size;")
    commit(world.projects / "station", {"src/queue.c": code})
    check = _check("ring_bell", "packet->bell > 2", code)
    call = {"call_site": "00130004", "is_external": False, "is_thunk": False, "name": "FUN_00120000", "target": "00120000"}
    export(world.exports / "built", [_with_checks("00110000", check)], name="built", sha="b" * 64)
    # Here the caller has its name in the program, and calls it.
    export(world.exports / "other", [
        _with_checks("00120000", check, callers=[{"call_site": "00130004", "function": "00130000", "name": "push_loudly"}]),
        function("push_loudly", "00130000", callees=[call])], name="other", sha="c" * 64)
    world.look()
    assert _sources(world, "FUN_00110000")[0] == ("station", "ring_bell", "possible")
    assert _sources(world, "FUN_00120000") == [("station", "ring_bell", "likely")]


def test_a_file_name_and_a_function_name_without_the_check_are_not_enough(world):
    long, other = "    step();\n" * 60, "\n" * 100
    commit(world.projects / "station", {
        "client/util.c": f"static int init(int a)\n{{\n{long}    assert(a > 1);\n    return 0;\n}}\n",
        "server/util.c": f"{other}static int init(int a)\n{{\n    assert(level != 77);\n    return 0;\n}}\n",
        "net.c": 'int connect_now(int a)\n{\n    return step(a);\n}\nint do_all(int a)\n{\n    trace_event("connect_now", __FILE__, __LINE__);\n    return 0;\n}\n'})
    export(world.exports / "built", [
        _with_checks("00110000", _check("init", "level != 77", file="util.c", line=32)),
        _with_checks("00120000", _check("init", "loop != NULL", file="util.c", line=32)),
        _with_checks("00130000", 'trace_event("connect_now","net.c",7);')], name="built", sha="b" * 64)
    world.look()
    where = [(row["where"], row["certainty"]) for row in world.open("FUN_00110000", kind="function")["links"] if row["kind"] == "source_function"]
    assert where == [("server/util.c:101", "likely")]
    assert not any(certainty != "possible" for name in ("FUN_00120000", "FUN_00130000") for _, _, certainty in _sources(world, name))


@pytest.mark.parametrize("text", ["s", "a != 7"])
def test_short_and_common_checks_lead_back_to_the_program(world, text):
    code = f"#include <assert.h>\n\nint pop(struct stack *s, int a)\n{{\n    assert({text});\n    return a;\n}}\n"
    commit(world.projects / "station", {"src/stack.c": code})
    export(world.exports / "built", [_with_checks("00110000", "if (c == '\"') " + _check("pop", text, code, "../src/stack.c", 5), strings=["../src/stack.c", "pop"]), *(
        function(f"FUN_00{number:x}0000", f"00{number:x}0000", strings=_strings("pop", text)) for number in range(0x30, 0x58)),
        _file_text("../src/stack.c")], name="built", sha="b" * 64)
    world.look()
    assert _sources(world, "FUN_00110000") == [("station", "pop", "strong")]
    assert [(row["name"], row["certainty"]) for row in world.open("pop", kind="source_function")["links"]] == [("FUN_00110000", "strong")]


def test_odd_code_does_not_take_long():
    start = time.monotonic()
    for code in ('"' + '\\"' * 50_000, "'" * 100_000, "f(" + ",".join(f'"x{number}.c",{number}' for number in range(20_000)) + ");"):
        links = search_links.Links.__new__(search_links.Links)
        links._spots_of, links.record = {}, lambda _, code=code: (0, 0, {"decompiled": {"c": code}})
        assert len(links._spots(1)) <= search_links.MAX_SPOTS
        search_links.NO_CODE.sub(" ", code)
        search_links.PASTED.findall(code)
    assert not search_links._put_together("a" * 60 + "b", (None,) * 30, {"a" * length for length in range(1, 40)})
    assert search_links._put_together("ring_the_bell", ("ring_", None, "_", None), {"the", "bell"})
    search_links.PASTED.findall("a" * 100_000 + " ## ")
    assert time.monotonic() - start < 5
