"""Links between programs, source and documents in one index."""

import os
import shutil
import subprocess

import pytest

from commands import program_search, search_files, search_index, search_jobs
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
    (world.documents / "notes.md").unlink()
    (world.documents / "scan.pdf").unlink()
    world.look()
    assert [row["collection"] for row in search_index.collections(world.index)] == ["station@" + "a" * 12, "meter"]
    # A drive that is missing looks like an empty folder. That is no reason to forget everything.
    (world.projects / "meter").rename(tmp_path / "meter")
    world.look()
    assert "meter" in [row["collection"] for row in search_index.collections(world.index)]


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
        for statement in ("DROP TABLE term", "DROP TABLE file", "DROP INDEX record_file", "ALTER TABLE record DROP COLUMN file",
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
            while True:
                pass
        return real(path, raw, **options)

    monkeypatch.setattr(search_index.search_text, "records", records)
    monkeypatch.setattr(search_index, "FILE_SECONDS", 3)
    (world.documents / "slow.md").write_text("# Slow\n")
    (world.documents / "many.md").write_text("# a\n" * 30_000)
    (world.documents / "z.md").write_text("# Zebra\n")
    (world.documents / "nul.txt").write_bytes(b"a\0b")
    world.look()
    (row,) = [row for row in search_index.collections(world.index) if row["type"] == "documents"]
    assert row["missing"]["not_understood"] == ["many.md: too many parts", "nul.txt: not readable as text", "slow.md: too slow to read"]
    assert search_index.search(world.index, "zebra")["hits"] and world.links("station_report", kind="function")["document", "Alarms"]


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
            {"call_site": "00109304", "is_external": False, "is_thunk": False, "name": "FUN_00109000", "target": "00109000"}])],
        name="alone", sha="f" * 64)
    world.look()
    # One text without the call is not enough, and the call without anything else is nothing.
    rows = {name: [row["certainty"] for row in world.open(name, kind="function", collection="alone")["links"] if row["kind"] == "source_function"]
            for name in ("FUN_00109100", "FUN_00109300")}
    assert set(rows["FUN_00109100"]) == {"possible"} and rows["FUN_00109300"] == []
