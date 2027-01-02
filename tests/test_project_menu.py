"""The jobs of a project in the menu, without Docker. tests/containers/qualify_runs.py presses its keys for real."""

import contextlib
import io
import json
import os
import re
import signal
import subprocess
import sys

import pytest

from scripts import menu, project_menu
from scripts.project_menu import jobs, records, run

ALL = list(menu.first_run.JOBS)


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A project that CMake builds, with its own folder for results, and this program in it."""
    folder = tmp_path / "weather"
    folder.mkdir()
    (folder / "CMakeLists.txt").write_text("")
    monkeypatch.chdir(folder)
    monkeypatch.setattr(records, "results", lambda: tmp_path / "results")
    monkeypatch.setattr(project_menu.first_run, "server_settings", dict)
    monkeypatch.setattr(project_menu, "picked", None)
    monkeypatch.setattr(project_menu.Path, "home", lambda: tmp_path / "home")
    monkeypatch.setattr(records, "state", lambda one, alive=...: (one.data["ended"] or {"how": "running"})["how"])
    return folder


def made(project, kind, options=None, ended="finished", **facts):
    one = records.begin(kind, project, options={"compiler": "gcc", **(options or {})}, images=[], source={"commit": None, "files": None, "unknown": "x", "edits": [], "edits_total": 0, "left_out": [], "ignored": None, "ignored_total": 0, "ignored_rest": None}, **facts)
    one.end(ended, 0)
    return one


def test_the_menu_says_how_far_a_slow_drive_is(project, monkeypatch):
    for _ in range(2):
        made(project, "build")
    told = []
    monkeypatch.setattr(run, "progress", lambda what: lambda done, of: told.append((what, done, of)))
    assert project_menu.items(ALL) and told == [("runs", 1, 2), ("runs", 2, 2)]
    Keys(monkeypatch, [])
    project_menu.past(project)
    assert told[2:] == told[:2]


def titles(shown):
    return [item if isinstance(item, str) else item[0] for item in shown]


class Keys:
    """A person who presses these keys, and types these texts."""

    def __init__(self, monkeypatch, keys, typed=()):
        self.keys, self.typed, self.pages = list(keys), list(typed), []
        monkeypatch.setattr(project_menu.ui, "choose", self.choose)
        monkeypatch.setattr(project_menu, "ask", lambda question: self.typed.pop(0) if self.typed else "")

    def choose(self, rows, above=lambda: None, *_):
        self.pages.append(rows)
        above()
        key = self.keys.pop(0) if self.keys else None
        return None if key is None else next(number for number, row in enumerate(rows) if row[0] == key)


def test_every_option_of_a_job_has_words_for_a_person():
    for kind in run.OPTIONS:
        for name, (_, how, default) in {**project_menu.asked(kind), **(run.OPTIONS[kind][1] if kind != "command" else {})}.items():   # The menu only does a command again, as it was.
            assert name in project_menu.LABELS, name
            assert "choices" in how or how.get("action") or name in project_menu.EXAMPLES
            assert default is not None or project_menu.LABELS[name][1], f"{kind} {name}"
    assert not {"q", "j", "k", "o", "s"} & set(project_menu.KEYS) and len(set(project_menu.KEYS)) == len(project_menu.KEYS)


@pytest.mark.parametrize(("files", "here", "offered"), [
    ({"Makefile": ""}, ALL, ["build", "fuzz", "scan", "export"]),
    ({"index.html": ""}, ALL, ["web", "scan", "export"]),
    ({"index.html": "", "build.sh": ""}, ALL, ["build", "web", "fuzz", "scan", "export"]),
    ({"Makefile": ""}, ["build", "scan"], ["build", "scan"]),
])
def test_it_offers_what_fits_the_project_and_the_images(project, files, here, offered):
    (project / "CMakeLists.txt").unlink()
    for name, text in files.items():
        (project / name).write_text(text)
    assert titles(project_menu.items(here)) == ["weather", *(title for kind in offered for title in [project_menu.JOBS[kind][0], *([project_menu.LIVE] if kind == "web" else [])]), "Another project"]


def test_outside_of_a_project_it_asks_for_one(project, tmp_path, monkeypatch):
    other = tmp_path / "code/other"
    (other / ".git").mkdir(parents=True)
    made(project, "build")
    monkeypatch.setattr(project_menu.first_run, "server_settings", lambda: {"SPT_PROJECTS": str(tmp_path / "code")})
    os.chdir(tmp_path)
    assert titles(project_menu.items(ALL)) == ["Your project", "Choose a project"]
    keys = Keys(monkeypatch, "1")
    project_menu.choose_project()
    assert [row[1] for row in keys.pages[0]] == ["weather", "other", "Type the path of another one"] and os.getcwd() == str(project)
    Keys(monkeypatch, "o", [str(other)])
    project_menu.choose_project()
    assert os.getcwd() == str(other)


def test_going_back_from_the_path_of_a_project_or_a_program_changes_nothing(project, monkeypatch):
    Keys(monkeypatch, "o")
    project_menu.choose_project()
    assert os.getcwd() == str(project)
    Keys(monkeypatch, "o")
    project_menu.programs(project, "export")


def test_the_home_folder_is_no_project(tmp_path, monkeypatch):
    monkeypatch.setattr(project_menu.Path, "home", lambda: tmp_path)
    (tmp_path / "Makefile").write_text("")
    monkeypatch.chdir(tmp_path)
    assert project_menu.here() is None


@pytest.mark.parametrize(("kind", "keys", "typed", "line"), [
    ("build", "s", [], ["build"]),
    ("build", "1s", [], ["build", "--compiler", "gcc16"]),
    ("build", "os", ["make -j2 && ./test 'a b'"], ["build", "--", "make -j2 && ./test 'a b'"]),
    ("fuzz", "2s", ["soon", "10m"], ["fuzz", "--time", "10m"]),
    ("fuzz", "123576s", ["reader", "1h", "all"], ["fuzz", "--time", "1h", "--cores", "all", "--checks", "none", "--new", "--compiler", "gcc16", "reader"]),
    ("fuzz", "77s", [], ["fuzz"]),
    ("fuzz", "22s", ["10m", ""], ["fuzz"]),
    ("build", "oos", ["make", ""], ["build"]),
    ("fuzz", "4s", ["/no/such/folder"], ["fuzz"]),
    ("replay", "1s", ["fuzz 3"], ["replay", "fuzz", "3"]),
    ("scan", "s", [], ["scan"]),
])
def test_what_a_person_chooses_is_what_spt_run_gets(project, monkeypatch, kind, keys, typed, line):
    """The line is read by the parser of `spt run` itself."""
    started = []
    monkeypatch.setattr(project_menu, "start", lambda _, kind, words: started.append(words))
    Keys(monkeypatch, keys, typed)
    project_menu.page(project, kind)
    assert sorted(started[0]) == sorted(line)
    words = started[0][1:]
    run.parser(kind, words).parse_args(words[:words.index("--")] if "--" in words else words)


def test_a_project_that_nobody_can_guess_is_asked_for_its_command(project, monkeypatch):
    (project / "CMakeLists.txt").unlink()
    started = []
    monkeypatch.setattr(project_menu, "start", lambda _, kind, words: started.append(words))
    Keys(monkeypatch, "ss", ["", "scons"])
    project_menu.page(project, "build")
    assert started == [["build", "--", "scons"]]


def test_a_run_is_done_again_with_one_change(project, monkeypatch):
    one, started = made(project, "fuzz", {"checks": "none", "cores": "2", "program": "reader"}), []
    monkeypatch.setattr(project_menu, "start", lambda _, kind, words: started.append(words))
    keys = Keys(monkeypatch, "4s")
    project_menu.page(project, "fuzz", of=one)
    shown = {row[1]: row[2] for row in keys.pages[0]}
    assert "Program" not in shown and (shown["Extra checks"], shown["Processor cores"]) == ("none", "2")
    assert started == [["again", "fuzz", "1", "--checks", "address"]]


def test_after_a_run_it_offers_what_fits(project, monkeypatch):
    offered = lambda keys: [row[0] for row in keys.pages[-1]]   # noqa: E731
    monkeypatch.setitem(run.RESULTS, "fuzz", lambda _: ({"bugs": [{"what": "x", "file": "a.c", "line": 1}]}, "1 bug"))
    for one, expected in ((made(project, "build"), "aob"), (made(project, "build"), "aocb"), (made(project, "fuzz", {"checks": "address", "program": "reader"}), "rtgaob"), (made(project, "scan"), "ab")):
        keys = Keys(monkeypatch, "b")
        project_menu.after(project, one)
        assert "".join(offered(keys)) == expected
    # An endless loop can be replayed and gets a ticket like a crash.
    for hangs, expected in ((2, "rtgaob"), (0, "gaob")):
        monkeypatch.setitem(run.RESULTS, "fuzz", lambda _, hangs=hangs: ({"bugs": [], "hangs": hangs}, "no bug found"))
        keys = Keys(monkeypatch, "b")
        project_menu.after(project, records.find(["fuzz"], project))
        assert "".join(offered(keys)) == expected


def test_the_programs_say_what_an_export_would_do(project, tmp_path, monkeypatch):
    names = ("none", "stopped", "gaps", "whole")
    for name in (*names, "gone"):
        (project / name).write_text(name)
    exports = {"none": None, "stopped": {}, "gaps": {"timeouts": ["a"], "errors": [], "decompile_errors": []}, "whole": {"timeouts": [], "errors": [], "decompile_errors": []}}

    def exports_of(program, digest):
        folder = tmp_path / "exports" / program.name
        if not digest:   # Is there one of this name at all?
            return tmp_path, []
        assert digest == records.checksum(program)
        if exports[program.name] is None:
            return folder, []
        folder.mkdir(parents=True)
        if exports[program.name]:
            (folder / "manifest.json").write_text(json.dumps(exports[program.name]))
        return folder, [folder]
    monkeypatch.setattr(jobs, "exports_of", exports_of)
    made(project, "build", made=[{"path": name, "sha256": "x", "build_id": None} for name in (*names, "gone")])
    (project / "gone").unlink()
    keys = Keys(monkeypatch, [])
    project_menu.programs(project, "export")
    assert [row[1:] for row in keys.pages[0][:-1]] == [("none", "no export yet"), ("stopped", "its export was stopped, and goes on"), ("gaps", "exported, but 1 item missing. SPT tries those again"), ("whole", "exported already")]


def test_an_earlier_command_can_be_given_up(project, monkeypatch):
    made(project, "build", {"command": "make old"})
    started = []
    monkeypatch.setattr(project_menu, "start", lambda _, kind, words: started.append(words))
    keys = Keys(monkeypatch, "os", [""])
    project_menu.page(project, "build")
    assert [page[-1][2] for page in keys.pages] == ["make old", "as its files say"] and started == [["build", "--"]]
    first = made(project, "build")
    keys = Keys(monkeypatch, [])
    project_menu.page(project, "build", of=first)
    assert keys.pages[0][-1][2] == "as its files say"   # What that run did, and not the newest one with a command.


def test_a_run_of_a_folder_in_the_project_stays_with_that_folder(project, monkeypatch):
    inside = project / "web"
    inside.mkdir()
    made(project, "build")
    one, started = made(inside, "build"), []
    monkeypatch.setattr(project_menu, "start", lambda where, kind, words: started.append((where, words)))
    keys = Keys(monkeypatch, "1a")
    project_menu.past(project)
    assert sorted("in web: " in row[2] for row in keys.pages[0]) == [False, True]
    started.clear()
    Keys(monkeypatch, "a")
    project_menu.after(project, one)
    assert started == [(inside, ["again", "build", "1"])] and "c" not in [row[0] for row in keys.pages[-1]]


def test_going_on_takes_the_choices_of_the_campaign(project, monkeypatch):
    choices = {"program": "bin/reader", "compiler": "gcc16", "checks": "none"}
    old, new, started = made(project, "fuzz", choices), made(project, "fuzz", choices), []
    monkeypatch.setattr(project_menu, "start", lambda _, kind, words: started.append(words))
    Keys(monkeypatch, "gs")
    project_menu.after(project, new)
    assert sorted(started[0]) == sorted(["fuzz", "--compiler", "gcc16", "--checks", "none", "bin/reader"])
    # `spt run fuzz` takes the newest campaign of a program, so an older one can't go on.
    keys = Keys(monkeypatch, "b")
    project_menu.after(project, old)
    assert "g" not in [row[0] for row in keys.pages[0]]


def test_going_back_from_a_page_leads_to_the_run(project, monkeypatch):
    keys = Keys(monkeypatch, ["o", None, "b"])
    project_menu.after(project, made(project, "build"))
    assert len(keys.pages) == 3


def test_a_live_page_has_a_line_of_its_own(project, monkeypatch):
    (project / "index.html").write_text("")
    started = []
    monkeypatch.setattr(project_menu, "start", lambda *words: started.append(words))
    line = next(row for row in project_menu.items(ALL) if row[0] == project_menu.LIVE)
    line[2]()
    assert started == [(project, "web", ["web", "--live"])]
    one = records.begin("web", project, options={"live": True}, images=[], source={"commit": None, "files": None, "unknown": "x", "edits": [], "edits_total": 0, "left_out": [], "ignored": None, "ignored_total": 0, "ignored_rest": None})
    keys, ends = Keys(monkeypatch, "eb"), []
    monkeypatch.setattr(project_menu, "alone", lambda words: ends.append(words[4:]) or one.end("finished", 0))
    next(row for row in project_menu.items(ALL) if row[0] == project_menu.LIVE)[2]()
    assert ends == [["stop", "web", "1", "--project", str(project)]] and [row[0] for row in keys.pages[0]] == ["e", "b"] and "e" not in [row[0] for row in keys.pages[1]]
    assert project_menu.LIVE not in [row[1] for row in keys.pages[1]] and len([row for row in keys.pages[1] if row[0] == "o"]) == 0


def test_a_web_app_in_a_part_of_a_repository_is_offered_there(project, monkeypatch):
    app = project / "web/src"
    app.mkdir(parents=True)
    (project / ".git").mkdir()
    (project / "web/index.html").write_text("")
    assert project_menu.JOBS["web"][0] not in titles(project_menu.items(ALL))
    os.chdir(app)
    rows = project_menu.items(ALL)
    assert titles(rows)[:3] == ["weather", project_menu.JOBS["build"][0], project_menu.JOBS["web"][0]] and rows[2][1] == "in web"
    opened = []
    monkeypatch.setattr(project_menu, "page", lambda *given: opened.append(given))
    rows[2][2]()
    assert opened == [(project / "web", "web")]


def test_what_nobody_may_read_hides_nothing_else(project, tmp_path, monkeypatch):
    """Python's own exists(), is_dir() and is_file() raise for these."""
    closed = tmp_path / "closed"
    (closed / "other").mkdir(parents=True)
    (closed / "bin").write_text("")
    made(closed / "other", "build")
    made(project, "build", made=[{"path": str(closed / "bin"), "sha256": "x", "build_id": None}])
    readable = tmp_path / "plain"
    readable.mkdir()
    made(readable, "build")
    if os.geteuid() == 0:
        pytest.skip("root may read all")
    closed.chmod(0)
    try:
        keys = Keys(monkeypatch, [])
        project_menu.choose_project()
        assert [row[1] for row in keys.pages[0][:-1]] == ["plain"]
        project_menu.programs(project, "export")
        os.chdir(readable)
        monkeypatch.setattr(project_menu.records, "checkout", lambda folder: (closed / ".git").stat())
        assert project_menu.here() is None
    finally:
        closed.chmod(0o755)


def test_a_folder_that_somebody_chooses_is_a_project(project, tmp_path, monkeypatch):
    plain = tmp_path / "plain"
    plain.mkdir()
    Keys(monkeypatch, "o", [str(plain)])
    project_menu.choose_project()
    assert titles(project_menu.items(ALL))[:2] == ["plain", project_menu.JOBS["build"][0]]


def test_only_programs_with_an_export_of_their_name_are_read(project, tmp_path, monkeypatch):
    monkeypatch.setattr(jobs, "exports_of", lambda program, digest: (tmp_path / "exports" / program.name, []))
    monkeypatch.setattr(records, "checksum", lambda path: pytest.fail("read"))
    names = [f"p{number}" for number in range(40)]
    for name in names:
        (project / name).write_text(name)
    made(project, "build", made=[{"path": name, "sha256": "x", "build_id": None} for name in names])
    said = []
    monkeypatch.setattr(project_menu, "say", lambda text, *_: said.append(text))
    Keys(monkeypatch, [])
    project_menu.programs(project, "export")
    assert f"first {len(project_menu.KEYS)} of 40" in said[0]


def test_a_program_without_its_source_is_in_the_list(project, monkeypatch):
    """A newcomer had such a program in bin/, and the menu only said to type a path."""
    monkeypatch.setattr(jobs, "exports_of", lambda program, digest: (project / "none", []))
    head = b"\x7fELF\x02\x01" + bytes(10) + b"\x03\x00" + bytes(100)
    for name, data, mode in [("bin/crate", head, 0o755), ("bin/libpart.so.1", head, 0o644), ("bin/one.o", head.replace(b"\x03", b"\x01"), 0o755), ("bin/run.sh", b"#!/bin/sh\n" * 20, 0o755),
                             ("bin/short", head[:10], 0o755), ("node_modules/x/tool", head, 0o755), ("mine", head, 0o755)]:
        (project / name).parent.mkdir(parents=True, exist_ok=True)
        (project / name).write_bytes(data)
        (project / name).chmod(mode)
        os.utime(project / name, (1000 + len(name), 1000 + len(name)))
    (project / "bin/again").symlink_to("crate")
    os.mkfifo(project / "bin/pipe", 0o755)
    made(project, "build", made=[{"path": "mine", "sha256": "x", "build_id": None}])
    keys = Keys(monkeypatch, [])
    project_menu.programs(project, "export")
    assert [row[1] for row in keys.pages[0]] == ["mine", "bin/libpart.so.1", "bin/crate", "Type the path of another one"]


def test_the_list_of_programs_says_what_it_lacks(project, monkeypatch):
    said = []
    monkeypatch.setattr(project_menu, "say", lambda text, *_: said.append(text))
    Keys(monkeypatch, [])
    project_menu.programs(project, "export")
    assert said == ["WHICH PROGRAM? SPT found none in this project"]
    Keys(monkeypatch, "o", ["."])
    project_menu.programs(project, "export")
    assert said[-1] == f"{project} is no file"
    monkeypatch.setattr(project_menu, "lying", lambda project, known, real=project_menu.lying: real(project, known, seconds=-1))
    Keys(monkeypatch, [])
    project_menu.programs(project, "export")
    assert "did not look into all folders" in said[-1]


def test_an_export_keeps_its_program_and_back_leads_to_the_list(project, monkeypatch):
    (project / "reader").write_text("x")
    made(project, "build", made=[{"path": "reader", "sha256": "x", "build_id": None}])
    monkeypatch.setattr(jobs, "exports_of", lambda program, digest: (project / "none", []))
    started = []
    monkeypatch.setattr(project_menu, "start", lambda _, kind, words: started.append(words))
    keys = Keys(monkeypatch, ["1", None, "1", "s"])
    project_menu.programs(project, "export")
    assert "Program" not in [row[1] for row in keys.pages[1]] and keys.pages[2] == keys.pages[0]
    assert started == [["export", str(project / "reader")]]


@pytest.mark.parametrize("columns", [200, 80, 50])
def test_a_narrow_window_cuts_nothing_of_a_run(project, monkeypatch, columns):
    """The second of two bugs was not in the menu: the second screen of a terminal does not wrap a long line."""
    program, bugs = f"build-spt/{'x' * 90}/weather", "2 bugs: out-of-bounds in report.c:40, out-of-bounds in report.c:15"
    about = {**run.described(made(project, "fuzz", {"program": program})), "result": {"text": bugs}}
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setattr(run.ui, "size", lambda *_: os.terminal_size((columns, 40)))

    def shown(screen):
        with contextlib.redirect_stdout(screen):
            run.page(about)
        return re.sub(r"\x1b\[[\d;]*m", "", screen.getvalue())
    menu_shows = shown(run.ui.Page())
    assert max(map(len, menu_shows.splitlines())) < columns
    assert all("".join(text.split()) in "".join(menu_shows.split()) for text in (bugs, program, about["record"]["results"]))
    first = type("Terminal", (io.StringIO,), {"isatty": lambda self: True})()
    assert program in shown(first) and about["record"]["results"] in first.getvalue()   # To copy.
    assert any(line.endswith(bugs) for line in shown(io.StringIO()).splitlines())   # A program reads whole lines.


def test_a_window_of_80_columns_shows_all_words_of_the_menu(project, monkeypatch):
    """A new terminal has 80 columns. Half of the notes were cut there, and the results with them."""
    ui, choose = project_menu.ui, project_menu.ui.choose
    (project / "index.html").write_text("")
    made(project, "fuzz", {"program": "build-spt/fuzz/weather"})
    campaign = made(project, "fuzz", {"program": "build-spt/fuzz/weather"})
    made(project, "build")
    monkeypatch.setattr(run, "described", lambda one, described=run.described: {**described(one), "result": {"text": "2 programs made, 6 tests passed", "counts": {"bugs": [1]}}})
    monkeypatch.setattr(menu.first_run, "docker_problem", lambda: None)
    monkeypatch.setattr(menu.first_run, "image_id", lambda name: "sha256:1")
    lists = []
    for allowed in (None, {"folder": "x"}):
        monkeypatch.setattr(menu.run_guard, "allowed", lambda allowed=allowed: allowed)
        lists.append([item if isinstance(item, str) else ("1", *item[:2]) for item in menu.home_items()])
    keys = Keys(monkeypatch, "")
    for kind in project_menu.JOBS:
        project_menu.page(project, kind)
    project_menu.after(project, campaign)
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setattr(ui, "size", lambda *_: os.terminal_size((80, 40)))
    monkeypatch.setattr(ui, "keys", contextlib.nullcontext)
    monkeypatch.setattr(ui, "other_screen", contextlib.nullcontext)
    monkeypatch.setattr(ui, "key", lambda: "q")
    monkeypatch.setattr(ui.select, "select", lambda *_: [True])
    monkeypatch.setattr(sys, "stdin", type("Keyboard", (), {"isatty": lambda self: True})())
    for rows in [*lists, *keys.pages]:
        with contextlib.redirect_stdout(ui.Page()) as screen:
            choose(rows)
        assert all(word in screen.getvalue() for row in rows if not isinstance(row, str) for word in row[1:]), screen.getvalue()


@pytest.mark.parametrize("number_is_used_again", [False, True])
def test_only_the_run_that_was_started_is_shown(project, monkeypatch, number_is_used_again):
    old, shown = made(project, "build"), []
    monkeypatch.setattr(project_menu, "after", lambda _, one, new: shown.append(one.name))
    monkeypatch.setattr(project_menu, "ask", lambda _: "")

    def alone(_):
        if not number_is_used_again:
            made(project, "build")
        return 2, old.data["process"]["pid"]
    monkeypatch.setattr(project_menu, "alone", alone)
    project_menu.start(project, "build", ["build"])
    assert shown == ([] if number_is_used_again else ["build 2"])


def test_the_menu_goes_on_where_a_job_put_spts_folder(project, monkeypatch):
    """A job can ask for another place. The menu looked for its servers and settings in the old one, and had no line that led out."""
    folder = [project.parent / "old"]
    monkeypatch.setattr(project_menu.first_run, "FOLDER", folder[0])
    monkeypatch.setattr(project_menu.first_run.spt_folder, "current", lambda: folder[0])
    monkeypatch.setattr(project_menu, "ask", lambda _: "")
    monkeypatch.setattr(project_menu, "alone", lambda _: folder.__setitem__(0, project.parent / "new") or (2, 0))
    project_menu.start(project, "build", ["build"])
    assert project_menu.first_run.FOLDER == project.parent / "new"


def test_the_end_of_the_menu_ends_a_question(monkeypatch):
    def gone(_):
        raise project_menu.Leave
    monkeypatch.setattr("builtins.input", gone)
    with pytest.raises(project_menu.Leave):
        project_menu.ask("Which? ")


def test_a_stop_goes_to_the_job_and_not_to_the_menu():
    """Ctrl+C reaches both. The end of the menu ends the job first."""
    script = f"""
import os, signal, sys, threading
sys.path.insert(0, {str(project_menu.ROOT)!r})
from scripts import project_menu
child = "import signal, sys, time\\ntry: print('ready', flush=True); time.sleep(20)\\nexcept KeyboardInterrupt: print('saved', flush=True); sys.exit(7)"
ends = "import signal, sys, time\\nsignal.signal(signal.SIGTERM, lambda *_: (print('ended', flush=True), sys.exit(8)))\\nprint('ready', flush=True); time.sleep(20)"
threading.Timer(1, lambda: os.killpg(0, signal.SIGINT)).start()
print("menu goes on after", project_menu.alone([sys.executable, "-c", child])[0], flush=True)
threading.Timer(1, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
project_menu.alone([sys.executable, "-c", ends])
print("never", flush=True)
"""
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30, start_new_session=True)
    assert done.stdout.split("\n") == ["ready", "saved", "menu goes on after 7", "ready", "ended", ""] and done.returncode == -signal.SIGTERM
