"""The jobs of a project in the menu, without Docker. tests/containers/qualify_runs.py presses its keys for real."""

import json
import os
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
    monkeypatch.setattr(project_menu.Path, "home", lambda: tmp_path / "home")
    monkeypatch.setattr(records, "state", lambda one, alive=...: (one.data["ended"] or {"how": "running"})["how"])
    return folder


def made(project, kind, options=None, ended="finished", **facts):
    one = records.begin(kind, project, options={"compiler": "gcc", **(options or {})}, images=[], source={"commit": None, "files": None, "unknown": "x", "edits": [], "edits_total": 0, "left_out": []}, **facts)
    one.end(ended, 0)
    return one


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
    for kind, (_, options) in run.OPTIONS.items():
        for name, (_, how, default) in options.items():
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
    assert titles(project_menu.items(here)) == ["weather", *(project_menu.JOBS[kind][0] for kind in offered), "Another project"]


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
    for one, expected in ((made(project, "build"), "aob"), (made(project, "build"), "aocb"), (made(project, "fuzz", {"checks": "address"}), "rgaob"), (made(project, "scan"), "ab")):
        keys = Keys(monkeypatch, "b")
        project_menu.after(project, one)
        assert "".join(offered(keys)) == expected
    monkeypatch.setitem(run.RESULTS, "fuzz", lambda _: ({"bugs": []}, "no bug found"))
    keys = Keys(monkeypatch, "b")
    project_menu.after(project, records.find(["fuzz"], project))
    assert "".join(offered(keys)) == "gaob"


def test_the_programs_say_what_an_export_would_do(project, tmp_path, monkeypatch):
    names = ("none", "stopped", "gaps", "whole")
    for name in (*names, "gone"):
        (project / name).write_text(name)
    exports = {"none": None, "stopped": {}, "gaps": {"timeouts": ["a"], "errors": [], "decompile_errors": []}, "whole": {"timeouts": [], "errors": [], "decompile_errors": []}}

    def exports_of(program, digest):
        assert digest == records.checksum(program)
        folder = tmp_path / "exports" / program.name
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


def test_a_stop_goes_to_the_job_and_not_to_the_menu():
    """Ctrl+C reaches both. The end of the menu ends the job first."""
    script = f"""
import os, signal, sys, threading
sys.path.insert(0, {str(project_menu.ROOT)!r})
from scripts import project_menu
child = "import signal, sys, time\\ntry: print('ready', flush=True); time.sleep(20)\\nexcept KeyboardInterrupt: print('saved', flush=True); sys.exit(7)"
ends = "import signal, sys, time\\nsignal.signal(signal.SIGTERM, lambda *_: (print('ended', flush=True), sys.exit(8)))\\nprint('ready', flush=True); time.sleep(20)"
threading.Timer(1, lambda: os.killpg(0, signal.SIGINT)).start()
print("menu goes on after", project_menu.alone([sys.executable, "-c", child]), flush=True)
threading.Timer(1, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
project_menu.alone([sys.executable, "-c", ends])
print("never", flush=True)
"""
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30, start_new_session=True)
    assert done.stdout.split("\n") == ["ready", "saved", "menu goes on after 7", "ready", "ended", ""] and done.returncode == -signal.SIGTERM
