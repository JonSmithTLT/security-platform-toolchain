"""What `spt allow-agents` writes into the settings of Claude Code and Codex, and that taking it back leaves them as they were."""

import importlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import answers
import pytest

from scripts import allow_agents as allow

guard = allow.run_guard
MODULES = allow, importlib.import_module("allow_agents")   # first_run.py imports it by this name.
PERSON = allow.person
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def home(tmp_path, monkeypatch, capsys):
    """A home folder with both clients and a folder of projects."""
    for name in ("code/app", ".claude", ".codex", "bin"):
        (tmp_path / name).mkdir(parents=True)
    for name, value in {"HOME": str(tmp_path), "PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin"}.items():
        monkeypatch.setenv(name, value)
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "DOCKER_HOST"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(guard, "home", lambda: tmp_path)
    for module in MODULES:
        monkeypatch.setattr(module, "person", lambda: True)
    monkeypatch.setattr(allow.first_run, "servers_home", lambda: tmp_path / ".config/spt-mcp")
    monkeypatch.setattr(allow.first_run, "server_settings", dict)
    return tmp_path


class Terminal(io.StringIO):
    def isatty(self):
        return True


def say_yes(home, folder="code"):
    return allow.on(str(home / folder), ask=lambda question: "y")


BEFORE = [None, '{}', '{"model": "x"}\n', '{\n    "permissions": {\n        "allow": ["Bash(ls *)"],\n        "deny": []\n    },\n    "sandbox": {"enabled": true}\n}',
          '{"permissions": {"allow": ["Bash(spt run *)"]}}', '{\n\t"note": "Grüße",\n\t"sandbox": {"excludedCommands": ["docker *"]}\n}\n']


@pytest.mark.parametrize("before", BEFORE)
def test_the_settings_are_to_the_letter_what_they_were_after_it_is_taken_back(home, before):
    file = home / ".claude/settings.json"
    if before is not None:
        file.write_text(before)
        file.chmod(0o640)
    assert say_yes(home)
    found = json.loads(file.read_text())
    assert "Bash(spt run *)" in found["permissions"]["allow"] and "spt run *" in found["sandbox"]["excludedCommands"]
    assert before is None or file.stat().st_mode & 0o777 == 0o640 and all(found[name] for name in json.loads(before))
    assert "prefix_rule" in (home / ".codex/rules/spt.rules").read_text()
    say_yes(home)   # Twice does not count as what was there before.
    assert allow.off() and not guard.note().exists()
    # A line of the person's own goes too: nothing would look at what an agent starts with it.
    assert (file.read_text() if file.exists() else None) == ("{}" if before and "spt run" in before else before)
    assert not (home / ".codex/rules").exists()


def test_what_somebody_changed_in_between_stays(home):
    file = home / ".claude/settings.json"
    file.write_text('{"permissions": {"allow": ["Bash(ls *)"]}}')
    say_yes(home)
    now = json.loads(file.read_text())
    now["permissions"]["allow"].append("Bash(make *)")
    now["model"] = "y"
    file.write_text(json.dumps(now))
    allow.off()
    assert json.loads(file.read_text()) == {"permissions": {"allow": ["Bash(ls *)", "Bash(make *)"]}, "model": "y"}


@pytest.mark.parametrize("before", ['{"model": "x"}\n', None])
def test_a_second_yes_after_a_change_does_not_take_the_line_for_what_was_there(home, before):
    """It took the settings with the line for those of before. So --off left the line, and took the guard away."""
    file = home / ".claude/settings.json"
    if before:
        file.write_text(before)
    say_yes(home)
    now = json.loads(file.read_text())
    now["model"] = "y"
    file.write_text(json.dumps(now, indent=2) + "\n")
    say_yes(home)
    allow.off()
    assert json.loads(file.read_text()) == {"model": "y"} and not guard.note().exists()


def test_the_line_goes_from_the_file_that_a_client_no_longer_reads(home, monkeypatch, capsys):
    say_yes(home)
    (home / "other").mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / "other"))
    assert not allow.on(str(home / "code"), ask=lambda question: "") and "spt run" in (home / ".claude/settings.json").read_text()
    say_yes(home)
    assert f"reads another file now: {home / '.claude/settings.json'}" in capsys.readouterr().out
    assert not (home / ".claude/settings.json").exists() and "spt run" in (home / "other/settings.json").read_text()
    allow.off()
    assert not (home / "other/settings.json").exists()


@pytest.mark.parametrize("note", ["{", None])
def test_the_line_goes_also_if_the_note_was_lost_in_between(home, note):
    """SPT itself says to start it again after that. The file with the line then counted as the one of before."""
    (home / ".claude/settings.json").write_text('{"model": "x"}\n')
    say_yes(home)
    guard.note().write_text(note) if note else guard.note().unlink()
    say_yes(home)
    allow.off()
    assert json.loads((home / ".claude/settings.json").read_text()) == {"model": "x"} and not guard.note().exists() and not (home / ".codex/rules").exists()


def test_a_pack_in_the_folder_of_the_projects_is_named(home, monkeypatch, capsys):
    monkeypatch.setattr(allow.first_run, "recall", lambda: {"pack": str(home / "code/pack")})
    say_yes(home)
    assert "never loads an image from it" in " ".join(capsys.readouterr().out.split())


def test_no_changes_nothing(home):
    assert not allow.on(str(home / "code"), ask=lambda question: "")
    assert not guard.note().exists() and not (home / ".claude/settings.json").exists() and not (home / ".codex/rules").exists()


def test_settings_in_another_form_stay_and_the_lines_are_named(home):
    (home / ".claude/settings.json").write_text('{"permissions": ["x"]}')
    with pytest.raises(allow.Problem, match=r"Bash\(spt run \*\)"):
        say_yes(home)
    assert not guard.note().exists() and not (home / ".codex/rules").exists()


def test_rules_of_somebody_else_are_not_replaced(home):
    (home / ".codex/rules").mkdir()
    (home / ".codex/rules/spt.rules").write_text("# mine\n")
    with pytest.raises(allow.Problem, match="not from SPT"):
        say_yes(home)
    assert (home / ".codex/rules/spt.rules").read_text() == "# mine\n" and not guard.note().exists()


@pytest.mark.parametrize("folder", [".", "..", "/", "code/none"])
def test_the_folder_is_one_of_projects(home, folder):
    with pytest.raises(allow.Problem):
        say_yes(home, folder)
    assert not guard.note().exists()


def test_a_note_that_is_damaged_allows_nothing_and_can_be_taken_back(home):
    say_yes(home)
    guard.note().write_text("{")
    assert guard.allowed()["folder"] is None and not allow.state()["allowed"]
    assert allow.off()
    assert not (home / ".claude/settings.json").exists() and not (home / ".codex/rules").exists()


def test_it_is_taken_back_also_without_a_note(home):
    """It said that nothing was allowed, and the clients went on without a question and without the guard."""
    (home / ".claude/settings.json").write_text('{"model": "x"}\n')
    assert not allow.off() and (home / ".claude/settings.json").read_text() == '{"model": "x"}\n'
    say_yes(home)
    guard.note().unlink()
    assert set(allow.state()["clients"]) == {"claude", "codex"} and not allow.state()["allowed"]
    assert allow.off() and allow.state()["clients"] == {}
    assert json.loads((home / ".claude/settings.json").read_text()) == {"model": "x"} and not (home / ".codex/rules").exists()


def test_it_keeps_the_docker_that_the_person_uses_and_closes_its_note(home, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "unix:///run/user/1/docker.sock")
    say_yes(home)
    assert guard.allowed()["docker"]["DOCKER_HOST"] == "unix:///run/user/1/docker.sock"
    assert guard.note().stat().st_mode & 0o777 == 0o600   # Settings can hold a token.


def test_only_a_person_in_a_terminal_can_allow_it(tmp_path):
    env = {"HOME": str(tmp_path), "PATH": os.environ["PATH"]}
    line = [sys.executable, "-I", "-B", str(ROOT / "scripts/spt"), "allow-agents"]
    done = subprocess.run([*line, "--folder", "/tmp"], env=env, capture_output=True, text=True, input="y\n")
    assert done.returncode == 1 and "Only a person" in done.stderr
    done = subprocess.run([*line, "--json"], env=env, capture_output=True, text=True)
    assert answers.check(json.loads(done.stdout))["data"]["clients"] == {}


@pytest.mark.parametrize("sign", ["CLAUDECODE", "codex"])
def test_an_agent_with_a_terminal_gives_itself_nothing(home, monkeypatch, sign):
    """The setup and the menu ask in a terminal, and an agent can have one. It could say yes there."""
    above = []
    monkeypatch.setattr(guard, "above", lambda process: above)
    monkeypatch.setattr(allow.first_run, "SAVED", home / "saved.json")
    monkeypatch.setattr(allow.first_run, "ask", lambda question: pytest.fail("it asked"))
    for name in guard.MARKS:
        monkeypatch.delenv(name, raising=False)
    with monkeypatch.context() as meanwhile:
        for module in MODULES:
            meanwhile.setattr(module, "person", PERSON)
        meanwhile.setattr(sys, "stdout", io.StringIO())
        for name in ("stdin", "stderr", "stdout"):
            assert not PERSON()   # Nobody would see the question.
            meanwhile.setattr(sys, name, Terminal())
        assert PERSON()
        meanwhile.setenv(sign, "1") if sign in guard.MARKS else above.append(sign)
        allow.first_run.let_agents({"build": True})
        with pytest.raises(allow.Problem, match="Only a person"):
            allow.on(str(home / "code"), ask=lambda question: "y")
    assert not guard.note().exists()


def test_it_asks_again_after_a_folder_that_is_not_there(home, monkeypatch, capsys):
    typed = iter([str(home / "nowhere"), str(home), str(home / "code"), "y"])
    monkeypatch.setattr(allow.first_run, "ask", lambda question: next(typed))
    assert allow.on(ask=allow.first_run.ask) and guard.allowed()["folder"] == str(home / "code")
    said = capsys.readouterr().out
    assert f"There is no folder {home / 'nowhere'}." in said and "your own settings and keys" in said


@pytest.mark.parametrize("answers", [["n"], ["q"], ["y", "q"]])
def test_the_setup_ends_well_without_it_and_asks_only_once(home, monkeypatch, answers):
    """Everything that a person wanted is done before this question."""
    setup, typed = allow.first_run, iter(answers)

    def ask(question):
        if (word := next(typed)) == "q":
            raise setup.Stopped
        return word
    monkeypatch.setattr(setup, "ask", ask)
    monkeypatch.setattr(setup, "SAVED", home / "saved.json")
    setup.let_agents({"build": True})
    assert not guard.note().exists() and setup.recall().get("agents") is (False if answers == ["n"] else None)
    if answers == ["n"]:
        setup.let_agents({"build": True})   # The next setup asks nothing, or next() would stop here.


def test_the_setup_is_one_module_for_all_that_it_uses():
    """It starts as a program. With a second copy of it, nobody caught what that one raised."""
    text = (Path(allow.__file__).parent / "first_run.py").read_text(encoding="utf-8")
    assert text.index('sys.modules["first_run"] = sys.modules[__name__]') < text.index("sys.exit(main())")
