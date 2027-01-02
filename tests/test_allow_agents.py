"""What `spt allow-agents` writes for Claude Code and Codex, and that taking it back leaves everything as it was."""

import contextlib
import importlib
import io
import json
import os
import select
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
    """The setup and the menu ask in a terminal too, and an agent can have one."""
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


# The note that agents read

TEXTS = [None, b"", b"\n", b"My rules", b"My rules\n", b"# Mine\n\n- one\n\n\n", b"Gr\xfc\xdfe\r\nzwei\r\n", b"one\rtwo\r", "\ufeffGrüße\n".encode()]


@pytest.mark.parametrize("before", TEXTS)
def test_the_rules_of_a_person_are_to_the_letter_what_they_were_after_the_note_is_taken_back(home, before):
    mine, own = home / ".codex/AGENTS.md", home / ".claude/rules/spt.md"
    if before is not None:
        mine.write_bytes(before)
        mine.chmod(0o640)
    say_yes(home)
    say_yes(home)   # It is not there twice.
    assert mine.read_bytes() == (before + b"\n" if before is not None else b"") + allow.LINES.encode() and own.read_text() == allow.LINES
    assert before is None or mine.stat().st_mode & 0o777 == 0o640
    assert allow.state()["notes"] == {"claude": str(own), "codex": str(mine)}
    allow.off()
    assert (mine.read_bytes() if mine.exists() else None) == before and not own.parent.exists() and allow.state()["notes"] == {}


@pytest.mark.parametrize("before, after, left", [
    ("Mine\n\n{}", "More of mine\n", "Mine\nMore of mine\n"),
    ("Mine, without an end\n{}", "More of mine\n", "Mine, without an end\nMore of mine\n"),
    ("{}", "More of mine\n", "More of mine\n"),
    ("\n{}", "", "")])
def test_what_somebody_wrote_around_the_note_stays(before, after, left):
    assert allow.without_note(before.format(allow.LINES) + after) == left


@pytest.mark.parametrize("lines, left", [
    (allow.LINES.replace("npm, node or cmake", "npm\nor what you like"), ""),
    (allow.LINES.replace("\n", "\r\n"), ""),                                            # An editor changed the ends of all lines.
    (allow.LINES.replace(f"{allow.END}\n", ""), ""),
    (allow.LINES.replace(f"{allow.NOTE}\n{allow.END}\n", "My own\n"), "My own\n"),       # Nobody knows where it ended, so what is not from SPT stays.
    (f"{allow.START}\nMy own\n\n{allow.LINES}", "My own\n"),
    (f"{allow.LINES}\n{allow.LINES}", "")])
def test_a_note_that_somebody_changed_goes_too_and_nothing_else(lines, left):
    assert allow.without_note(f"Mine\n\n{lines}") == f"Mine\n{left}"


def test_the_note_goes_whole_after_an_editor_changed_the_ends_of_all_lines():
    assert allow.without_note(f"Mine\n\n{allow.LINES}".replace("\n", "\r\n")) == "Mine\r\n"


def test_codex_gets_the_note_in_the_one_file_that_it_reads(home, capsys):
    """Of its two files, it reads the first that has a text, and not the other one."""
    other, usual = home / ".codex/AGENTS.override.md", home / ".codex/AGENTS.md"
    other.write_text(" \n")
    usual.write_text("Mine\n")
    say_yes(home)
    assert allow.NOTE in usual.read_text() and other.read_text() == " \n"
    other.write_text("For now\n")
    assert "codex" not in allow.state()["notes"]
    capsys.readouterr()
    say_yes(home)
    assert f"nobody reads this file then: {usual}" in capsys.readouterr().out
    assert usual.read_text() == "Mine\n" and allow.NOTE in other.read_text() and allow.state()["notes"]["codex"] == str(other)
    allow.off()
    assert other.read_text() == "For now\n"


def test_a_file_that_somebody_removes_while_the_question_waits_stops_nothing(home):
    say_yes(home)
    (home / ".codex/AGENTS.override.md").write_text("For now\n")   # So the note goes out of the other one.
    assert allow.on(str(home / "code"), ask=lambda question: (home / ".codex/AGENTS.md").unlink() or "y")
    assert allow.NOTE in (home / ".codex/AGENTS.override.md").read_text() and not (home / ".codex/AGENTS.md").exists()


@pytest.mark.parametrize("was, left", [("For now\n", None), ("For now\n", ""), (None, "For now\n")])
@pytest.mark.parametrize("alone", [False, True])
def test_the_note_goes_to_what_codex_reads_after_the_question(home, was, left, alone):
    """Somebody can remove, empty or make the second file meanwhile. With only the note in it, Codex would read that, and not what the person wrote in the other one."""
    other, usual = home / ".codex/AGENTS.override.md", home / ".codex/AGENTS.md"
    usual.write_text("Mine\n")

    def change(text):
        other.unlink(missing_ok=True) if text is None else other.write_text(text)
        return "y"
    change(was)
    say_yes(home)
    if alone:
        allow.take_note_out()
        allow.offer_note(ask=lambda question: change(left))
    else:
        allow.on(str(home / "code"), ask=lambda question: change(left))
    reads, rest = (other, usual) if left else (usual, other)
    assert reads.read_text() == allow.with_note(left or "Mine\n") and (rest.read_text() if rest.exists() else None) == ("Mine\n" if left else left)
    assert guard.allowed()["clients"]["codex"]["note"] == allow.state()["notes"]["codex"] == str(reads)


def test_a_file_with_nothing_but_the_note_counts_as_empty(home):
    """The person took their own lines out of it, and left those of SPT."""
    other, usual = home / ".codex/AGENTS.override.md", home / ".codex/AGENTS.md"
    other.write_text("For now\n")
    usual.write_text("Mine\n")
    say_yes(home)
    other.write_text(other.read_text().replace("For now\n", ""))
    assert allow.state()["notes"]["codex"] == str(other)
    say_yes(home)
    assert usual.read_text() == allow.with_note("Mine\n") and not other.read_text()


def test_the_question_for_the_note_alone_also_takes_it_out_of_a_file_with_nothing_else(home):
    allowed_before_there_was_a_note(home)
    other, usual = home / ".codex/AGENTS.override.md", home / ".codex/AGENTS.md"
    other.write_text(allow.LINES)
    usual.write_text("Mine\n")
    allow.offer_note(ask=lambda question: "y")
    assert usual.read_text() == allow.with_note("Mine\n") and not other.exists()


def test_a_file_that_cannot_lose_the_note_is_named_and_stops_nothing(home, monkeypatch, capsys):
    say_yes(home)
    other, usual, put = home / ".codex/AGENTS.override.md", home / ".codex/AGENTS.md", allow.put
    other.write_text("For now\n")

    def closed(file, text):
        if file == usual:
            raise PermissionError(13, "Permission denied")
        put(file, text)
    monkeypatch.setattr(allow, "put", closed)
    assert say_yes(home) and allow.state()["notes"]["codex"] == str(other)
    assert f"The note stays in {usual}, because it can't be changed: Permission denied" in " ".join(capsys.readouterr().out.split())


def test_the_note_goes_from_the_folder_that_a_client_no_longer_uses(home, monkeypatch):
    say_yes(home)
    (home / "other").mkdir()
    monkeypatch.setenv("CODEX_HOME", str(home / "other"))
    say_yes(home)
    assert not (home / ".codex/AGENTS.md").exists() and allow.NOTE in (home / "other/AGENTS.md").read_text()
    monkeypatch.delenv("CODEX_HOME")   # Another shell takes it back.
    allow.off()
    assert not (home / "other/AGENTS.md").exists()


def test_a_link_to_the_rules_of_a_person_stays_a_link(home):
    (home / "dotfiles").mkdir()
    (home / "dotfiles/agents.md").write_text("Mine\n")
    (home / ".codex/AGENTS.md").symlink_to(home / "dotfiles/agents.md")
    say_yes(home)
    assert (home / ".codex/AGENTS.md").is_symlink() and allow.NOTE in (home / "dotfiles/agents.md").read_text()
    allow.off()
    assert (home / ".codex/AGENTS.md").is_symlink() and (home / "dotfiles/agents.md").read_text() == "Mine\n"


@pytest.mark.parametrize("then", ["say_yes", "off", "take_note_out"])
def test_a_file_that_a_person_moved_and_linked_after_the_yes_stays_a_link(home, then):
    """The record has its earlier place. The link stays, and what the person changes in the other file counts."""
    files, before = [home / ".claude/settings.json", home / ".codex/AGENTS.md"], ['{"model": "x"}\n', "Mine\n"]
    for file, text in zip(files, before, strict=True):
        file.write_text(text)
    say_yes(home)
    (home / "dotfiles").mkdir()
    for file in files:
        file.rename(home / "dotfiles" / file.name)
        file.symlink_to(home / "dotfiles" / file.name)
    say_yes(home) if then == "say_yes" else getattr(allow, then)()
    assert all(file.is_symlink() for file in files) and ("spt run" in files[0].read_text(), allow.NOTE in files[1].read_text()) == (then != "off", then == "say_yes")
    allow.off()
    assert [file.read_text() for file in files] == before and all(file.is_symlink() for file in files)


def test_a_person_sees_the_note_and_its_files_before_the_yes(home, capsys):
    (home / ".codex/AGENTS.md").write_text("Mine\n")
    assert not allow.on(str(home / "code"), ask=lambda question: "")
    said = " ".join(capsys.readouterr().out.split())
    assert allow.NOTE in said and f"Claude Code {home / '.claude/rules/spt.md'} " in said and f"{home / '.codex/AGENTS.md'}, below what is in it" in said
    assert not (home / ".claude/rules").exists() and (home / ".codex/AGENTS.md").read_text() == "Mine\n"


def test_the_page_has_the_note_as_it_is():
    assert allow.NOTE in " ".join((ROOT / allow.GUIDE).read_text(encoding="utf-8").replace("\n> ", " ").split())


def allowed_before_there_was_a_note(home):
    say_yes(home)
    allow.take_note_out()
    assert not (home / ".codex/AGENTS.md").exists() and not (home / ".claude/rules").exists() and not any("note" in about for about in guard.allowed()["clients"].values())


@pytest.mark.parametrize("word", ["y", ""])
def test_who_allowed_agents_before_is_asked_for_the_note_once(home, monkeypatch, word):
    """It came to nobody who had said yes in an earlier version."""
    (home / ".claude/settings.json").write_text('{"model": "x"}\n')
    allowed_before_there_was_a_note(home)
    guard.approve("sha256:1", "my-build")
    asked, before, settings = [], guard.allowed(), (home / ".claude/settings.json").read_text()
    monkeypatch.setattr(allow.first_run, "ask", lambda question: asked.append(question) or word)
    for _ in range(2):
        allow.first_run.let_agents({"build": True})
    assert len(asked) == 1 and [one.exists() for one in (home / ".codex/AGENTS.md", home / ".claude/rules/spt.md")] == [bool(word)] * 2
    # The permission is as it was.
    now = guard.allowed()
    assert {**now, "clients": {name: {key: about[key] for key in ("file", "before")} for name, about in now["clients"].items()}} == before and settings == (home / ".claude/settings.json").read_text()
    allow.off()
    assert (home / ".claude/settings.json").read_text() == '{"model": "x"}\n' and not (home / ".codex/AGENTS.md").exists()


def test_a_question_that_was_left_comes_again(home, monkeypatch):
    allowed_before_there_was_a_note(home)

    def leave(question):
        raise allow.first_run.Stopped
    monkeypatch.setattr(allow.first_run, "ask", leave)
    allow.first_run.let_agents({"build": True})
    assert not any("note" in about for about in guard.allowed()["clients"].values())


@pytest.mark.parametrize("word", ["y", ""])
def test_what_changed_while_the_question_waited_is_not_undone(home, word):
    """An image can be approved meanwhile, and the permission can be taken back. What is written is the permission of after the question."""
    allowed_before_there_was_a_note(home)
    allow.offer_note(ask=lambda question: guard.approve("sha256:1", "my-build") or word)
    assert guard.allowed()["images"] == {"sha256:1": "my-build"}
    for change, left in ((allow.off, None), (lambda: guard.note().write_text("{"), "{")):
        allow.off()
        allowed_before_there_was_a_note(home)
        allow.offer_note(ask=lambda question, change=change: change() and word)
        assert (guard.note().read_text() if guard.note().exists() else None) == left and allow.state()["notes"] == {}


@pytest.mark.parametrize("setup", [False, True])
def test_what_was_typed_meanwhile_does_not_answer_the_question(home, monkeypatch, setup):
    """An upgrade and a setup take minutes. What somebody typed in that time is no answer to a question that nobody had seen."""
    keys, terminal = os.openpty()
    with open(terminal, encoding="utf-8") as stream:
        def answer(question):
            return "" if select.select([terminal], [], [], 0)[0] else str(home / "code") if "Which folder" in question else "y"
        if not setup:
            allowed_before_there_was_a_note(home)
        monkeypatch.setattr(sys, "stdin", stream)
        monkeypatch.setattr(allow.first_run, "SAVED", home / "saved.json")
        monkeypatch.setattr(allow.first_run, "ask", answer)
        os.write(keys, b"\n")
        assert select.select([terminal], [], [], 5)[0]
        allow.first_run.let_agents({"build": True}) if setup else allow.offer_note(ask=answer)
    os.close(keys)
    assert set(allow.state()["notes"]) == {"claude", "codex"}


def test_who_had_the_note_is_asked_again_after_a_way_back_also_if_a_client_was_gone(home):
    allowed_before_there_was_a_note(home)
    (home / ".claude").rename(home / "away")
    allow.offer_note(ask=lambda question: "y")
    (home / "away").rename(home / ".claude")
    allow.take_note_out()
    asked = []
    allow.offer_note(ask=lambda question: asked.append(question) or "y")
    assert asked and set(allow.state()["notes"]) == {"claude", "codex"}


def test_a_power_cut_between_the_files_asks_again_after_the_next_move(home, monkeypatch):
    """One client had lost its note, the record still named it, and nobody was asked."""
    say_yes(home)
    put = allow.put

    def cut(file, text):
        put(file, text)
        raise KeyboardInterrupt
    with monkeypatch.context() as meanwhile, pytest.raises(KeyboardInterrupt):
        meanwhile.setattr(allow, "put", cut)
        allow.take_note_out()
    assert len(allow.state()["notes"]) == 1
    allow.offer_note(ask=lambda question: "y")
    assert set(allow.state()["notes"]) == {"claude", "codex"}


def test_a_no_to_the_note_is_kept_on_a_way_back(home):
    allowed_before_there_was_a_note(home)
    allow.offer_note(ask=lambda question: "n")
    allow.take_note_out()
    allow.offer_note(ask=lambda question: pytest.fail("it asked again"))


def test_a_move_of_spt_asks_only_a_person_and_takes_the_note_out(home, monkeypatch, capsys):
    """spt_version.py starts it with these words."""
    (home / ".codex/AGENTS.md").write_text("Mine\n")
    say_yes(home)
    capsys.readouterr()
    assert allow.main(["--note", "out"]) == 0 and str(home / ".codex/AGENTS.md") in capsys.readouterr().out
    assert (home / ".codex/AGENTS.md").read_text() == "Mine\n" and guard.allowed()["folder"] and "spt run" in (home / ".claude/settings.json").read_text()
    monkeypatch.setattr(allow, "person", lambda: False)
    assert allow.main(["--note", "ask"]) == 0 and not capsys.readouterr().out
    monkeypatch.setattr(allow, "person", lambda: True)
    monkeypatch.setattr("builtins.input", lambda question: "y")
    assert allow.main(["--note", "ask"]) == 0 and allow.state()["notes"]["codex"] == str(home / ".codex/AGENTS.md")


def test_a_terminal_that_was_closed_keeps_no_note_on_the_way_back(home, monkeypatch):
    """It ended after the first file, and Codex went on with a note about what the earlier version can't do."""
    say_yes(home)
    read, closed = os.pipe()
    os.close(read)
    with contextlib.suppress(BrokenPipeError), open(closed, "w", encoding="utf-8") as stream, monkeypatch.context() as meanwhile:
        meanwhile.setattr(sys, "stdout", stream)
        ended = allow.main(["--note", "out"])   # Not asserted in here: the end of the stream is an error too, and would hide it.
    assert ended == 0 and allow.state()["notes"] == {} and not any("note" in about for about in guard.allowed()["clients"].values())


def test_a_file_that_cannot_be_read_or_changed_keeps_nothing_else(home, capsys):
    """The permission was there, and all that its person saw was an error. And --off left the record and the other note."""
    (home / ".codex/AGENTS.md").mkdir()
    assert say_yes(home) and guard.allowed()["folder"] and set(allow.state()["notes"]) == {"claude"}
    assert f"Codex doesn't get the note, because {home / '.codex/AGENTS.md'} can't be changed" in " ".join(capsys.readouterr().out.split())
    for left in ({"claude"}, set()):
        allow.take_note_out()
        assert allow.state()["notes"] == {} and not (home / ".claude/rules").exists()
        if not left:
            (home / ".claude/rules").write_text("")   # Now neither can have it.
        allow.offer_note(ask=lambda question: "y")
        assert set(allow.state()["notes"]) == left and ("They know" in capsys.readouterr().out) == bool(left)
    assert allow.off() and not guard.note().exists() and (home / ".codex/AGENTS.md").is_dir()


@pytest.mark.parametrize(("way", "stuck", "notes", "allowed"), [
    ("take_note_out", "rules/spt.md", {"claude"}, {"claude", "codex"}), ("off", "rules/spt.md", {"claude"}, set()), ("off", "settings.json", set(), {"claude"})])
def test_a_file_that_cannot_be_changed_keeps_no_other(home, monkeypatch, capsys, way, stuck, notes, allowed):
    """What can go is gone, and the record stays as long as something is left."""
    say_yes(home)
    put, stuck = allow.put, home / ".claude" / stuck

    def only_others(file, text):
        if file == stuck:
            raise PermissionError(13, "Permission denied", str(file))
        put(file, text)
    capsys.readouterr()
    with monkeypatch.context() as meanwhile, pytest.raises(allow.Problem, match=stuck.name):
        meanwhile.setattr(allow, "put", only_others)
        getattr(allow, way)()
    now = allow.state()
    assert (set(now["notes"]), set(now["clients"])) == (notes, allowed) and guard.note().exists() and str(stuck) not in capsys.readouterr().out
    guard.note().unlink()   # What is left is enough to take something back.
    assert allow.off() and not allow.state()["notes"] and not allow.state()["clients"]


@pytest.mark.parametrize("recorded", [True, False, "damaged"])
@pytest.mark.parametrize("broken", [("claude",), ("codex",), ("claude", "codex")])
def test_settings_that_somebody_broke_keep_no_other_client_and_are_all_named(home, broken, recorded):
    """One is no JSON any more, and a folder in the place of the other can't be read. A file that is passed over would still let agents in, after an answer that all is gone."""
    say_yes(home)
    files = {"claude": home / ".claude/settings.json", "codex": home / ".codex/rules/spt.rules"}
    if recorded is not True:
        guard.note().write_text("{") if recorded else guard.note().unlink()
    if "claude" in broken:
        files["claude"].write_text(f'{{"permissions": {{"allow": ["{allow.RULE}"')
    if "codex" in broken:
        files["codex"].unlink()
        files["codex"].mkdir()
    with pytest.raises(allow.Problem) as problem:
        allow.off()
    assert {name for name, file in files.items() if str(file) in str(problem.value)} == set(allow.state()["clients"]) == set(broken)
    assert not allow.state()["notes"] and guard.note().exists() == bool(recorded)


def test_settings_that_cannot_be_read_and_were_never_written_to_are_no_matter_for_off(home, monkeypatch):
    both = allow.found_clients()
    with monkeypatch.context() as meanwhile:
        meanwhile.setattr(allow, "found_clients", lambda: {"codex": both["codex"]})
        say_yes(home)
    (home / ".claude/settings.json").mkdir()
    assert set(allow.state()["clients"]) == {"codex"} and allow.off() and not guard.note().exists()


def test_what_changes_while_the_question_waits_stays(home):
    """An image gets a yes in another terminal, and Claude Code writes its own settings."""
    settings, new = home / ".claude/settings.json", '{"model": "new"}\n'
    settings.write_text('{"model": "old"}\n')
    say_yes(home)

    def answer(question):
        guard.write({**guard.allowed(), "images": {"sha256:1": "app-build"}}, allow.spt_version)
        settings.write_text(new)
        return "y"
    assert allow.on(str(home / "code"), ask=answer) and allow.state()["images"] == ["app-build"]
    assert json.loads(settings.read_text())["model"] == "new" and set(allow.state()["clients"]) == {"claude", "codex"}
    assert allow.off() and settings.read_text() == new


def test_a_client_that_this_shell_does_not_find_keeps_its_note_and_its_line(home, monkeypatch):
    """The command of a team can be missing on the PATH of one shell."""
    say_yes(home)
    both = allow.found_clients()
    monkeypatch.setattr(allow, "found_clients", lambda: {"codex": both["codex"]})
    say_yes(home)
    assert allow.NOTE in both["claude"][1][0].read_text() and "spt run" in both["claude"][0].read_text()


def test_nobody_is_asked_for_the_note_without_the_permission(home):
    allow.offer_note(ask=lambda question: pytest.fail("it asked"))
    guard.note().parent.mkdir(parents=True, exist_ok=True)
    guard.note().write_text("{")
    allow.offer_note(ask=lambda question: pytest.fail("it asked"))
    allow.take_note_out()
    assert guard.note().read_text() == "{"


def test_the_setup_is_one_module_for_all_that_it_uses():
    """It starts as a program. With a second copy of it, nobody caught what that one raised."""
    text = (Path(allow.__file__).parent / "first_run.py").read_text(encoding="utf-8")
    assert text.index('sys.modules["first_run"] = sys.modules[__name__]') < text.index("sys.exit(main())")
