"""SPT's skills and agents, and how the setup installs them for one user."""

import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mcp_skills", ROOT / "mcp-servers/skills.py")
skills = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(skills)


@pytest.fixture
def user(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    return tmp_path


def test_every_skill_is_complete():
    folders = [path for path in (ROOT / "skills").iterdir() if path.is_dir()]
    assert folders
    for folder in folders:
        text = (folder / "SKILL.md").read_text(encoding="utf-8")
        assert re.match(rf"---\nname: {folder.name}\ndescription: .{{1,1024}}\n---\n", text)
        for link in re.findall(r"\]\(([^)#:]+)\)", text):
            assert (folder / link).is_file(), link


def test_agents_name_skills_that_exist():
    for path in (ROOT / "agents").glob("*.md"):
        assert skills.agent(path)[0] == path.stem
        for name in re.findall(r"^  - (.+)$", path.read_text(encoding="utf-8"), re.MULTILINE):
            assert (ROOT / "skills" / name / "SKILL.md").is_file()


def test_both_clients_get_the_same_instructions(user):
    assert skills.install("claude") == skills.install("codex") == ([], [])
    source = ROOT / "agents/spt-reverse-engineer.md"
    assert (user / ".claude/agents/spt-reverse-engineer.md").read_bytes() == source.read_bytes()
    made = tomllib.loads((user / ".codex/agents/spt-reverse-engineer.toml").read_text(encoding="utf-8"))
    assert tuple(made.values()) == skills.agent(source)
    name = "spt-reverse-engineer-binary/references/export-filters.md"
    for folder in (".claude/skills", ".agents/skills"):
        assert (user / folder / name).read_bytes() == (ROOT / "skills" / name).read_bytes()


@pytest.fixture
def base(tmp_path):
    return tmp_path / "client"


def update(base, files):
    return skills.update(base, "record.json", files)


def tree(base):
    return {str(path.relative_to(base)): path.read_bytes() for path in base.rglob("*")
            if path.is_file() and path.name != "record.json"}


def test_a_second_setup_updates_its_own_files_and_leaves_yours(base):
    a, b = "agents/a.md", "skills/old/references/b.md"
    assert update(base, {a: b"one", b: b"b"}) == ([], [])
    assert update(base, {a: b"two", b: b"b"}) == ([], []) and tree(base) == {a: b"two", b: b"b"}
    (base / a).write_bytes(b"mine")
    notes, errors = update(base, {a: b"three", b: b"b"})
    assert len(notes) == 1 and not errors and (base / a).read_bytes() == b"mine"
    # You undo your change, so the file is SPT's again.
    (base / a).write_bytes(b"two")
    assert update(base, {a: b"three", b: b"b"}) == ([], []) and (base / a).read_bytes() == b"three"


def test_what_spt_no_longer_has_goes_unless_you_changed_it(base):
    files = {name: b"one" for name in ("agents/a.md", "agents/b.md", "skills/old/references/c.md")}
    update(base, files)
    (base / "agents/a.md").write_bytes(b"mine")
    assert update(base, {}) == ([], [])
    assert tree(base) == {"agents/a.md": b"mine"} and not (base / "skills/old").exists() and (base / "skills").is_dir()


def test_a_file_from_before_stays_yours_also_when_it_is_the_same(base, tmp_path):
    (base / "agents").mkdir(parents=True)
    (base / "skills").mkdir()
    (tmp_path / "own").mkdir()
    (tmp_path / "own/dotfile").write_bytes(b"one")
    (base / "agents/copied.md").write_bytes(b"one")
    (base / "agents/linked.md").symlink_to(tmp_path / "own/dotfile")
    (base / "agents/dangling.md").symlink_to(tmp_path / "gone")
    (base / "skills/mine").symlink_to(tmp_path / "own")
    names = ("agents/copied.md", "agents/linked.md", "agents/dangling.md", "skills/mine/SKILL.md")
    update(base, dict.fromkeys(names, b"one"))
    notes, errors = update(base, dict.fromkeys(names, b"two"))
    assert len(notes) == 4 and not errors
    update(base, {})
    assert (base / "agents/copied.md").read_bytes() == b"one" and (base / "agents/dangling.md").is_symlink()
    assert tree(tmp_path / "own") == {"dotfile": b"one"} and (base / "agents/linked.md").is_symlink()


@pytest.mark.parametrize("stop_at", range(1, 6))
def test_a_stop_in_the_middle_is_repaired(base, monkeypatch, stop_at):
    files = {f"agents/{name}.md": b"one" for name in "abc"}
    update(base, files)
    real, calls = skills.os.replace, []

    def stops(*names):
        calls.append(names)
        if len(calls) == stop_at:
            raise KeyboardInterrupt
        real(*names)

    with monkeypatch.context() as patch:
        patch.setattr(skills.os, "replace", stops)
        with pytest.raises(KeyboardInterrupt):
            update(base, dict.fromkeys(files, b"two"))
    assert set(tree(base).values()) <= {b"one", b"two"}
    assert update(base, dict.fromkeys(files, b"three")) == ([], [])
    assert tree(base) == dict.fromkeys(files, b"three")


def test_one_file_that_cannot_be_written_does_not_stop_the_others(base):
    (base / "skills").mkdir(parents=True)
    (base / "skills/a").write_text("a file where a folder must be")
    notes, errors = update(base, {"skills/a/SKILL.md": b"a", "skills/b/SKILL.md": b"b"})
    assert not notes and len(errors) == 1 and (base / "skills/b/SKILL.md").read_bytes() == b"b"


@pytest.mark.parametrize("action, files", [("read_bytes", {"agents/a.md": b"two"}), ("unlink", {})])
def test_a_file_that_cannot_be_read_or_removed_is_an_error_and_is_not_forgotten(base, monkeypatch, action, files):
    update(base, {"agents/a.md": b"one"})
    real = getattr(Path, action)

    def refuse(path, **options):
        if path.name == "a.md":
            raise PermissionError(13, "Permission denied")
        return real(path, **options)

    with monkeypatch.context() as patch:
        patch.setattr(Path, action, refuse)
        # The other file makes the record be written again.
        assert len(update(base, files | {"agents/b.md": b"b"})[1]) == 1
    assert update(base, {"agents/a.md": b"two"}) == ([], []) and tree(base) == {"agents/a.md": b"two"}


def test_a_missing_file_comes_back_and_an_old_one_goes_without_other_changes(base):
    a, b = "agents/a.md", "agents/b.md"
    update(base, {a: b"one", b: b"b"})
    (base / a).unlink()
    assert update(base, {a: b"one", b: b"b"}) == ([], []) and tree(base) == {a: b"one", b: b"b"}
    assert update(base, {a: b"one"}) == ([], []) and tree(base) == {a: b"one"}


def test_a_setup_with_nothing_new_writes_nothing(base, monkeypatch):
    update(base, {"agents/a.md": b"one"})
    monkeypatch.setattr(skills, "replace", lambda *_: pytest.fail("written"))
    assert update(base, {"agents/a.md": b"one"}) == ([], [])


def test_a_record_that_cannot_be_read_is_an_error(user, monkeypatch):
    skills.install("claude")
    real = Path.read_text

    def refuse(path, **options):
        if path.name.startswith(".spt-installed"):
            raise PermissionError(13, "Permission denied")
        return real(path, **options)

    monkeypatch.setattr(Path, "read_text", refuse)
    notes, errors = skills.install("claude")
    assert not notes and len(errors) == 1


def test_a_checkout_without_agents_removes_none(user, tmp_path, monkeypatch):
    skills.install("claude")
    (tmp_path / "checkout/skills").mkdir(parents=True)
    monkeypatch.setattr(skills, "ROOT", tmp_path / "checkout")
    with pytest.raises(OSError):
        skills.install("claude")
    assert (user / ".claude/agents/spt-reverse-engineer.md").exists()


@pytest.mark.parametrize("damaged", ["", "[]", '{"agents/a.md"', '{"agents/a.md": 1}', "[" * 100_000])
def test_a_damaged_record_is_no_error(base, damaged):
    update(base, {"agents/a.md": b"one"})
    (base / "record.json").write_text(damaged)
    notes, errors = update(base, {"agents/a.md": b"two", "agents/b.md": b"b"})
    assert len(notes) == 1 and not errors and tree(base) == {"agents/a.md": b"one", "agents/b.md": b"b"}


def test_a_record_cannot_name_files_elsewhere(base, tmp_path):
    (base / "agents").mkdir(parents=True)
    (tmp_path / "out").write_bytes(b"x")
    (base / "settings.json").write_bytes(b"x")
    (base / "record.json").write_text(json.dumps(dict.fromkeys(
        ("../out", "agents/../../out", str(tmp_path / "out"), "settings.json"), [skills.digest(b"x"), None, ""])))
    assert update(base, {}) == ([], [])
    assert (tmp_path / "out").exists() and (base / "settings.json").exists()


def test_every_config_folder_keeps_its_files(user, monkeypatch):
    for name in ("one", "two"):
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user / name))
        monkeypatch.setenv("CODEX_HOME", str(user / f"codex-{name}"))
        assert skills.install("claude") == skills.install("codex") == ([], [])
    for name in ("one", "two"):
        assert (user / name / "agents/spt-reverse-engineer.md").exists()
        assert (user / f"codex-{name}/agents/spt-reverse-engineer.toml").exists()


@pytest.mark.parametrize("link, to", [(".codex", ".claude"), (".claude", ".agents"), (".codex", ".agents")])
def test_two_clients_can_share_one_folder(user, link, to):
    (user / to).mkdir()
    (user / link).symlink_to(to)
    for _ in range(2):
        assert skills.install("claude") == skills.install("codex") == ([], [])
    for name in (".claude/agents/spt-reverse-engineer.md", ".codex/agents/spt-reverse-engineer.toml",
                 ".claude/skills/spt-reverse-engineer-binary/SKILL.md", ".agents/skills/spt-reverse-engineer-binary/SKILL.md"):
        assert (user / name).exists(), name


def test_trouble_with_one_folder_of_codex_leaves_the_other(user):
    (user / ".codex").write_text("not a folder")
    notes, errors = skills.install("codex")
    assert not notes and len(errors) == 1 and (user / ".agents/skills/spt-reverse-engineer-binary/SKILL.md").exists()


def test_leftovers_of_editors_are_not_installed(tmp_path, monkeypatch):
    for name in ("skills/a/SKILL.md", "skills/a/.SKILL.md.swp", "skills/a/__pycache__/x.pyc", "skills/.git/x"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x")
    monkeypatch.setattr(skills, "ROOT", tmp_path)
    assert list(skills.sources()) == ["skills/a/SKILL.md"]


def test_the_framed_example_gets_past_the_first_checks(tmp_path):
    """Runs only where boofuzz is installed. The unit tests of CI do not have it."""
    pytest.importorskip("boofuzz")
    example = ROOT / "skills/spt-write-protocol-fuzz-campaign/references"
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = str(free.getsockname()[1])
    server = subprocess.Popen([sys.executable, str(example / "framed_server.py"), "--port", port], stdout=subprocess.PIPE, text=True)
    try:
        for _ in range(50):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", int(port))) == 0:
                    break
            time.sleep(0.1)
        out = tmp_path / "out"
        out.mkdir()
        done = subprocess.run([sys.executable, str(ROOT / "commands/qa_protocol.py"), "run", "--campaign",
                               str(example / "framed_campaign.py"), "--port", port, "--max-cases", "0", "--timeout", "5",
                               "--artifacts-dir", str(out), "--workspace", str(tmp_path)],
                              env=os.environ | {"JOB_ID": "example"}, capture_output=True, text=True)
        assert done.returncode == 0, done.stdout + done.stderr
        assert "CAMPAIGN WARNING" not in done.stdout + done.stderr
    finally:
        server.terminate()
        counts = json.loads(server.communicate(timeout=10)[0])
    # Only a body that is too long for the length field is dropped at the frame. No case has a wrong session number.
    assert counts["put"] > 20 and counts["bad_session"] == 0
    assert counts["bad_frame"] < counts["frames"] / 10
