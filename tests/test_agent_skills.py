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
    assert skills.install("claude") == skills.install("codex") == []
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


def test_a_second_setup_updates_its_own_files_and_leaves_yours(base):
    a, b = Path("agents/a.md"), Path("skills/old/references/b.md")
    assert skills.update(base, {a: b"one", b: b"b"}) == []
    assert skills.update(base, {a: b"two", b: b"b"}) == [] and (base / a).read_bytes() == b"two"
    (base / a).write_bytes(b"mine")
    assert len(skills.update(base, {a: b"three", b: b"b"})) == 1 and (base / a).read_bytes() == b"mine"
    # SPT no longer has either: its own goes with its folders, yours stays.
    assert skills.update(base, {}) == []
    assert (base / a).read_bytes() == b"mine" and not (base / "skills/old").exists() and (base / "skills").is_dir()


def test_a_file_from_before_stays_yours_also_when_it_is_the_same(base, tmp_path):
    copied, linked, other = Path("agents/copied.md"), Path("agents/linked.md"), tmp_path / "dotfiles.md"
    (base / "agents").mkdir(parents=True)
    (base / copied).write_bytes(b"one")
    other.write_bytes(b"one")
    (base / linked).symlink_to(other)
    skills.update(base, {copied: b"one", linked: b"one"})
    assert len(skills.update(base, {copied: b"two", linked: b"two"})) == 2
    skills.update(base, {})
    assert (base / copied).read_bytes() == other.read_bytes() == b"one" and (base / linked).is_symlink()


def test_a_stop_in_the_middle_is_repaired(base, monkeypatch):
    files = {Path(f"agents/{name}.md"): b"one" for name in "abc"}
    skills.update(base, files)
    real, calls = skills.replace, []

    def stops(path, data):
        calls.append(path)
        if len(calls) == 3:
            raise KeyboardInterrupt
        real(path, data)

    monkeypatch.setattr(skills, "replace", stops)
    with pytest.raises(KeyboardInterrupt):
        skills.update(base, dict.fromkeys(files, b"two"))
    monkeypatch.setattr(skills, "replace", real)
    assert skills.update(base, dict.fromkeys(files, b"three")) == []
    assert {(base / name).read_bytes() for name in files} == {b"three"}


def test_one_file_that_cannot_be_written_does_not_stop_the_others(base):
    (base / "skills").mkdir(parents=True)
    (base / "skills/a").write_text("a file where a folder must be")
    problems = skills.update(base, {Path("skills/a/SKILL.md"): b"a", Path("skills/b/SKILL.md"): b"b"})
    assert len(problems) == 1 and (base / "skills/b/SKILL.md").read_bytes() == b"b"


@pytest.mark.parametrize("damaged", ["", "[]", '{"agents/a.md"', '{"agents/a.md": 1}'])
def test_a_damaged_record_is_no_error(base, damaged):
    skills.update(base, {Path("agents/a.md"): b"one"})
    (base / skills.RECORD).write_text(damaged)
    assert len(skills.update(base, {Path("agents/a.md"): b"two", Path("agents/b.md"): b"b"})) == 1
    assert (base / "agents/a.md").read_bytes() == b"one" and (base / "agents/b.md").read_bytes() == b"b"


def test_another_config_folder_keeps_its_files(user, monkeypatch):
    for name in ("one", "two"):
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user / name))
        assert skills.install("claude") == []
    assert (user / "one/agents/spt-reverse-engineer.md").exists() and (user / "two/agents/spt-reverse-engineer.md").exists()


def test_leftovers_of_editors_are_not_installed(tmp_path, monkeypatch):
    for name in ("skills/a/SKILL.md", "skills/a/.SKILL.md.swp", "skills/a/__pycache__/x.pyc"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x")
    monkeypatch.setattr(skills, "ROOT", tmp_path)
    assert [str(path) for path, _ in skills.sources()] == ["skills/a/SKILL.md"]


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
