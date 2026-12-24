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
    (tmp_path / "settings").mkdir()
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
    assert skills.install(user / "settings", "claude") == skills.install(user / "settings", "codex") == []
    source = ROOT / "agents/spt-reverse-engineer.md"
    assert (user / ".claude/agents/spt-reverse-engineer.md").read_bytes() == source.read_bytes()
    made = tomllib.loads((user / ".codex/agents/spt-reverse-engineer.toml").read_text(encoding="utf-8"))
    assert tuple(made.values()) == skills.agent(source)
    name = "spt-reverse-engineer-binary/references/export-filters.md"
    for folder in (".claude/skills", ".agents/skills"):
        assert (user / folder / name).read_bytes() == (ROOT / "skills" / name).read_bytes()


def test_a_second_setup_updates_its_own_files_and_leaves_yours(user, monkeypatch):
    home, target = user / "settings", user / ".claude/agents/a.md"
    files = {target: b"one", target.with_name("b.md"): b"b"}
    monkeypatch.setattr(skills, "wanted", lambda client: files)
    assert skills.install(home, "claude") == []
    files[target] = b"two"
    assert skills.install(home, "claude") == [] and target.read_bytes() == b"two"
    target.write_bytes(b"mine")
    files[target] = b"three"
    assert skills.install(home, "claude") == [target] and target.read_bytes() == b"mine"
    # SPT no longer has either: its own goes, yours stays.
    files.clear()
    skills.install(home, "claude")
    assert target.read_bytes() == b"mine" and not target.with_name("b.md").exists()


def test_a_file_that_was_there_before_the_first_setup_stays(user):
    path = user / ".claude/agents/spt-reverse-engineer.md"
    path.parent.mkdir(parents=True)
    path.write_text("mine")
    assert skills.install(user / "settings", "claude") == [path] and path.read_text() == "mine"


def test_the_framed_example_gets_past_the_first_checks(tmp_path):
    """Runs only where boofuzz is installed. The unit tests of CI do not have it."""
    pytest.importorskip("boofuzz")
    example = ROOT / "skills/spt-write-protocol-fuzz-campaign/references"
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = str(free.getsockname()[1])
    server = subprocess.Popen([sys.executable, str(example / "framed_server.py"), port], stdout=subprocess.PIPE, text=True)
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
