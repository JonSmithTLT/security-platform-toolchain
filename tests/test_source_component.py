"""Exercise the source component's documented transfer and disconnected receiver."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.source_sample import git
from test_component_setup import ROOT, digest, entry, invoke, package, select


GUIDE = "docs/tasks/source-component.md"
ID = "source-search"
VERSION = 7


def blocks(path):
    return re.findall(r"^```bash\n(.*?)^```$", path.read_text(encoding="utf-8"), re.MULTILINE | re.DOTALL)


def run(home, script, *answers, sender=False, error=None):
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", script], cwd=ROOT if sender else home,
        env=dict(PATH=os.environ["PATH"], HOME=str(home), TMPDIR=str(home), GIT_ALLOW_PROTOCOL="file"),
        text=True, input="".join(f"{value}\n" for value in answers), capture_output=True, timeout=30,
    )
    if error:
        assert proc.returncode and error in proc.stderr and not proc.stdout, proc
    else:
        assert proc.returncode == 0, proc
    return proc.stdout.splitlines()


@pytest.fixture
def receiver(tmp_path):
    sender = tmp_path / "sender"
    sender.mkdir()
    packed, = run(sender, blocks(ROOT / GUIDE)[-1], sender=True)
    result = json.loads(packed)["result"]
    home = tmp_path / "offline host"
    home.mkdir()
    media = shutil.copytree(result["delivery"], home / "incoming")
    sender.rename(tmp_path / "disconnected")
    assert digest((media / "catalog.json").read_bytes()) == result["sha256"]
    launcher = home / "verified spt"
    shutil.copyfile(media / "spt", launcher)
    assert digest(launcher.read_bytes()) == result["launcher_sha256"]
    specs = json.loads((media / "catalog.json").read_bytes())["components"]
    assert set(specs) == {ID} and specs[ID]["requires"] == {}
    assert set(specs[ID]["files"]) == {
        "LICENSE", GUIDE, "meter.bundle", "commands/source_git.py", "commands/source_search.py",
        "commands/source_mcp.py", "commands/source_c.py", "commands/source_index.py", "commands/source_trace.py"}
    return home, launcher, home / "active files", [media, "--sha256", result["sha256"]]


def approve(launcher, args, changes):
    plan = invoke(*args, launcher=launcher)
    assert plan["changes"] == changes
    return invoke(*args, "--apply", plan["plan_sha256"], launcher=launcher)


def test_detached_reader_distinguishes_files_and_reopens_exact_lines(receiver):
    home, launcher, root, incoming = receiver
    approve(launcher, select("init", root, incoming, ID), {ID: [None, VERSION]})
    incoming[0].rename(home / "detached")
    task = invoke("tasks", "--root", root, launcher=launcher)["active"][ID]
    assert "Check two commits" in task["next_step"]
    start, example, reopen, modes, project, _, _ = blocks(Path(task["guide"]))
    lines = run(home, start + example + reopen + modes, launcher, root)
    # The modes block prints four answers for A, then four for B, after the reopened files.
    tried = list(map(json.loads, lines[-8:]))
    assert all(r["status"] == "ok" and r["result"]["coverage"]["complete"] for r in tried)
    found = [[(row["line"], row.get("matched")) for row in r["result"]["records"]] for r in tried]
    assert found == 2 * [[(11, None)], [(10, None)], [(1, None)],
                         [(2, ["int x"]), (6, ["int x"]), (10, ["meter_report", "int x"])]]
    assert [tried[i]["result"]["records"][0]["text"] for i in (0, 4)] == [
        "    return scale_reading(x);", "    return offset_reading(x);"]
    assert [(r["result"]["mode"], r["result"].get("ignore_case"), r["result"].get("word")) for r in tried[:4]] == [
        ("regex", None, None), ("literal", True, None), ("literal", None, True), ("literal", None, None)]
    lines = lines[:-8]
    assert lines[0] == task["path"]
    replies = list(map(json.loads, lines[1:5]))
    assert [r["status"] for r in replies] == ["ok", "ok", "empty", "ok"]
    assert all(r["result"]["coverage"]["complete"] and r["error"] is None for r in replies)
    names, (a,), missing, (b,) = [r["result"]["records"] for r in replies]
    assert [(row["path"], row["line"]) for row in names] == [("src/decoy.c", 2), ("src/meter.c", 10)]
    assert names[1]["blob"] == a["blob"] != b["blob"] and a["commit"] != b["commit"]
    assert not missing and replies[2]["result"]["source"]["commit"] == b["commit"]
    for row, term in [(a, "scale_reading"), (b, "offset_reading")]:
        assert (row["repository"], row["path"], row["line"]) == ("spt-meter", "src/meter.c", 11)
        assert row["text"] == f"    return {term}(x);"
        header = lines.index(f"{row['commit']} {row['blob']}", 5)
        number, text = lines[header + row["line"]].split("\t", 1)
        assert (int(number), text) == (row["line"], row["text"])

    # Another shell, a separate project and no drive. A local edit must not alter the answer.
    repo = home / "user project"
    repo.mkdir()
    git(repo, "init", "-q")
    path = repo / "flags.txt"
    path.write_text("send --offline\n  return \nreturn\n")
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", "flag")
    revision = git(repo, "rev-parse", "HEAD")
    path.write_text("unsaved\n")
    active, hit = run(home, start + project, launcher, root, repo, "app", revision, "--offline")
    assert active == task["path"]
    assert json.loads(hit)["result"]["records"] == [dict(
        repository="app", commit=revision, blob=git(repo, "rev-parse", "HEAD:flags.txt"),
        path="flags.txt", line=1, text="send --offline")]
    _, exact = run(home, start + project, launcher, root, repo, "app", revision, "  return ")
    match = json.loads(exact)["result"]
    assert match["query"] == "  return "
    assert [(item["line"], item["text"]) for item in match["records"]] == [(2, "  return ")]
    # The agent server ships without the SDK. It checks the selection, then names what is missing.
    server = subprocess.run(
        [sys.executable, "-B", "-E", "-s", "-S", "-m", "commands.source_mcp", "--repo", str(repo),
         "--repository", "app", "--commit", revision],
        cwd=task["path"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    assert server.returncode == 1 and not server.stdout
    assert json.loads(server.stderr) == {"status": "error", "error": {"code": "MISSING_MCP_DEPENDENCIES"}}
    assert invoke("tasks", "--root", root, launcher=launcher)["active"][ID] == task


def test_add_only_the_reader_and_refuse_a_stale_or_damaged_installation(receiver):
    home, launcher, root, incoming = receiver
    existing = package(home, {"other": entry()})
    original = approve(launcher, select("init", root, existing, "other"), {"other": [None, 1]})
    existing[0].rename(home / "first drive detached")
    add = select("update", root, incoming, ID)
    preview = invoke(*add, launcher=launcher)
    active = approve(launcher, add, {ID: [None, VERSION]})
    assert active["active"]["other"] == original["active"]["other"]
    task = active["active"][ID]
    guide = blocks(Path(task["guide"]))
    start, connect = guide[0], guide[5]
    # A stand-in for the SDK Python shows where and how the launch script starts the server.
    python = home / "sdk python"
    python.write_text('#!/bin/bash\nprintf "%s\\n" "$PWD" "$@"\n', encoding="utf-8")
    python.chmod(0o700)
    agent = home / "agent server"
    run(home, start + connect, launcher, root, python, agent)
    selection = ["--repo", "/srv/app", "--repository", "app", "--commit", "0" * 40]

    def serve(error=None):
        proc = subprocess.run([agent, *selection], cwd=home, env=dict(PATH=os.environ["PATH"], HOME=str(home)),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if error:
            assert proc.returncode and error in proc.stderr and not proc.stdout, proc
        else:
            assert proc.returncode == 0 and not proc.stderr, proc
            assert proc.stdout.splitlines() == [task["path"], "-E", "-B", "-m", "commands.source_mcp", *selection]

    serve()
    previous = approve(launcher, ["rollback", "--root", root], {ID: [VERSION, None]})
    assert previous["active"] == original["active"]
    assert Path(task["path"]).is_dir()
    run(home, start, launcher, root, error="Select source-search")
    serve(error="Select source-search")
    invoke(*add, "--apply", preview["plan_sha256"], launcher=launcher, error="STALE_PLAN")
    approve(launcher, add, {ID: [None, VERSION]})
    serve()
    incoming[0].rename(home / "second drive detached")
    module = Path(task["path"]) / "commands/source_search.py"
    data = module.read_bytes()
    module.write_bytes(data[:-1] + b"!")
    invoke("tasks", "--root", root, launcher=launcher, error="DAMAGED_STATE")
    run(home, start, launcher, root, error="Check installed files for source-search")
    serve(error="Check installed files for source-search")
