"""Receiver decisions and task discovery with only the transferred launcher."""

import builtins
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from test_component_setup import ROOT, SETUP, apply, entry, invoke, package, select


def test_numbered_choice_includes_only_required_files(tmp_path, monkeypatch, capsys):
    media, _, sha = package(tmp_path, {"saved-jobs": entry(reporting=1), "reporting": entry(), "alt": entry()})
    state = tmp_path / "my setup"
    (media / "parts/alt").rename(tmp_path / "pending")
    launcher = media / "spt"
    assert "tasks" in (media / "START-HERE.md").read_text()
    args = ["tasks", media, "--sha256", sha, "--root", state]
    scan = invoke(*args, launcher=launcher)
    assert scan["kind"] == "tasks" and scan["command"] == "init"
    assert scan["checks"] == {"installed": None, "incoming": "layout_only", "workloads": "not_checked"}
    assert scan["revision"] == 0 and scan["catalog_sha256"] == sha and "plan_sha256" not in scan
    items = scan["available"]
    assert list(items) == ["alt", "reporting", "saved-jobs"]
    assert items["alt"]["action"] == "blocked" and items["alt"]["issue"]["code"] == "MISSING_PART"
    assert items["saved-jobs"]["action"] == "add" and items["saved-jobs"]["active_version"] is None
    assert items["saved-jobs"]["include"] == {"reporting": 1}
    assert items["saved-jobs"]["reuse"] == {} and items["saved-jobs"]["issue"] is None
    # The old scripted inventory stays independent of menu numbers and layout checks.
    catalog = invoke("init", *args[1:], launcher=launcher)
    assert catalog["kind"] == "available"
    assert catalog["available"]["alt"].keys() == {"version", "title", "bytes", "requires"}
    invoke("init", *args[1:], "--select", "3", launcher=launcher, error="UNAVAILABLE")
    monkeypatch.setattr(sys, "argv", [str(launcher), "init", *map(str, args[1:])])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    answers = iter(["3", "", "3", "apply"])
    monkeypatch.setattr(builtins, "input", lambda prompt: next(answers))
    assert SETUP["execute"](SETUP["arguments"]())["kind"] == "cancelled"
    assert not state.exists()
    assert SETUP["execute"](SETUP["arguments"]())["revision"] == 1
    text = capsys.readouterr().out
    assert "3. Verify an image  [saved-jobs]" in text and "Include reporting v1" in text
    assert "MISSING_PART" in text and "Proposed selection" in text
    scan = invoke(*args, launcher=launcher)
    assert scan["command"] == "update" and scan["available"]["saved-jobs"]["action"] == "unchanged"
    assert set(scan["active"]) == {"reporting", "saved-jobs"}
    # A custom guide can use a familiar ID without being the standard recipe.
    assert scan["active"]["saved-jobs"]["next_step"].startswith("Read the installed guide")


def test_redirected_stdout_never_prompts_or_installs(tmp_path, monkeypatch):
    media, _, sha = package(tmp_path, {"example": entry()})
    state = tmp_path / "state"
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    monkeypatch.setattr(builtins, "input", lambda _: pytest.fail("hidden prompt"))

    def run(command, *args):
        monkeypatch.setattr(sys, "argv", ["spt", command, str(media), "--root", str(state), *args])
        return SETUP["execute"](SETUP["arguments"]())

    with pytest.raises(SETUP["Problem"], match="independent catalog digest"):
        run("tasks")
    assert run("init", "--sha256", sha)["kind"] == "available"
    assert run("init", "--sha256", sha, "--select", "example")["kind"] == "plan"
    assert not state.exists()


def test_frontend_guide_requires_its_installed_tools(tmp_path):
    state = tmp_path / "state"
    incoming = package(tmp_path, {"frontend-build": entry()})
    args = ["tasks", "--guide", "frontend", "--root", state]
    invoke(*args, error="INACTIVE_COMPONENT")
    invoke(*args, *incoming, error="USAGE")
    apply(select("init", state, incoming, "frontend-build"))
    invoke(*args, error="UNSUPPORTED")


def test_compare_a_client_only_update_and_reopen_after_rollback(tmp_path):
    state = tmp_path / "state"
    initial = package(tmp_path, {"wheels": entry(), "runtime": entry(wheels=1), "client": entry(runtime=1)})
    first = apply(select("init", state, initial, "client"))
    (tmp_path / "delivery").rename(tmp_path / "away")
    src = tmp_path / "new"
    src.mkdir()
    incoming = package(src, {"client": entry(2, runtime=1), "wheels": entry()}, split=6)
    (incoming[0] / "parts/wheels").rename(tmp_path / "unused")
    missing = invoke("tasks", *incoming, "--root", tmp_path / "empty")["available"]["client"]
    assert missing["action"] == "blocked" and missing["issue"]["code"] == "DEPENDENCY"
    assert "runtime version 1" in missing["issue"]["message"]
    args = ["tasks", *incoming, "--root", state]
    before = (state / "selection.json").read_bytes()
    item = invoke(*args)["available"]["client"]
    assert item["action"] == "update" and item["active_version"] == 1 and item["version"] == 2
    assert item["include"] == {} and item["reuse"] == {"runtime": 1, "wheels": 1}
    assert (state / "selection.json").read_bytes() == before
    update = select("update", state, incoming, "client")
    assert invoke(*update)["changes"] == {"client": [1, 2]}
    apply(update)
    assert invoke(*args)["available"]["client"]["action"] == "unchanged"
    apply(["rollback", "--root", state])
    assert invoke(*args)["available"]["client"]["action"] == "update"
    assert invoke("status", "--root", state)["active"] == first["active"]
    (src / "delivery").rename(tmp_path / "disconnected")
    again = invoke("tasks", "--root", state)
    assert again["active"]["client"]["version"] == 1 and again["checks"]["installed"] == "verified"
    assert again["command"] is None and again["available"] == {} and again["checks"]["incoming"] is None
    Path(again["active"]["client"]["guide"]).write_text("edited")
    invoke("tasks", "--root", state, error="DAMAGED_STATE")


def test_layout_check_is_passive_and_hash_verification_still_gates_selection(tmp_path):
    state = tmp_path / "unused"
    keys = ["extra", "link", "missing", "pipe", "short", "swap", "wrong"]
    incoming = package(tmp_path, {k: entry() for k in keys} | {"needs": entry(missing=1)})
    media, _, digest = incoming
    parts = media / "parts"
    leaf = "000002.000000"
    (parts / "extra/unexpected").touch()
    (parts / "link" / leaf).unlink()
    (parts / "link" / leaf).symlink_to(parts / "short" / leaf)
    (parts / "missing" / leaf).unlink()
    (parts / "pipe" / leaf).unlink()
    os.mkfifo(parts / "pipe" / leaf)
    (parts / "short" / leaf).write_bytes(b"x")
    (parts / "swap" / leaf).write_bytes(b"same")
    (parts / "wrong").rename(tmp_path / "other")
    (parts / "wrong").symlink_to(tmp_path / "other")
    invoke("tasks", media, "--root", state, error="TRUST_REQUIRED")
    invoke("tasks", media, "--root", state, "--sha256", "0" * 64, error="WRONG_CATALOG")
    invoke("tasks", "--sha256", digest, "--root", state, error="USAGE")
    invoke("tasks", *incoming, "--root", state, "--apply", digest, error="USAGE")
    items = invoke("tasks", *incoming, "--root", state)["available"]
    assert {k: i["issue"]["code"] for k, i in items.items() if i["action"] == "blocked"} == {
        "extra": "EXTRA_PART", "link": "UNSAFE_PATH", "missing": "MISSING_PART", "pipe": "UNSAFE_PATH",
        "short": "DAMAGED_PART", "wrong": "UNSAFE_PATH", "needs": "MISSING_PART",
    }
    assert f"parts/missing/{leaf}" in items["needs"]["issue"]["message"]
    assert items["swap"]["action"] == "add" and items["swap"]["issue"] is None
    invoke(*select("init", state, incoming, "swap"), error="DAMAGED_PART")
    assert not state.exists()


def test_guide_is_available_after_removing_the_delivery(tmp_path):
    src = tmp_path / "source"
    (src / "identity/scripts").mkdir(parents=True)
    spec = {"identity": {**entry(), "guide": "image-config.md"}}
    (src / "components.json").write_text(json.dumps(spec))
    shutil.copyfile(ROOT / "examples/component-setup/image-config.md", src / "identity/image-config.md")
    shutil.copyfile(ROOT / "scripts/image_config_id.py", src / "identity/scripts/image_config_id.py")
    media = tmp_path / "delivery"
    sha = invoke("pack", src, media)["sha256"]
    state = tmp_path / "installed"
    apply(select("init", state, [media, "--sha256", sha], "identity"))
    launcher = tmp_path / "retained"
    (media / "spt").rename(launcher)
    media.rename(tmp_path / "offline")
    task = invoke("tasks", "--root", state, launcher=launcher)["active"]["identity"]
    assert "configuration digests" in task["next_step"]
    assert "Try a known answer" in Path(task["guide"]).read_text()
    assert "next_step" not in invoke("status", "--root", state, launcher=launcher)["active"]["identity"]


def test_conflicts_are_per_choice_and_multi_task_review_checks_again(tmp_path):
    state = tmp_path / "state"
    initial = package(tmp_path, {"runtime": entry(), "app": entry(runtime=1), "a": entry(2), "b": entry()})
    apply(select("init", state, initial, "app", "a", "b"))
    src = tmp_path / "next"
    src.mkdir()
    incoming = package(src, {"runtime": entry(2), "app": entry(2, runtime=2), "a": entry(), "b": entry()},
                       payload=b"changed")
    choices = invoke("tasks", *incoming, "--root", state)["available"]
    assert choices["a"]["issue"]["code"] == "DOWNGRADE"
    assert choices["b"]["issue"]["code"] == "VERSION_CONFLICT"
    assert choices["runtime"]["issue"]["code"] == "DEPENDENCY"
    assert choices["app"]["include"] == {"runtime": 2} and choices["app"]["action"] == "update"
    invoke(*select("update", state, incoming, "app", "b"), error="VERSION_CONFLICT")
    assert invoke(*select("update", state, incoming, "app"))["changes"] == {"app": [1, 2], "runtime": [1, 2]}
