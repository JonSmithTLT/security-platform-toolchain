"""Combine the documented senders. Use a tiny engine double and metadata-only test wheels."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from scripts import reader_component, research_delivery, wheel_profile
from test_component_setup import CLI, ROOT, SETUP, apply, digest, entry, invoke, select
from test_reader_component import sender, version
from test_source_component import blocks, run
from test_wheel_profile import approve, supply


COMPOSE = ROOT / "scripts/research_delivery.py"
GUIDE = ROOT / "docs/tasks/research-delivery.md"
DISCOVER, CHOOSE, APPROVE, RETURN, PACK, FILES, CHANGE, UPDATE, UNDO, RESTORE = blocks(GUIDE)
pytestmark = pytest.mark.parametrize("sender", ["podman"], indirect=True)


def bash(home, text, *, builder=False, failure=False, **variables):
    env = dict(HOME=str(home), TMPDIR=str(home), PATH=os.environ["PATH"], **variables)
    proc = subprocess.run(["bash", "--noprofile", "--norc", "-c", text], env=env, text=True,
                          cwd=ROOT if builder else home, capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
    assert (proc.returncode != 0) == failure, proc
    return proc.stdout.splitlines()


@pytest.fixture
def trial(request, tmp_path, sender, monkeypatch):
    builder = tmp_path / "builder"
    builder.mkdir()
    home = tmp_path / "offline user"
    home.mkdir()
    source, = run(builder, blocks(ROOT / "docs/tasks/source-component.md")[-1], sender=True)
    source = json.loads(source)["result"]
    wheels, _ = supply(builder, "core-python")
    folder = builder / "reporting"
    manifest = wheel_profile.assemble("reporting", wheels.parent, folder, approve(wheels))
    saved_steps = blocks(ROOT / "docs/tasks/saved-job-components.md")
    rows = bash(builder, saved_steps[0] + saved_steps[4], builder=True,
                verify_py=sys.executable, folder=folder, digest=manifest)
    saved = json.loads(rows[-3])["result"]
    client = json.loads(rows[-1])["result"]
    assert rows[-2] == saved["delivery"]
    if getattr(request, "param", None) == "recovery":
        sender.with_recovery = True
        sender.version = 3
        monkeypatch.setenv("READER_VERSION", json.dumps(version()))
    reader = reader_component.pack(sender)
    packs = {"reader": reader, "saved": saved, "source": source}
    media = home / "incoming"
    receipt = home / "trusted.json"
    params = {"output": media, "receipt": receipt}
    command = []
    for role, result in packs.items():
        params[role] = Path(result["delivery"])
        params[role + "_sha"] = result["sha256"]
        command.extend([f"--{role}", params[role], f"--{role}-sha256", result["sha256"]])
    assert len({json.loads((params[k] / "catalog.json").read_bytes())["part_bytes"] for k in packs}) == 3
    return SimpleNamespace(builder=builder, home=home, packs=packs, media=media, receipt=receipt,
                           params=params, command=command, manifest=manifest, client=client)


def pack(t):
    bash(t.builder, PACK, builder=True, **t.params)
    result = json.loads(t.receipt.read_bytes())["result"]
    assert result["sha256"] == digest((t.media / "catalog.json").read_bytes())
    assert result["launcher_sha256"] == digest(CLI.read_bytes()) == digest((t.media / "spt").read_bytes())
    assert result["start_sha256"] == digest(GUIDE.read_bytes()) == digest((t.media / "START-HERE.md").read_bytes())
    assert result["transfer_bytes"] == sum(p.stat().st_size for p in t.media.rglob("*") if p.is_file())
    assert result["input_sha256"] == {k: v["sha256"] for k, v in t.packs.items()}
    assert result["profile_sha256"] == t.manifest
    entries, split = SETUP["receive"](t.media, result["sha256"])
    assert result["part_bytes"] == split
    assert set(result["component_sha256"]) == set(result["payload_bytes"]) == set(entries)
    for role, original in t.packs.items():
        received, _ = SETUP["receive"](t.params[role], original["sha256"])
        for key, component in received.items():
            assert SETUP["material"](entries[key]) == SETUP["material"](component)
    return result


def test_detached_guide_and_exact_source_then_explicit_load(tmp_path, trial, monkeypatch):
    t = trial
    result = pack(t)
    original = t.receipt.read_bytes()
    bash(t.builder, PACK, builder=True, failure=True, **t.params)
    assert t.receipt.read_bytes() == original
    assert digest((t.media / "catalog.json").read_bytes()) == result["sha256"]
    assert result["versions"] == {"verify": 1, "saved-jobs": 5, "reporting": 2,
                                  "ghidra-reader": 1, "source-search": 6}
    # A changed transport split may change the catalog, never a component.
    other = invoke(*t.command, "--delivery", t.builder / "other", "--part-bytes", 8192,
                   "--verify-version", 1, launcher=COMPOSE)
    assert other["sha256"] != result["sha256"]
    assert other["component_sha256"] == result["component_sha256"]
    t.builder.rename(tmp_path / "sender unavailable")
    t.params["reader"].rename(tmp_path / "sender reader unavailable")
    monkeypatch.delenv("SENDER")
    monkeypatch.setenv("LOCAL_ID", "2" * 64)
    (tmp_path / os.environ["TAG"]).rename(tmp_path / "sender image")
    tools = Path(bash(t.home, DISCOVER + CHOOSE + APPROVE, media=t.media, receipt=t.receipt)[0])
    t.media.rename(t.home / "drive removed")
    bash(t.home, RETURN, tools=tools)
    verification = json.loads((tools / "verification.json").read_bytes())
    assert verification["status"] == "ok"
    assert verification["result"]["omitted"] == verification["result"]["other_active"] == []
    assert set(verification["result"]["checked"]) == result["versions"].keys() - {"verify"}
    active = json.loads((tools / "selection.json").read_bytes())["result"]["active"]
    assert {k: c["sha256"] for k, c in active.items()} == result["component_sha256"]
    verify = Path(active["verify"]["path"])
    assert (verify / "GUIDE.md").read_bytes() == GUIDE.read_bytes()
    assert digest((verify / "delivery_verify.py").read_bytes()) == result["verifier_sha256"]
    launcher, root = tools / "spt", tools / "components"
    start, sample, proof, *_ = blocks(Path(active["source-search"]["guide"]))
    replies = run(t.home, start + sample + proof, launcher, root)
    assert [json.loads(row)["status"] for row in replies[1:5]] == ["ok", "ok", "empty", "ok"]
    assert json.loads(replies[4])["result"]["records"][0]["line"] == 11
    assert not (tmp_path / "loads").exists()
    load = Path(active["ghidra-reader"]["path"]) / "scripts/reader_component.py"
    for expected in (True, False):
        receipt = subprocess.check_output([sys.executable, "-B", "-E", "-s", load, "load", "--engine", "podman",
                                           "--launcher", launcher, "--root", root], cwd=t.home, timeout=20)
        assert json.loads(receipt)["result"]["loaded"] is expected
    assert invoke("status", "--root", root, launcher=launcher)["active"] == active


@pytest.mark.parametrize("trial", ["recovery"], indirect=True)
def test_recovery_reader_and_smaller_selection_then_checked_update(tmp_path, trial):
    t = trial
    result = pack(t)
    assert result["versions"]["ghidra-reader"] == 3
    # The smaller selection need not have access to any reader image parts.
    slim = Path(bash(t.home, FILES, builder=True, output=t.media, receipt=t.receipt)[0])
    assert not (slim / "parts/ghidra-reader").exists()
    assert result["file_only_bytes"] == sum(p.stat().st_size for p in slim.rglob("*") if p.is_file())
    assert result["file_only_bytes"] + result["payload_bytes"]["ghidra-reader"] == result["transfer_bytes"]
    start = DISCOVER + CHOOSE.replace("saved-jobs source-search ghidra-reader", "source-search") + APPROVE
    tools = Path(bash(t.home, start, media=slim, receipt=t.receipt)[0])
    slim.rename(t.home / "file drive removed")
    bash(t.home, RETURN.replace("selection=()", "selection=(--select source-search)"), tools=tools)
    verification = json.loads((tools / "verification.json").read_bytes())
    assert verification["status"] == "ok"
    assert set(verification["result"]["checked"]) == {"source-search"}
    assert verification["result"]["omitted"] == ["ghidra-reader", "reporting", "saved-jobs"]
    assert set(json.loads((tools / "selection.json").read_bytes())["result"]["active"]) == {"verify", "source-search"}

    # Simulate an older client with the same prerequisite. Never relabel the new payload.
    old = t.builder / "old"
    prior = old / "saved-jobs"
    prior.mkdir(parents=True)
    (prior / "guide.md").write_text("Synthetic earlier client.")
    (prior / "SHA256SUMS").write_text(digest((prior / "guide.md").read_bytes()) + "  guide.md\n")
    saved = Path(t.packs["saved"]["delivery"]).parent / "source"
    descriptors = json.loads((saved / "components.json").read_bytes())
    descriptors["saved-jobs"] = entry(4, reporting=2)
    (old / "components.json").write_text(json.dumps(descriptors))
    shutil.copytree(saved / "reporting", old / "reporting")
    original = invoke("pack", old, t.builder / "prior")
    root = t.home / "older installation"
    before = apply(select("init", root, [original["delivery"], "--sha256", original["sha256"]], "saved-jobs"))
    change = t.home / "change"
    change.mkdir()
    shutil.copyfile(t.media / "catalog.json", change / "full-catalog.json")
    shutil.copytree(t.client["delivery"], change / "client")
    t.media.rename(t.home / "full drive removed")
    t.builder.rename(tmp_path / "sender detached")
    env = dict(launcher=tools / "spt", launcher_sha=result["launcher_sha256"], change=change,
               root=root, client_sha=t.client["sha256"], new="5", full_sha=result["sha256"])
    visit = Path(bash(t.home, CHANGE + UPDATE, **env)[0])
    change.rename(t.home / "update removed")
    after = json.loads((visit / "after.json").read_bytes())["result"]["active"]
    assert after["reporting"] == before["active"]["reporting"]
    assert after["saved-jobs"]["sha256"] == result["component_sha256"]["saved-jobs"]
    bash(t.home, 'set -euo pipefail\nspt=(python3.12 -I "$launcher")\n' + UNDO + RESTORE, visit=visit, **env)
    assert invoke("status", "--root", root, launcher=env["launcher"])["active"] == before["active"]


def test_rejects_bad_inputs_without_publishing_or_executing(tmp_path, trial):
    t = trial
    args = [*t.command, "--delivery", t.media, "--verify-version", 1]

    def refuse(code, request=None):
        before = set(t.home.iterdir())
        invoke(*(args if request is None else request), error=code, launcher=COMPOSE)
        assert set(t.home.iterdir()) == before and not t.media.exists()

    refuse("USAGE", [*args, "--reader", t.params["source"]])
    refuse("USAGE", [*args, "--part-bytes", 0])
    refuse("TOO_MANY_PARTS", [*args, "--part-bytes", 1])
    refuse("USAGE", [*args[:-1], 2**31])
    for role in t.packs:
        pos = args.index(f"--{role}-sha256") + 1
        refuse("TRUST_REQUIRED", [*args[:pos], "unknown", *args[pos+1:]])
        refuse("WRONG_CATALOG", [*args[:pos], "0" * 64, *args[pos+1:]])
    sender = t.params["source"]
    refuse("OVERLAP", [*args[:-3], sender / "nested", *args[-2:]])
    marker = tmp_path / "untrusted launcher ran"
    launcher = sender / "spt"
    launcher.write_text(f"from pathlib import Path\nPath({str(marker)!r}).touch()\n")
    refuse("WRONG_LAUNCHER")
    assert not marker.exists()
    shutil.copyfile(CLI, launcher)
    part = sender / "parts/source-search/000000.000000"
    raw = part.read_bytes()
    part.write_bytes(b"!" + raw[1:])
    refuse("DAMAGED_PART")
    part.rename(tmp_path / "missing")
    refuse("MISSING_PART")
    part.symlink_to(tmp_path / "missing")
    refuse("UNSAFE_PATH")
    part.unlink()
    part.write_bytes(raw)
    # Even an approved catalog with valid part hashes must match each complete file.
    source = sender / "catalog.json"
    original = source.read_bytes()
    data = json.loads(original)
    data["components"]["source-search"]["files"]["meter.bundle"]["sha256"] = "0" * 64
    source.write_text(json.dumps(data))
    pos = args.index("--source-sha256") + 1
    refuse("BAD_FILE", [*args[:pos], digest(source.read_bytes()), *args[pos+1:]])
    source.write_bytes(original)
    saved = t.params["saved"] / "catalog.json"
    original = saved.read_bytes()
    for field, value in (("version", 3), ("title", "other job"), ("requires", {})):
        data = json.loads(original)
        data["components"]["saved-jobs"][field] = value
        saved.write_text(json.dumps(data))
        pos = args.index("--saved-sha256") + 1
        refuse("WRONG_COMPONENT", [*args[:pos], digest(saved.read_bytes()), *args[pos+1:]])
    saved.write_bytes(original)
    t.media.mkdir()
    inode = t.media.stat().st_ino
    invoke(*args, error="NEW_DELIVERY", launcher=COMPOSE)
    assert t.media.stat().st_ino == inode and not list(t.media.iterdir())


def test_invalid_sender_file_list_has_a_structured_error(tmp_path, trial, monkeypatch, capsys):
    t = trial
    tree = tmp_path / "malformed reader source"
    (tree / "commands").mkdir(parents=True)
    (tree / "commands/saved_search.files").write_text("commands/../other.py\n")
    monkeypatch.setattr(reader_component, "ROOT", tree)
    args = [COMPOSE, *t.command, "--delivery", t.media, "--verify-version", "1", "--json"]
    monkeypatch.setattr(sys, "argv", list(map(str, args)))
    capsys.readouterr()
    assert research_delivery.main() == 1
    output = capsys.readouterr()
    data = json.loads(output.out)
    assert not output.err and data["status"] == "error" and data["result"] is None
    assert data["error"]["code"] == "INVALID_READER" and not t.media.exists()
