"""Verify the pilot from installed files after removing access to its sender."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from scripts import delivery_verify as verifier
from test_component_setup import SETUP, apply, digest, entry, invoke, package, prepare, select


def install(tmp_path, *selected, mutate=None):
    specs = {"reporting": entry(), "saved-jobs": entry(4, reporting=1),
             "source-search": entry(), "ghidra-reader": entry(3)}
    src = prepare(tmp_path / "source", specs)
    # Use spt material identities from real parts, with a different split on transfer.
    stage = tmp_path / "original"
    receipt = invoke("pack", src, stage, "--part-bytes", 5)
    items, _ = SETUP["receive"](stage, receipt["sha256"])
    materials = {name: SETUP["material"](row) for name, row in items.items()}
    evidence = src / "verify"
    evidence.mkdir()
    verifier.write_evidence(evidence, materials)
    (evidence / "guide.md").write_text("Use the approved receipt.")
    if mutate:
        mutate(evidence)
    specs["verify"] = entry(9)
    (src / "components.json").write_text(json.dumps(specs))
    media = tmp_path / "drive"
    receipt = invoke("pack", src, media, "--part-bytes", 4096)
    root = tmp_path / "private root"
    launcher = tmp_path / "retained launcher"
    shutil.copyfile(media / "spt", launcher)
    args = select("init", root, [media, "--sha256", receipt["sha256"]], "verify", *(selected or materials))
    active = apply(args)["active"]
    media.rename(tmp_path / "detached")
    folder = Path(active["verify"]["path"])
    return SimpleNamespace(script=folder / "delivery_verify.py", folder=folder, launcher=launcher,
                           root=root, active=active, materials=materials,
                           args=["--root", root, "--launcher", launcher, "--launcher-sha256",
                                 receipt["launcher_sha256"], "--verify-sha256", active["verify"]["sha256"]])


def test_evidence_and_detached_comparison(tmp_path):
    t = install(tmp_path)
    expected = {"format": "spt.research-inventory/1", "components": t.materials}
    assert json.loads((t.folder / "inventory.json").read_bytes()) == expected
    bom = json.loads((t.folder / "bom.cdx.json").read_bytes())
    assert (bom["bomFormat"], bom["specVersion"], bom["version"]) == ("CycloneDX", "1.5", 1)
    assert {item["name"] for item in bom["components"]} == t.materials.keys()
    result = invoke(*t.args, launcher=t.script)
    assert result["checked"].keys() == t.materials.keys()
    assert result["omitted"] == result["other_active"] == []
    for item in bom["components"]:
        name = item["name"]
        material = t.materials[name]
        files = material["files"]
        assert item["version"] == str(material["version"])
        assert {f["name"]: f["hashes"] for f in item["components"]} == {
            path: [{"alg": "SHA-256", "content": row["sha256"]}] for path, row in files.items()}
        assert result["checked"][name] == dict(version=material["version"], files=len(files),
                                               bytes=sum(f["bytes"] for f in files.values()),
                                               sha256=digest(SETUP["encode"](material)))
    assert "verify" not in result["checked"]
    assert invoke("status", "--root", t.root, launcher=t.launcher)["active"] == t.active


def test_subset_cannot_certify_absent_roles(tmp_path):
    t = install(tmp_path, "saved-jobs", "source-search")
    invoke(*t.args, launcher=t.script, error="MISSING_COMPONENT")
    args = [*t.args, "--select", "verify", "saved-jobs"]
    result = invoke(*args, launcher=t.script)
    assert set(result["checked"]) == {"reporting", "saved-jobs"}
    assert result["omitted"] == ["ghidra-reader", "source-search"]
    assert result["other_active"] == ["source-search"]
    out = subprocess.check_output([sys.executable, "-I", t.script, *args], text=True, timeout=15)
    assert "Omitted from comparison  ghidra-reader, source-search" in out
    invoke(*t.args, "--select", "verify", launcher=t.script, error="SELECTION")
    invoke(*t.args, "--select", "unknown", launcher=t.script, error="SELECTION")
    invoke(*args, "--select", "source-search", launcher=t.script, error="USAGE")


def test_independent_trust_checks_and_active_script(tmp_path):
    t = install(tmp_path)
    invoke(*t.args[:-1], "0" * 64, launcher=t.script, error="WRONG_INVENTORY")
    invoke(*t.args[:-1], "invalid", launcher=t.script, error="USAGE")
    elsewhere = tmp_path / "copy.py"
    shutil.copyfile(t.script, elsewhere)
    invoke(*t.args, launcher=elsewhere, error="INACTIVE_VERIFIER")
    marker = tmp_path / "unexpected"
    t.launcher.write_text(f"open({str(marker)!r}, 'x').close()\n")
    invoke(*t.args, launcher=t.script, error="WRONG_LAUNCHER")
    assert not marker.exists()
    link = tmp_path / "link"
    link.symlink_to(t.launcher)
    invoke(*t.args[:3], link, *t.args[4:], launcher=t.script, error="UNSAFE_PATH")


def test_damaged_payloads_and_inventory_are_rejected(tmp_path):
    t = install(tmp_path)
    guide = Path(t.active["source-search"]["guide"])
    original = guide.read_bytes()
    guide.write_bytes(b"!" + original[1:])
    invoke(*t.args, launcher=t.script, error="DAMAGED_STATE")
    guide.write_bytes(original)
    (t.folder / "inventory.json").unlink()
    invoke(*t.args, launcher=t.script, error="DAMAGED_STATE")


def test_inconsistent_bom_in_an_otherwise_valid_installation(tmp_path):
    t = install(tmp_path, mutate=lambda folder: (folder / "bom.cdx.json").write_text("{}"))
    invoke(*t.args, launcher=t.script, error="INVALID_EVIDENCE")


def test_valid_client_update_invalidates_old_claim_until_rollback(tmp_path):
    t = install(tmp_path)
    update = tmp_path / "new"
    update.mkdir()
    media = package(update, {"saved-jobs": entry(5, reporting=1)}, split=8192)
    apply(select("update", t.root, media, "saved-jobs"))
    invoke(*t.args, launcher=t.script, error="INVENTORY_MISMATCH")
    result = invoke(*t.args, "--select", "source-search", launcher=t.script)
    assert "saved-jobs" in result["omitted"]
    undo = apply(["rollback", "--root", t.root])
    assert undo["active"] == t.active
    assert invoke(*t.args, launcher=t.script)["checked"]["saved-jobs"]["version"] == 4
