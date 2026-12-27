"""Exercise the transferable file CLI. Only the Linux receiver trial installs real wheels."""

import json
import posixpath
import re
import shutil
import subprocess
import sys
from pathlib import Path

import answers
import pytest

from scripts import wheel_profile
from test_component_setup import ROOT, apply, bash, blocks, digest, invoke, select
from test_wheel_profile import approve, supply


RUNNER = ROOT / "scripts/file_jobs.py"
PACK = ROOT / "scripts/file_job_pack.py"
GUIDE = ROOT / "docs/tasks/file-jobs.md"
DISCOVER, CHOOSE, INSTALL, RETURN, PREVIEW, ADD, WHEELS, SEND = blocks(GUIDE)
ROLES = {"report-convert", "source-diff", "report-directory", "file-inventory"}


def cli(script, *args, error=None, flags=()):
    proc = subprocess.run([sys.executable, "-I", "-B", *flags, script, *args],
                          text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=20)
    assert not proc.stderr, proc
    reply = json.loads(proc.stdout)
    if script != PACK:  # the pack is made with the setup program, which has answers of its own
        answers.check(reply)
    if error:
        assert proc.returncode and reply["status"] == "error" and reply["result" if script == PACK else "data"] is None
        assert reply["error"]["code"] == error, reply
    else:
        assert proc.returncode == 0 and reply["status"] == "ok" and reply["error"] is None, reply
        return reply["result" if script == PACK else "data"]


@pytest.fixture
def sender(tmp_path):
    wheels, _ = supply(tmp_path, "core-python")
    profile = tmp_path / "profile"
    sha = wheel_profile.assemble("reporting", wheels.parent, profile, approve(wheels))
    return dict(verify_py=sys.executable, folder=profile, digest=sha)


def pack(home, sender, role="all"):
    media = home / f"{role} incoming"
    receipt = home / f"{role}.json"
    command = SEND if role == "all" else SEND.replace(
        "roles=(report-convert source-diff report-directory file-inventory)", f"roles=({role})")
    bash(home, command, builder=True, delivery=media, receipt=receipt, **sender)
    result = json.loads(receipt.read_bytes())["result"]
    assert result["sha256"] == digest((media / "catalog.json").read_bytes())
    assert result["start_sha256"] == digest(GUIDE.read_bytes()) == digest((media / "START-HERE.md").read_bytes())
    assert result["runner_sha256"] == digest(RUNNER.read_bytes())
    assert result["launcher_sha256"] == digest((media / "spt").read_bytes())
    assert result["transfer_bytes"] == sum(p.stat().st_size for p in media.rglob("*") if p.is_file())
    assert result["profile_sha256"] == sender["digest"]
    roles = ROLES if role == "all" else {role}
    assert result["tasks"].keys() == roles
    versions = {name: {"report-directory": 17, "report-convert": 10}.get(name, 7) for name in roles}
    assert result["versions"] == dict(versions, **{"job-output": 7, "reporting": 5})
    assert result["versions"].keys() == result["component_sha256"].keys()
    return media, receipt, result


def test_guides_link_only_to_files_in_their_own_component():
    roles = json.loads((ROOT / "catalog/file-jobs.json").read_bytes())["roles"]
    for name in ("report-directory", "file-inventory"):
        shipped = {roles[name]["guide"], *roles[name]["files"]}
        for guide in (path for path in shipped if path.endswith(".md")):
            text = (ROOT / guide).read_text(encoding="utf-8")
            links = {posixpath.normpath(posixpath.join(posixpath.dirname(guide), link))
                     for link in re.findall(r"\]\(([^)#:]+)[^):]*\)", text)}
            assert links <= shipped, (name, guide, links - shipped)


def test_the_fetch_step_sets_what_the_send_step_needs():
    needed = set(re.findall(r"\$\{(\w+):\?\}", SEND))
    assert needed == {"verify_py", "folder", "digest", "delivery", "receipt"}
    assert not [name for name in needed if not re.search(rf"^{name}=", WHEELS, re.MULTILINE)]


def test_command_map_is_scoped_to_approved_task_bytes(tmp_path, sender):
    media, receipt, bundle = pack(tmp_path, sender, "report-directory")
    root = tmp_path / "components"
    active = apply(select("init", root, [media, "--sha256", bundle["sha256"]], "report-directory"))["active"]
    validator = Path(active["report-directory"]["path"])
    shared = Path(active["reporting"]["path"])
    schemas = {item.name for base in (validator, shared) for item in (base / "schemas").glob("*.schema.json")}
    assert schemas == {p.name for p in (ROOT / "schemas").glob("*.schema.json")}
    runner = Path(active["job-output"]["path"]) / "scripts/file_jobs.py"
    args = [runner, "--root", root, "--receipt", receipt, "--launcher", media / "spt"]
    assert cli(*args, "list")["commands"].keys() == {"validate"}
    cli(*args, "convert", error="NOT_INSTALLED")
    cli(*args, "typo", error="USAGE")
    original = receipt.read_bytes()
    for field, replacement in [("module", "scripts/check_smoke_job.py"), ("commands", {"check": "sample"}),
                               ("commands", {"validate": "other"}), ("guide", "LICENSE")]:
        altered = json.loads(original)
        altered["result"]["tasks"]["report-directory"][field] = replacement
        receipt.write_text(json.dumps(altered))
        cli(*args, "list", error="TRUST_MISMATCH")
    altered = json.loads(original)
    altered["result"]["tasks"] = {}
    receipt.write_text(json.dumps(altered))
    cli(*args, "list", error="TRUST_MISMATCH")
    receipt.write_bytes(original)
    (validator / "command-map.json").write_bytes(b"{}\n")
    cli(*args, "validate", error="DAMAGED_STATE")


def test_installed_conversion_has_all_it_needs_to_read_a_crash_log(tmp_path, sender):
    media, _receipt, bundle = pack(tmp_path, sender, "report-convert")
    active = apply(select("init", tmp_path / "components", [media, "--sha256", bundle["sha256"]], "report-convert"))["active"]
    worker = Path(active["report-convert"]["path"]) / "commands/file_jobs/workers/result-normalizers.py"
    log = tmp_path / "sanitizer.log"
    log.write_text("/src/app/a.c:3:4: runtime error: division by zero\n", encoding="utf-8")
    subprocess.run(
        [sys.executable, "-I", "-B", worker, "--input", log, "--output", tmp_path / "result.json",
         "--summary-out", tmp_path / "summary.json", "--aggregate-out", tmp_path / "aggregate.json"],
        cwd=tmp_path, check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=20,
    )
    finding, = json.loads((tmp_path / "result.json").read_bytes())["findings"]
    assert finding["rule_id"] == "crash-arithmetic"


def test_new_installation_beside_an_earlier_one_leaves_it_usable(tmp_path, sender):
    """The guide moves to new wheels in a new root. The earlier root and its launcher stay the way back."""
    media, _, bundle = pack(tmp_path, sender)
    old = tmp_path / "prior source"
    spec = {}
    for name, needs in (("reporting", {}), ("job-output", {"reporting": 1}), ("report-convert", {"job-output": 2})):
        spec[name] = dict(version=2 if needs else 1, guide="prior.md", title="Prior " + name, requires=needs)
        (old / name).mkdir(parents=True)
        (old / name / "prior.md").write_text("Original material.")
    (old / "components.json").write_text(json.dumps(spec))
    previous = invoke("pack", old, tmp_path / "prior kit")
    before = apply(select("init", tmp_path / "old tools", [previous["delivery"], "--sha256", previous["sha256"]],
                          "report-convert"))["active"]
    fresh = [media, "--sha256", bundle["sha256"]]
    after = apply(select("init", tmp_path / "new tools", fresh, "report-convert", "source-diff"))["active"]
    assert {name: row["version"] for name, row in after.items()} == {
        "reporting": 5, "job-output": 7, "report-convert": 10, "source-diff": 7}
    assert invoke("status", "--root", tmp_path / "old tools")["active"] == before
    # Whoever updates the old root instead changes all of it at once, and can review a rollback.
    changed = apply(select("update", tmp_path / "old tools", fresh, "report-convert"))["active"]
    assert changed == {name: dict(after[name], path=changed[name]["path"], guide=changed[name]["guide"])
                       for name in before}
    assert apply(["rollback", "--root", tmp_path / "old tools"])["active"] == before


def test_reopen_without_media_then_detect_damage_in_scope(tmp_path, sender):
    media, receipt, result = pack(tmp_path, sender)
    root = tmp_path / "my jobs"
    launcher = tmp_path / "verified spt"
    shutil.copyfile(media / "spt", launcher)
    request = select("init", root, [media, "--sha256", result["sha256"]], "report-convert", "source-diff")
    active = apply(request)["active"]
    media.rename(tmp_path / "disconnected")
    installed = Path(active["job-output"]["path"]) / "scripts/file_jobs.py"
    args = [installed, "--root", root, "--launcher", launcher, "--receipt", receipt]
    selected = cli(*args, "list")
    assert selected["mode"] == "installed" and not selected["reporting_versions_checked"]
    assert set(selected["commands"]) == {"convert", "diff"}
    assert all(Path(row["guide"]).is_file() for row in selected["commands"].values())
    cli(installed, "list", error="USAGE")
    cli(*args, "validate", "--help", error="NOT_INSTALLED")
    Path(active["source-diff"]["guide"]).write_text("changed")
    cli(*args, "list", error="DAMAGED_STATE")
    cli(*args, "diff", error="DAMAGED_STATE")
    # Input validation can still run for the conversion, before any real wheels are needed.
    cli(*args, "convert", error="USAGE")
    launcher.write_text("changed")
    cli(*args, "list", error="TRUST_MISMATCH")


def test_independent_receipt_only_adds_the_reviewed_file_job(tmp_path, sender):
    media, receipt, result = pack(tmp_path, sender, "report-convert")
    extra, added_receipt, approved = pack(tmp_path, sender, "file-inventory")
    root = tmp_path / "files"
    before = apply(select("init", root, [media, "--sha256", result["sha256"]], "report-convert"))["active"]
    target = tmp_path / "second transfer"
    target.mkdir()
    shutil.copyfile(extra / "catalog.json", target / "catalog.json")
    shutil.copytree(extra / "parts/file-inventory", target / "parts/file-inventory")
    launcher = tmp_path / "spt"
    shutil.copyfile(media / "spt", launcher)
    media.rename(tmp_path / "first detached")
    extra.rename(tmp_path / "second detached")
    runner = Path(before["job-output"]["path"]) / "scripts/file_jobs.py"
    options = dict(tools=tmp_path, receipt=receipt, launcher=launcher, runner=runner, root=root, media=target)
    step = 'set -euo pipefail\nspt=(python3.12 -I "$launcher")\n' + PREVIEW
    # Verify identity disagreement stops before any selection change.
    altered = json.loads(added_receipt.read_bytes())
    altered["result"]["component_sha256"]["job-output"] = "0" * 64
    (tmp_path / "added.json").write_text(json.dumps(altered))
    bash(tmp_path, step, failure=True, **options)
    assert not (tmp_path / "add.json").exists()
    shutil.copyfile(added_receipt, tmp_path / "added.json")
    # Use list with the metadata-only test wheels. The real receiver also runs check.
    bash(tmp_path, step + ADD.split("added_jobs=(")[0], **options)
    after = invoke("status", "--root", root)["active"]
    assert after.keys() - before.keys() == {"file-inventory"}
    assert all(after[name] == before[name] for name in before)
    assert after["file-inventory"]["sha256"] == approved["component_sha256"]["file-inventory"]
    args = [runner, "--root", root, "--launcher", launcher, "--receipt"]
    assert set(cli(*args, receipt, "list")["commands"]) == {"convert"}
    assert set(cli(*args, added_receipt, "list")["commands"]) == {"inventory", "verify"}
    plan = json.loads((tmp_path / "add.json").read_bytes())["result"]["plan_sha256"]
    invoke(*select("update", root, [target, "--sha256", approved["sha256"]], "file-inventory"),
           "--apply", plan, error="STALE_PLAN")
    assert apply(["rollback", "--root", root])["active"] == before
    cli(*args, added_receipt, "verify", error="NOT_INSTALLED")


def test_reject_no_task_bad_profile_and_existing_destination(tmp_path, sender):
    media, receipt, result = pack(tmp_path, sender, "report-convert")
    root = tmp_path / "state"
    active = apply(select("init", root, [media, "--sha256", result["sha256"]], "job-output"))["active"]
    runner = Path(active["job-output"]["path"]) / "scripts/file_jobs.py"
    cli(runner, "--root", root, "--launcher", media / "spt", "--receipt", receipt,
        "check", error="NO_SELECTED_JOB")
    new = tmp_path / "new"
    args = [PACK, "--profile", sender["folder"], "--manifest-sha256", sender["digest"]]
    cli(*args, "--delivery", new, "--select", "job-output", error="SELECTION")
    cli(*args, "--delivery", new, "--select", "report-convert", "report-convert", error="SELECTION")
    cli(*args, "--delivery", media, "--select", "report-convert", error="NEW_DELIVERY")
    cli(*args[:-1], "0" * 64, "--delivery", new, "--select", "report-convert", error="INVALID_SOURCE")
    assert not new.exists() and digest((media / "catalog.json").read_bytes()) == result["sha256"]


@pytest.mark.parametrize("field", ["launcher_sha256", "start_sha256"])
def test_guide_stops_before_launch_for_missing_receipt_digest(tmp_path, sender, field):
    media, receipt, _ = pack(tmp_path, sender, "source-diff")
    data = json.loads(receipt.read_bytes())
    del data["result"][field]
    receipt.write_text(json.dumps(data))
    (media / "spt").write_text("open('unexpected', 'w').close()")
    bash(tmp_path, DISCOVER, failure=True, media=media, receipt=receipt)
    assert not (tmp_path / "unexpected").exists()


def test_cli_rejects_link_loop_blank_and_missing_validation_before_writing(tmp_path):
    out = tmp_path / "job"
    link = tmp_path / "loop"
    link.symlink_to(link)
    for source, reason in [(link, "UNSAFE_PATH"), ("   ", "USAGE")]:
        cli(RUNNER, "diff", "--input", source, "--artifacts", out, error=reason)
    cli(RUNNER, "diff", "--input", "one", "--input", "two", "--artifacts", out, error="USAGE")
    cli(RUNNER, "diff", "--input", tmp_path / "files", "--artifacts", out, flags=["-S"], error="RUNTIME")
    assert not out.exists()
