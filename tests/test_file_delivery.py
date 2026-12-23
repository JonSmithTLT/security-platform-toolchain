"""Exercise the transferable file CLI. Only the Linux receiver trial installs real wheels."""

import json
import posixpath
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import wheel_profile
from test_component_setup import ROOT, SETUP, apply, digest, invoke, select
from test_research_delivery import bash
from test_source_component import blocks
from test_wheel_profile import approve, supply


RUNNER = ROOT / "scripts/file_jobs.py"
PACK = ROOT / "scripts/file_job_pack.py"
GUIDE = ROOT / "docs/tasks/file-jobs.md"
(DISCOVER, CHOOSE, INSTALL, RETURN, PIPELINE, PREVIEW, ADD,
 UPDATE_PREVIEW, UPDATE, UNDO_PREVIEW, UNDO, SEND) = blocks(GUIDE)
LEGACY = {"documents", "source-diff", "report-convert", "qa-checks"}
NEW = {"report-directory", "candidate-lookup", "file-inventory"}


def cli(script, *args, error=None, flags=()):
    proc = subprocess.run([sys.executable, "-I", "-B", *flags, script, *args],
                          text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=20)
    assert not proc.stderr, proc
    reply = json.loads(proc.stdout)
    if error:
        assert proc.returncode and reply["status"] == "error" and reply["result"] is None
        assert reply["error"]["code"] == error, reply
    else:
        assert proc.returncode == 0 and reply["status"] == "ok" and reply["error"] is None, reply
        return reply["result"]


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
        "roles=(documents report-convert source-diff qa-checks report-directory candidate-lookup file-inventory)", f"roles=({role})")
    bash(home, command, builder=True, delivery=media, receipt=receipt, **sender)
    result = json.loads(receipt.read_bytes())["result"]
    assert result["sha256"] == digest((media / "catalog.json").read_bytes())
    assert result["start_sha256"] == digest(GUIDE.read_bytes()) == digest((media / "START-HERE.md").read_bytes())
    assert result["runner_sha256"] == digest(RUNNER.read_bytes())
    assert result["launcher_sha256"] == digest((media / "spt").read_bytes())
    assert result["transfer_bytes"] == sum(p.stat().st_size for p in media.rglob("*") if p.is_file())
    assert result["profile_sha256"] == sender["digest"]
    roles = LEGACY | NEW if role == "all" else {role}
    assert result["tasks"].keys() == roles
    versions = {name: {"report-directory": 4}.get(name, 2) for name in roles}
    assert result["versions"] == dict(versions, **{"job-output": 2, "reporting": 1})
    assert result["versions"].keys() == result["component_sha256"].keys()
    return media, receipt, result


def test_new_guides_link_only_to_files_in_their_own_component():
    roles = json.loads((ROOT / "catalog/file-jobs.json").read_bytes())["roles"]
    for name in NEW:
        shipped = {roles[name]["guide"], *roles[name]["files"]}
        for guide in (path for path in shipped if path.endswith(".md")):
            text = (ROOT / guide).read_text(encoding="utf-8")
            links = {posixpath.normpath(posixpath.join(posixpath.dirname(guide), link))
                     for link in re.findall(r"\]\(([^)#:]+)[^):]*\)", text)}
            assert links <= shipped, (name, guide, links - shipped)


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
    cli(*args, "eval", error="NOT_INSTALLED")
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
    worker = Path(active["report-convert"]["path"]) / "images/result-normalizers/result-normalizers.py"
    log = tmp_path / "sanitizer.log"
    log.write_text("/src/app/a.c:3:4: runtime error: division by zero\n", encoding="utf-8")
    subprocess.run(
        [sys.executable, "-I", "-B", worker, "--input", log, "--output", tmp_path / "result.json",
         "--summary-out", tmp_path / "summary.json", "--aggregate-out", tmp_path / "aggregate.json"],
        cwd=tmp_path, check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=20,
    )
    finding, = json.loads((tmp_path / "result.json").read_bytes())["findings"]
    assert finding["rule_id"] == "crash-arithmetic"


def test_upgrade_walkthrough_reuses_reporting_and_reverts_without_media(tmp_path, sender):
    # Synthetic old tasks pin runner 1. Use the actual reporting payload, just as the prior catalog did.
    media, receipt, bundle = pack(tmp_path, sender)
    entries, split = SETUP["receive"](media, bundle["sha256"])
    old = tmp_path / "prior source"
    prior = tmp_path / "prior kit"
    tools = tmp_path / "private install"
    tools.mkdir()
    root = tools / "components"
    SETUP["assemble"](media, "reporting", entries["reporting"], split, old / "reporting")
    spec = {"reporting": {key: entries["reporting"][key] for key in SETUP["FIELDS"]}}
    for name in ("job-output", "documents", "qa-checks"):
        spec[name] = dict(version=1, guide="prior.md", title="Prior " + name,
                          requires={"reporting" if name == "job-output" else "job-output": 1})
        (old / name).mkdir()
        (old / name / "prior.md").write_text("Original material.")
    (old / "components.json").write_text(json.dumps(spec))
    previous = invoke("pack", old, prior)
    original = apply(select("init", root, [prior, "--sha256", previous["sha256"]], "documents", "qa-checks"))
    baseline = original["active"]
    launcher = tools / "spt"
    shutil.copyfile(prior / "spt", launcher)
    saved = tools / "receipt.json"
    saved.write_text(json.dumps({"result": dict(launcher_sha256=previous["launcher_sha256"],
                                                profile_sha256=bundle["profile_sha256"],
                                                component_sha256={k: v["sha256"] for k, v in baseline.items()})}))
    delta = tmp_path / "task update"
    delta.mkdir()
    for name in ("catalog.json", "START-HERE.md"):
        shutil.copyfile(media / name, delta / name)
    selected = NEW | {"documents", "qa-checks", "job-output"}
    for name in selected:
        shutil.copytree(media / "parts" / name, delta / "parts" / name)
    invoke(*select("update", root, [delta, "--sha256", bundle["sha256"]], "report-directory"),
           error="DEPENDENCY")
    env = dict(tools=tools, receipt=saved, root=root, media=delta, next_receipt=receipt, launcher=launcher)
    start = 'set -euo pipefail\nspt=(python3.11 -I "$launcher")\n'
    (delta / "START-HERE.md").write_text("other guide")
    bash(tmp_path, start + UPDATE_PREVIEW, failure=True, **env)
    assert invoke("status", "--root", root)["active"] == baseline
    shutil.copyfile(media / "START-HERE.md", delta / "START-HERE.md")
    lines = bash(tmp_path, start + UPDATE_PREVIEW + UPDATE + 'echo "$file_record"', **env)
    record = Path(lines[-1])
    delta.rename(tmp_path / "detached")
    assert (record / "START-HERE.md").read_bytes() == GUIDE.read_bytes()
    result = invoke("status", "--root", root)["active"]
    assert result.keys() == selected | {"reporting"}
    assert result["reporting"] == baseline["reporting"]
    runner = Path(result["job-output"]["path"]) / "scripts/file_jobs.py"
    commands = cli(runner, "--root", root, "--launcher", launcher, "--receipt", record / "receipt.json", "list")
    assert set(commands["commands"]) == {"export", "index", "query", "eval", "validate", "candidates",
                                         "inventory", "verify"}
    bash(tmp_path, start + UNDO_PREVIEW + UNDO, file_record=record, **env)
    assert invoke("status", "--root", root)["active"] == baseline


def test_reporting_is_identical_to_the_saved_jobs_delivery(tmp_path, sender):
    _, _, result = pack(tmp_path, sender)
    first = blocks(ROOT / "docs/tasks/saved-job-components.md")[0]
    lines = bash(tmp_path, first, builder=True, **sender)
    old = json.loads(lines[-2])["result"]
    entries, _ = SETUP["receive"](Path(lines[-1]), old["sha256"])
    material = SETUP["material"](entries["reporting"])
    assert result["component_sha256"]["reporting"] == digest(SETUP["encode"](material))


def test_reopen_without_media_then_detect_damage_in_scope(tmp_path, sender):
    media, receipt, result = pack(tmp_path, sender)
    root = tmp_path / "my jobs"
    launcher = tmp_path / "verified spt"
    shutil.copyfile(media / "spt", launcher)
    request = select("init", root, [media, "--sha256", result["sha256"]], "documents", "qa-checks")
    active = apply(request)["active"]
    media.rename(tmp_path / "disconnected")
    installed = Path(active["job-output"]["path"]) / "scripts/file_jobs.py"
    args = [installed, "--root", root, "--launcher", launcher, "--receipt", receipt]
    selected = cli(*args, "list")
    assert selected["mode"] == "installed" and not selected["reporting_versions_checked"]
    assert set(selected["commands"]) == {"export", "index", "query", "eval"}
    assert all(Path(row["guide"]).is_file() for row in selected["commands"].values())
    cli(installed, "list", error="USAGE")
    cli(*args, "diff", "--help", error="NOT_INSTALLED")
    Path(active["qa-checks"]["guide"]).write_text("changed")
    cli(*args, "list", error="DAMAGED_STATE")
    cli(*args, "eval", error="DAMAGED_STATE")
    # Input validation can still run for documents, before any real wheels are needed.
    cli(*args, "export", error="USAGE")
    cli(*args, "query", error="USAGE")
    launcher.write_text("changed")
    cli(*args, "list", error="TRUST_MISMATCH")


def test_independent_receipt_only_adds_the_reviewed_file_job(tmp_path, sender):
    media, receipt, result = pack(tmp_path, sender, "documents")
    extra, qa_receipt, approved = pack(tmp_path, sender, "qa-checks")
    root = tmp_path / "files"
    before = apply(select("init", root, [media, "--sha256", result["sha256"]], "documents"))["active"]
    target = tmp_path / "second transfer"
    target.mkdir()
    shutil.copyfile(extra / "catalog.json", target / "catalog.json")
    shutil.copytree(extra / "parts/qa-checks", target / "parts/qa-checks")
    launcher = tmp_path / "spt"
    shutil.copyfile(media / "spt", launcher)
    media.rename(tmp_path / "first detached")
    extra.rename(tmp_path / "second detached")
    runner = Path(before["job-output"]["path"]) / "scripts/file_jobs.py"
    options = dict(tools=tmp_path, receipt=receipt, launcher=launcher, runner=runner, root=root, media=target)
    step = 'set -euo pipefail\nspt=(python3.11 -I "$launcher")\n' + PREVIEW
    # Verify identity disagreement stops before any selection change.
    altered = json.loads(qa_receipt.read_bytes())
    altered["result"]["component_sha256"]["job-output"] = "0" * 64
    (tmp_path / "qa.json").write_text(json.dumps(altered))
    bash(tmp_path, step, failure=True, **options)
    assert not (tmp_path / "add.json").exists()
    shutil.copyfile(qa_receipt, tmp_path / "qa.json")
    # Use list with the metadata-only test wheels. The real receiver also runs check.
    bash(tmp_path, step + ADD.split("qa_jobs=(")[0], **options)
    after = invoke("status", "--root", root)["active"]
    assert after.keys() - before.keys() == {"qa-checks"}
    assert all(after[name] == before[name] for name in before)
    assert after["qa-checks"]["sha256"] == approved["component_sha256"]["qa-checks"]
    args = [runner, "--root", root, "--launcher", launcher, "--receipt"]
    assert set(cli(*args, receipt, "list")["commands"]) == {"export", "index", "query"}
    assert set(cli(*args, qa_receipt, "list")["commands"]) == {"eval"}
    plan = json.loads((tmp_path / "add.json").read_bytes())["result"]["plan_sha256"]
    invoke(*select("update", root, [target, "--sha256", approved["sha256"]], "qa-checks"),
           "--apply", plan, error="STALE_PLAN")
    assert apply(["rollback", "--root", root])["active"] == before
    cli(*args, qa_receipt, "eval", error="NOT_INSTALLED")


def test_reject_no_task_bad_profile_and_existing_destination(tmp_path, sender):
    media, receipt, result = pack(tmp_path, sender, "documents")
    root = tmp_path / "state"
    active = apply(select("init", root, [media, "--sha256", result["sha256"]], "job-output"))["active"]
    runner = Path(active["job-output"]["path"]) / "scripts/file_jobs.py"
    cli(runner, "--root", root, "--launcher", media / "spt", "--receipt", receipt,
        "check", error="NO_SELECTED_JOB")
    new = tmp_path / "new"
    args = [PACK, "--profile", sender["folder"], "--manifest-sha256", sender["digest"]]
    cli(*args, "--delivery", new, "--select", "job-output", error="SELECTION")
    cli(*args, "--delivery", new, "--select", "documents", "documents", error="SELECTION")
    cli(*args, "--delivery", media, "--select", "documents", error="NEW_DELIVERY")
    cli(*args[:-1], "0" * 64, "--delivery", new, "--select", "documents", error="INVALID_SOURCE")
    assert not new.exists() and digest((media / "catalog.json").read_bytes()) == result["sha256"]


@pytest.mark.parametrize("field", ["launcher_sha256", "start_sha256"])
def test_guide_stops_before_launch_for_missing_receipt_digest(tmp_path, sender, field):
    media, receipt, _ = pack(tmp_path, sender, "qa-checks")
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


def test_pipeline_requires_a_real_cited_hit(tmp_path):
    source = tmp_path / "notes"
    source.write_text("The copper ferry arrives on Friday.\n")
    script = ROOT / "examples/file-jobs/documents.sh"

    def run(name, phrase):
        return subprocess.run(["bash", script, tmp_path / name, source, "notes", "001",
                               phrase, sys.executable, "-I", "-B", RUNNER],
                              text=True, capture_output=True, timeout=30)

    hit = run("site", "copper")
    assert hit.returncode == 0, hit
    record, = json.loads(hit.stdout)["result"]["records"]
    assert record["dataset_version"] == "001" and record["text"] == source.read_text().strip()
    assert record["source_path"] == str(source)
    assert run("site", "missing").returncode != 0
    miss = run("retry", "missing")
    assert miss.returncode != 0 and not miss.stdout and "No verified hit" in miss.stderr
    assert (tmp_path / "site/query.json").read_text() == hit.stdout
