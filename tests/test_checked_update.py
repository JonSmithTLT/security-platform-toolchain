"""Exercise the separate, receipt-bound update path with tiny offline components."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from test_component_setup import CLI, ROOT, apply, digest, entry, invoke, prepare, select


CLIENT = "saved-jobs"


def pack(folder, revision, *, full, split, indirect=False, changed=None):
    folder.mkdir()
    entries = {CLIENT: entry(revision, reporting=1)}
    if full:
        entries["reporting"] = entry(base=1) if indirect else entry()
        if indirect:
            entries["base"] = entry()
    source = prepare(folder / "source", entries)
    for name in entries:
        license_bytes = b"Example\r\n" if name == changed else b"Example\n"
        (source / name / "LICENSE").write_bytes(license_bytes)
    client = source / CLIENT
    (client / "guide.md").write_text(f"Check revision {revision}.\n")
    sums = "".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in sorted(client.iterdir()))
    (client / "SHA256SUMS").write_text(sums)
    dest = folder / "delivery"
    receipt = invoke("pack", source, dest, "--part-bytes", split)
    return [dest, "--sha256", receipt["sha256"]]


def trial(tmp_path, *, indirect=False, changed=None):
    sender = tmp_path / "sender"
    sender.mkdir()
    old = pack(sender / "old", 3, full=True, split=23, indirect=indirect, changed=changed)
    full = pack(sender / "full", 4, full=True, split=31, indirect=indirect)
    client = pack(sender / "client", 4, full=False, split=17)
    root = tmp_path / "installed files"
    before = apply(select("init", root, old, CLIENT))
    reference = tmp_path / "full catalog.json"
    shutil.copyfile(full[0] / "catalog.json", reference)
    request = select("update-checked", root, client, CLIENT) + [
        "--reference", reference, "--reference-sha256", full[-1]]
    return SimpleNamespace(root=root, before=before, sender=sender, old=old, full=full,
                           client=client, reference=reference, request=request)


def inventory(root):
    return {p.relative_to(root): p.read_bytes() if p.is_file() else None for p in root.rglob("*")}


def refused(t, code, args=None, **kwargs):
    before = inventory(t.root)
    invoke(*(t.request if args is None else args), error=code, **kwargs)
    assert inventory(t.root) == before


def test_guide_on_detached_receiver_then_rollback(tmp_path):
    t = trial(tmp_path)
    guide = (ROOT / "docs/tasks/checked-update.md").read_text(encoding="utf-8")
    check, copy, preview, confirm, reopen = re.findall(r"^```bash\n(.*?)^```$", guide, re.M | re.S)
    approved = dict(full_sha=t.full[-1], client_sha=t.client[-1], launcher_sha=digest(CLI.read_bytes()), new="4")

    def bash(home, script, **values):
        env = dict(PATH=os.environ["PATH"], HOME=str(home), TMPDIR=str(home), **approved, **values)
        proc = subprocess.run(["bash", "--noprofile", "--norc", "-c", script], cwd=home,
                              env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25)
        assert proc.returncode == 0, proc
        return proc.stdout.splitlines()

    staged = bash(t.sender, check + copy, full=t.full[0], upgrade=t.client[0], checked_launcher=CLI)[-1]
    home = tmp_path / "receiver"
    home.mkdir()
    media = shutil.copytree(staged, home / "incoming")
    assert {p.name for p in (media / "client/parts").iterdir()} == {CLIENT}
    t.sender.rename(tmp_path / "sender offline")
    visit = Path(bash(home, preview + confirm, root=t.root, media=media)[0])
    plan = json.loads((visit / "preview.json").read_bytes())["result"]
    assert plan["catalog_sha256"] == approved["client_sha"]
    assert plan["reference_sha256"] == approved["full_sha"]
    assert plan["launcher_sha256"] == approved["launcher_sha"]
    assert plan["changes"] == {CLIENT: [3, 4]}
    media.rename(tmp_path / "drive removed")
    bash(home, reopen, root=t.root, visit=visit)
    launcher = visit / "spt"
    active = invoke("status", "--root", t.root, launcher=launcher)["active"]
    assert active["reporting"] == t.before["active"]["reporting"]
    assert Path(active[CLIENT]["guide"]).read_text() == "Check revision 4.\n"
    rollback = ["rollback", "--root", t.root]
    undo = invoke(*rollback, launcher=launcher)
    assert undo["proposed"] == t.before["active"]
    restored = invoke(*rollback, "--apply", undo["plan_sha256"], launcher=launcher)
    assert restored["active"] == t.before["active"]


@pytest.mark.parametrize("changed", ["reporting", "base"])
def test_same_revision_different_license_direct_or_indirect(tmp_path, changed):
    t = trial(tmp_path, indirect=True, changed=changed)
    refused(t, "REFERENCE_MISMATCH")
    # A legacy partial catalog still pins only the integer. A full one sees the conflict.
    ordinary = select("update", t.root, t.client, CLIENT)
    assert invoke(*ordinary)["changes"] == {CLIENT: [3, 4]}
    refused(t, "VERSION_CONFLICT", select("update", t.root, t.full, CLIENT))


def test_reference_binds_client_and_all_dependencies(tmp_path):
    t = trial(tmp_path, indirect=True)
    # The prior release is authentic and pins identical dependencies, but the client is wrong.
    refused(t, "REFERENCE_MISMATCH", [*t.request[:-3], t.old[0] / "catalog.json",
                                      "--reference-sha256", t.old[-1]])
    plan = invoke(*t.request)
    assert plan["reused"] == {
        k: {"version": 1, "sha256": t.before["active"][k]["sha256"]} for k in ("reporting", "base")}
    active = invoke(*t.request, "--apply", plan["plan_sha256"])
    assert active["active"] == plan["proposed"]
    refused(t, "STALE_PLAN", [*t.request, "--apply", plan["plan_sha256"]])
    assert apply(t.request) == {**active, "unchanged": True}
    assert apply(["rollback", "--root", t.root])["active"] == t.before["active"]


@pytest.mark.parametrize(("case", "code"), [
    ("missing", "MISSING_REFERENCE"), ("other-client", "REFERENCE_MISMATCH"),
    ("wrong-pin", "REFERENCE_MISMATCH"), ("metadata", "REFERENCE_MISMATCH"),
    ("invalid-hash", "INVALID_CATALOG"), ("unknown", "INVALID_CATALOG"),
    ("duplicate", "INVALID_CATALOG"), ("string-version", "INVALID_CATALOG"),
    ("wrong-platform", "UNSUPPORTED"), ("truncated", "INVALID_METADATA"),
])
def test_trusted_reference_still_requires_exact_valid_declarations(tmp_path, case, code):
    t = trial(tmp_path, indirect=True)
    data = json.loads(t.reference.read_bytes())
    components = data["components"]
    if case == "missing":
        del components["base"]
    if case == "other-client":
        components[CLIENT]["files"]["LICENSE"]["sha256"] = "a" * 64
    if case == "wrong-pin":
        components["reporting"]["requires"]["base"] = 2
    if case == "metadata":
        components["base"]["title"] = "Different purpose"
    if case == "invalid-hash":
        components["base"]["files"]["LICENSE"]["sha256"] = "bad"
    if case == "unknown":
        components["base"]["extra"] = True
    if case == "string-version":
        components["base"]["version"] = "1.0.0"
    if case == "wrong-platform":
        data["platform"] = "other"
    raw = json.dumps(data)
    if case == "duplicate":
        raw = '{"format":"spt.components/1",' + raw[1:]
    if case == "truncated":
        raw = raw[:-1]
    t.reference.write_text(raw)
    refused(t, code, [*t.request[:-1], digest(t.reference.read_bytes())])


def test_requires_explicit_nonconflicting_inputs(tmp_path):
    t = trial(tmp_path)
    refused(t, "USAGE", t.request[:-4])
    refused(t, "USAGE", t.request[:-2])
    refused(t, "USAGE", [*t.request, "--reference-sha256", t.old[-1]])
    refused(t, "USAGE", [*t.request, "--select", "reporting"])
    refused(t, "TRUST_REQUIRED", [*t.request[:-1], "not-a-digest"])
    refused(t, "WRONG_CATALOG", [*t.request[:-1], t.old[-1]])
    refused(t, "USAGE", [*select("update-checked", t.root, t.full, CLIENT), *t.request[-4:]])
    inside = t.client[0] / "reference.json"
    shutil.copyfile(t.reference, inside)
    refused(t, "OVERLAP", [*t.request[:-3], inside, *t.request[-2:]])
    t.reference.rename(tmp_path / "missing")
    refused(t, "MISSING_REFERENCE")
    t.reference.symlink_to(tmp_path / "missing")
    refused(t, "UNSAFE_PATH")


def test_approval_cannot_cross_modes_launchers_or_reference_receipts(tmp_path):
    t = trial(tmp_path)
    legacy = select("update", t.root, t.client, CLIENT)
    refused(t, "USAGE", [*legacy, *t.request[-4:]])
    plan = invoke(*t.request)["plan_sha256"]
    refused(t, "STALE_PLAN", [*legacy, "--apply", plan])
    refused(t, "STALE_PLAN", [*t.request, "--apply", invoke(*legacy)["plan_sha256"]])
    rebuilt = tmp_path / "another launcher"
    rebuilt.write_bytes(CLI.read_bytes() + b"\n# different build\n")
    refused(t, "STALE_PLAN", [*t.request, "--apply", plan], launcher=rebuilt)
    # Even an equivalent re-split needs a fresh approval for the new reference digest.
    other = pack(tmp_path / "different split", 4, full=True, split=43)
    args = [*t.request[:-3], other[0] / "catalog.json", "--reference-sha256", other[-1]]
    assert invoke(*args)["proposed"] == invoke(*t.request)["proposed"]
    refused(t, "STALE_PLAN", [*args, "--apply", plan])


@pytest.mark.parametrize(("case", "code"), [
    ("reference", "WRONG_CATALOG"), ("client", "WRONG_CATALOG"),
    ("dependency", "DAMAGED_STATE"), ("part", "DAMAGED_PART"),
])
def test_apply_rechecks_before_staging(tmp_path, case, code):
    t = trial(tmp_path)
    token = invoke(*t.request)["plan_sha256"]
    paths = {"reference": t.reference, "client": t.client[0] / "catalog.json",
             "dependency": Path(t.before["active"]["reporting"]["path"]) / "LICENSE",
             "part": t.client[0] / "parts" / CLIENT / "000000.000000"}
    path = paths[case]
    raw = path.read_bytes()
    path.write_bytes(b"!" + raw[1:])
    refused(t, code, [*t.request, "--apply", token])
