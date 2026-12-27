"""Exercise offline setup with a real, separately transferred SPT command."""

import builtins
import fcntl
import hashlib
import io
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import answers
import pytest


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "spt"
SETUP = runpy.run_path(str(CLI))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def invoke(*args, launcher=CLI, error=None):
    result = subprocess.run(
        [sys.executable, "-I", str(launcher), *map(str, args), "--json"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
    )
    assert not result.stderr
    data = answers.check(json.loads(result.stdout))
    if error:
        assert result.returncode != 0 and data["status"] == "error" and data["data"] is None
        assert data["error"]["code"] == error, data
        return data["error"]
    nothing = "active" in data["data"] and not data["data"]["active"] and not data["data"].get("available")
    assert result.returncode == 0 and data["status"] == ("empty" if nothing else "ok"), data
    return data["data"]


def blocks(path):
    """The Bash blocks of a guide."""
    return re.findall(r"^```bash\n(.*?)^```$", path.read_text(encoding="utf-8"), re.MULTILINE | re.DOTALL)


def bash(home, text, *, builder=False, failure=False, **variables):
    env = dict(HOME=str(home), TMPDIR=str(home), PATH=os.environ["PATH"], **variables)
    proc = subprocess.run(["bash", "--noprofile", "--norc", "-c", text], env=env, text=True,
                          cwd=ROOT if builder else home, capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
    assert (proc.returncode != 0) == failure, proc
    return proc.stdout.splitlines()


def entry(version=1, **requires):
    return dict(version=version, title="Verify an image", requires=requires, guide="guide.md")


def prepare(source, specs, payload=b"abcdefghij"):
    source.mkdir()
    (source / "components.json").write_text(json.dumps(specs))
    for key in specs:
        comp = source / key
        comp.mkdir()
        (comp / "guide.md").write_text("Check one trusted image.\n")
        (comp / "empty").touch()
        (comp / "input file.tar").write_bytes(payload)
    return source


def package(tmp, specs, *, split=4, **kw):
    src = prepare(tmp / "source", specs, **kw)
    delivery = tmp / "delivery"
    receipt = invoke("pack", src, delivery, "--part-bytes", split)
    assert receipt["sha256"] == digest((delivery / "catalog.json").read_bytes())
    assert receipt["launcher_sha256"] == digest(CLI.read_bytes()) == digest((delivery / "spt").read_bytes())
    return [delivery, "--sha256", receipt["sha256"]]


def select(command, state, delivery, *keys):
    return [command, *delivery, "--root", state, "--select", *keys]


def apply(args):
    plan = invoke(*args)
    assert plan["kind"] == "plan"
    return invoke(*args, "--apply", plan["plan_sha256"])


def test_component_text_is_identical_in_lf_and_crlf_git_archives(tmp_path):
    """Check tracked sender inputs before adding the verified wheels or generated Git bundle."""
    roles = json.loads((ROOT / "catalog/file-jobs.json").read_bytes())["roles"].values()
    paths = sorted({"LICENSE", "scripts/spt"}.union(*(
        {role["guide"], *role["files"], *([role["module"]] if "module" in role else [])} for role in roles)))

    def git(*args):
        return subprocess.check_output(["git", "-c", "core.autocrlf=false", *args], cwd=tmp_path)

    git("init", "-q")
    expected = {}
    for path in (".gitattributes", *paths):
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        expected[path] = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        target.write_bytes(expected[path])
    git("add", "--", ".gitattributes", *paths)
    tree = git("write-tree").decode("ascii").strip()
    for eol in ("lf", "crlf"):
        archive = git("-c", f"core.eol={eol}", "archive", "--format=tar", tree)
        with tarfile.open(fileobj=io.BytesIO(archive)) as source:
            for path in paths:
                assert source.extractfile(path).read() == expected[path], (eol, path)


def test_only_the_recipient_delivery_is_needed(tmp_path):
    source = prepare(tmp_path / "source", {"image": entry(), "optional": entry()})
    check = source / "image/scripts/image_config_id.py"
    check.parent.mkdir()
    shutil.copyfile(ROOT / "scripts/image_config_id.py", check)
    transfer = tmp_path / "incoming"
    packed = invoke("pack", source, transfer, "--part-bytes", 4096)
    launcher = transfer / "spt"
    state = tmp_path / "private setup"
    # An unrelated component has not yet arrived.
    (transfer / "parts/optional").rename(tmp_path / "pending")
    args = ["init", transfer, "--sha256", packed["sha256"], "--root", state]
    assert set(invoke(*args, launcher=launcher)["available"]) == {"image", "optional"}
    args += ["--select", "image"]
    plan = invoke(*args, launcher=launcher)
    assert plan["changes"] == {"image": [None, 1]} and not state.exists()
    assert plan["staging_bytes"] == packed["payload_bytes"]["image"]
    saved = invoke(*args, "--apply", plan["plan_sha256"], launcher=launcher)
    assert list(saved["active"]) == ["image"]
    assert (state.stat().st_mode & 0o777) == 0o700
    assert saved == invoke("status", "--root", state, launcher=launcher)
    installed = Path(saved["active"]["image"]["path"])
    assert Path(saved["active"]["image"]["guide"]).read_text().startswith("Check")
    assert (installed / "empty").read_bytes() == b""

    # Read a content-addressed config using the *installed* program.
    config = json.dumps({"os": "linux", "architecture": "amd64",
                         "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "d" * 64]}}).encode()
    name = digest(config) + ".json"
    manifest = json.dumps([{"Config": name, "Layers": ["one"]}]).encode()
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for path, data in [("manifest.json", manifest), (name, config)]:
            member = tarfile.TarInfo(path)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    proc = subprocess.run([sys.executable, "-I", str(installed / "scripts/image_config_id.py")],
                          input=raw.getvalue(), capture_output=True, check=True, cwd=tmp_path, timeout=10)
    assert proc.stdout.decode().strip() == "sha256:" + digest(config)


def test_add_then_replace_without_original_delivery(tmp_path):
    state = tmp_path / "state"
    a, b, c = [tmp_path / x for x in "abc"]
    for path in (a, b, c):
        path.mkdir()
    core = package(a, {"core": entry()})
    init = select("init", state, core, "core")
    installed = apply(init)
    unchanged = (state / "selection.json").stat()
    assert apply(init)["unchanged"]
    assert unchanged.st_ino == (state / "selection.json").stat().st_ino
    core[0].rename(tmp_path / "away")
    add = select("update", state, package(b, {"browser": entry(core=1)}), "browser")
    prior = apply(add)
    assert prior["active"]["core"] == installed["active"]["core"]
    assert prior["revision"] == 2
    out = tmp_path / "user-result"
    out.write_bytes(b"keep")
    update = select("update", state, package(c, {"browser": entry(2, core=1)}, payload=b"updated"), "browser")
    token = invoke(*update)["plan_sha256"]
    changed = invoke(*update, "--apply", token)
    assert changed["active"]["core"] == installed["active"]["core"]
    new = Path(changed["active"]["browser"]["path"])
    assert (new / "input file.tar").read_bytes() == b"updated"
    invoke(*update, "--apply", token, error="STALE_PLAN")
    (new / "input file.tar").write_bytes(b"changed")
    invoke("status", "--root", state, error="DAMAGED_STATE")
    back = apply(["rollback", "--root", state])
    assert back["active"] == prior["active"] and back["revision"] == 4
    invoke("rollback", "--root", state, error="NO_ROLLBACK")
    assert out.read_bytes() == b"keep"


@pytest.mark.parametrize("via", ["core", "tools"])
def test_reused_dependency_matches_same_version_in_partial_delivery(tmp_path, via):
    state = tmp_path / "state"
    initial = package(tmp_path, {"core": entry(), "tools": entry(core=1)})
    before = apply(select("init", state, initial, "tools"))
    # Neither update supplies tools. In the transitive case, its installed
    # metadata still leads to the core version described by the sender.
    specs = {"core": entry(), "browser": entry(**{via: 1})}
    bad, good = tmp_path / "bad", tmp_path / "good"
    bad.mkdir()
    good.mkdir()
    conflict = package(bad, specs, payload=b"different")
    invoke(*select("update", state, conflict, "browser"), error="VERSION_CONFLICT")
    assert invoke("status", "--root", state) == before

    repacked = package(good, specs, split=7)
    (repacked[0] / "parts/core").rename(tmp_path / "unused")
    active = apply(select("update", state, repacked, "browser"))["active"]
    assert active["core"] == before["active"]["core"]
    assert active["tools"] == before["active"]["tools"]
    assert "browser" in active


def test_repeat_install_does_not_budget_for_a_new_rollback_copy(tmp_path, monkeypatch):
    state = tmp_path / "state"
    bundle = package(tmp_path, {"core": entry()}, split=4096)
    args = select("init", state, bundle, "core")
    prior = apply(args)
    raw = (state / "selection.json").read_bytes()
    record = json.loads(raw)
    limit = max(len(raw), (bundle[0] / "catalog.json").stat().st_size)
    assert len(SETUP["encode"]({**record, "previous": record["active"]})) > limit
    monkeypatch.setitem(SETUP["review"].__globals__, "MAX_JSON", limit)
    monkeypatch.setattr(sys, "argv", [str(CLI), *map(str, args), "--json"])
    request = SETUP["arguments"]()
    plan = SETUP["execute"](request)
    assert not plan["changes"]
    request.apply = plan["plan_sha256"]
    assert SETUP["execute"](request) == {**prior, "unchanged": True}
    assert (state / "selection.json").read_bytes() == raw


def test_automatic_dependencies_cannot_break_existing_jobs(tmp_path):
    state = tmp_path / "state"
    first = package(tmp_path, {"core": entry(2), "tools": entry(core=2)})
    selection = apply(select("init", state, first, "tools"))
    assert set(selection["active"]) == {"core", "tools"}
    for i, (spec, reason) in enumerate([
        ({"core": entry(1)}, "DOWNGRADE"),
        ({"core": entry(2)}, "VERSION_CONFLICT"),
        ({"core": entry(3)}, "DEPENDENCY"),
        ({"browser": entry(core=4)}, "DEPENDENCY"),
        ({"browser": entry(unknown=1)}, "DEPENDENCY"),
    ]):
        folder = tmp_path / str(i)
        folder.mkdir()
        incoming = package(folder, spec, payload=b"different")
        invoke(*select("update", state, incoming, *spec), error=reason)
    assert invoke("status", "--root", state) == selection


@pytest.mark.parametrize(("change", "reason"), [
    ("gap", "MISSING_PART"), ("flip", "DAMAGED_PART"), ("swap", "DAMAGED_PART"),
    ("extra", "EXTRA_PART"), ("link", "UNSAFE_PATH"), ("truncate", "DAMAGED_PART"),
])
def test_changes_after_preview_do_not_activate(tmp_path, change, reason):
    state = tmp_path / "state"
    bundle = package(tmp_path, {"image": entry()})
    args = select("init", state, bundle, "image")
    token = invoke(*args)["plan_sha256"]
    folder = bundle[0] / "parts/image"
    left, right = folder / "000002.000000", folder / "000002.000001"
    if change == "gap":
        right.unlink()
    if change == "flip":
        right.write_bytes(b"bad!")
    if change == "swap":
        a, b = left.read_bytes(), right.read_bytes()
        left.write_bytes(b)
        right.write_bytes(a)
    if change == "extra":
        (folder / "000002.000003").touch()
    if change == "link":
        right.unlink()
        right.symlink_to(left)
    if change == "truncate":
        right.write_bytes(b"")
    invoke(*args, "--apply", token, error=reason)
    assert not invoke("status", "--root", state)["active"]


@pytest.mark.parametrize(("change", "reason"), [
    ("traversal", "UNSAFE_PATH"), ("bytes", "BAD_FILE"), ("duplicate", "INVALID_CATALOG"),
    ("unsupported", "UNSUPPORTED"), ("bad-version", "INVALID_CATALOG"),
])
def test_even_pinned_metadata_needs_validation(tmp_path, change, reason):
    bundle = package(tmp_path, {"image": entry()})
    catalog = bundle[0] / "catalog.json"
    data = json.loads(catalog.read_text())
    files = data["components"]["image"]["files"]
    if change == "traversal":
        files["../outside"] = files.pop("input file.tar")
    elif change == "bytes":
        files["input file.tar"]["sha256"] = "a" * 64
    elif change == "unsupported":
        data["platform"] = "other"
    elif change == "bad-version":
        data["components"]["image"]["version"] = True
    raw = json.dumps(data)
    if change == "duplicate":
        raw = '{"format":"obsolete",' + raw[1:]
    catalog.write_text(raw)
    state = tmp_path / "state"
    invoke(*select("init", state, bundle, "image"), error="WRONG_CATALOG")
    bundle[-1] = digest(catalog.read_bytes())
    invoke(*select("init", state, bundle, "image"), error=reason)
    assert not state.exists() and not (tmp_path / "outside").exists()


def test_source_cycles_links_and_foreign_state(tmp_path):
    source = prepare(tmp_path / "bad", {"one": entry(two=1), "two": entry(one=1)})
    dest = tmp_path / "new"
    invoke("pack", source, dest, error="DEPENDENCY")
    source = prepare(tmp_path / "link", {"one": entry()})
    (source / "one/alias").symlink_to(source / "one/guide.md")
    invoke("pack", source, dest, error="UNSAFE_PATH")
    assert not dest.exists()
    dest.mkdir(mode=0o700)
    (dest / "keep").touch()
    invoke("status", "--root", dest, error="FOREIGN_STATE")
    alias = tmp_path / "link-state"
    alias.symlink_to(dest)
    invoke("status", "--root", alias, error="UNSAFE_PATH")


def test_busy_and_interrupted_publication_preserve_last_selection(tmp_path, monkeypatch):
    state = tmp_path / "state"
    incoming = package(tmp_path, {"one": entry(), "two": entry()})
    old = apply(select("init", state, incoming, "one"))
    args = select("update", state, incoming, "two")
    token = invoke(*args)["plan_sha256"]
    fd = os.open(state, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        invoke(*args, "--apply", token, error="BUSY")
    finally:
        os.close(fd)
    monkeypatch.setattr(sys, "argv", [str(CLI), *map(str, args), "--apply", token, "--json"])
    request = SETUP["arguments"]()
    with monkeypatch.context() as patch:
        patch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=0))
        with pytest.raises(SETUP["Problem"], match="payload bytes"):
            SETUP["execute"](request)

    def interrupted(source, dest):
        assert dest == state / "selection.json"
        raise OSError("interrupted switch")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", interrupted)
        with pytest.raises(OSError, match="interrupted switch"):
            SETUP["execute"](request)
    assert invoke("status", "--root", state) == old
    assert set(invoke(*args, "--apply", token)["active"]) == {"one", "two"}


def test_wizard_reviews_before_apply(tmp_path, monkeypatch, capsys):
    delivery, _, trusted = package(tmp_path, {"image": entry()})
    state = tmp_path / "state"
    monkeypatch.setattr(sys, "argv", [str(CLI), "init", str(delivery), "--root", str(state)])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    answers = iter([trusted, "image", "", trusted, "image", "apply"])
    monkeypatch.setattr(builtins, "input", lambda prompt: next(answers))
    assert SETUP["execute"](SETUP["arguments"]())["kind"] == "cancelled"
    assert not state.exists()
    result = SETUP["execute"](SETUP["arguments"]())
    assert result["active"]["image"]["version"] == 1
    assert "Proposed selection" in capsys.readouterr().out


def test_the_answers_are_those_of_every_other_command():
    """The launcher travels alone, so it makes the form itself."""
    from commands import answer
    nothing = {"kind": "active", "active": {}}
    plan = {"kind": "plan"}
    assert SETUP["answer"](nothing) == answer.found("spt.installed-tasks/1", nothing, anything=False)
    assert SETUP["answer"](plan) == answer.found("spt.task-plan/1", plan)
    for code, retry in (("BUSY", "same"), ("STALE_PLAN", "restart"), ("DAMAGED_STATE", "no")):
        assert SETUP["answer"](error=(code, "Text.")) == answer.failed(None, code, "Text.", retry=retry)
