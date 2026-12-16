"""Use real synthetic Git commits, scripted process replies and inert extension bytes."""

import hashlib
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import gitnexus_mcp as mcp, qualify_gitnexus as receiver, qualify_gitnexus_fts as check
import test_source_readiness as queries


IMAGE = "a" * 64
CONTENT = b"example only"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def bundle(root, **changes):
    media = root / "input"
    media.mkdir()
    (media / check.FILE).write_bytes(CONTENT)
    data = dict(format="spt.gitnexus-fts/1", image=IMAGE, gitnexus="1.6.3", ladybug="0.15.4",
                platform="linux_amd64", abi="0.15.0", sha256=digest(CONTENT))
    raw = json.dumps({**data, **changes}).encode()
    (media / "fts.json").write_bytes(raw)
    return media, digest(raw)


@pytest.fixture(autouse=True)
def operator(monkeypatch):
    class Unprivileged:
        def getuid(self):
            return 1001

        def __getattr__(self, name):
            return getattr(os, name)

    monkeypatch.setattr(check, "os", Unprivileged())
    monkeypatch.setattr(receiver, "profile_for", lambda *_: pytest.fail("unexpected engine"))


def cli(tmp_path, mode):
    return ["--engine", "podman", "--image", "sha256:" + IMAGE,
            "--mode", mode, "--output", str(tmp_path / "work")]


@pytest.mark.parametrize(("change", "code"), [
    ({"format": "unknown"}, "BAD_MANIFEST"), ({"unused": True}, "BAD_MANIFEST"),
    ({"sha256": 0}, "BAD_MANIFEST"), ({"platform": "other"}, "WRONG_PROFILE"),
    ({"image": "b" * 64}, "WRONG_PROFILE"), ({"abi": "0.18.1"}, "WRONG_PROFILE"),
    ({"ladybug": "0.15.5"}, "WRONG_PROFILE"), ({"gitnexus": "1.6.12"}, "WRONG_PROFILE"),
])
def test_manifest_must_select_one_approved_profile(tmp_path, capsys, change, code):
    media, sha = bundle(tmp_path, **change)
    result = check.main([*cli(tmp_path, "mounted"), "--sha256", sha, "--bundle", str(media)])
    assert result == 1
    assert json.loads(capsys.readouterr().out) == dict(status="error", result=None, error={"code": code})


@pytest.mark.parametrize(("fault", "code"), [
    ("missing", "MISSING_BUNDLE"), ("symlink", "BAD_BUNDLE_FILE"), ("fifo", "BAD_BUNDLE_FILE"),
    ("truncated", "EXTENSION_MISMATCH"), ("duplicate", "DUPLICATE_KEY"),
    ("unapproved", "UNAPPROVED_MANIFEST"), ("large", "BAD_BUNDLE_FILE"),
])
def test_no_launch_for_incomplete_or_changed_inputs(tmp_path, fault, code):
    media, sha = bundle(tmp_path)
    binary = media / check.FILE
    if fault in {"missing", "symlink", "fifo"}:
        binary.unlink()
        if fault == "symlink":
            (tmp_path / "elsewhere").write_bytes(CONTENT)
            binary.symlink_to(tmp_path / "elsewhere")
        elif fault == "fifo":
            os.mkfifo(binary)
    elif fault == "truncated":
        binary.write_bytes(CONTENT[:-1])
    elif fault == "large":
        with binary.open("wb") as out:
            out.truncate(check.MAX_BYTES + 1)
    elif fault == "duplicate":
        path = media / "fts.json"
        path.write_bytes(b'{"image":1,' + path.read_bytes()[1:])
        sha = digest(path.read_bytes())
    else:
        sha = "0" * 64
    with pytest.raises(mcp.Failed, match=code):
        check.qualify(engine="docker", image=IMAGE, mode="prepared", bundle=media,
                      sha256=sha, output=tmp_path / "out")


def test_loop_in_output_parent_still_returns_json(tmp_path, capsys):
    loop = tmp_path / "loop"
    loop.symlink_to(loop, target_is_directory=True)
    assert check.main(cli(loop, "baseline")) == 1
    assert json.loads(capsys.readouterr().out) == dict(
        status="error", result=None, error={"code": "NEW_OUTPUT_REQUIRED"})


def test_explicit_exclusive_modes_and_new_output_only(tmp_path, capsys):
    media, sha = bundle(tmp_path)
    for mode, extra in [("mounted", []), ("prepared", ["--bundle", str(media)]),
                        ("baseline", ["--sha256", sha, "--bundle", str(media)]),
                        ("baseline", ["--mode", "prepared"])]:
        assert check.main([*cli(tmp_path, mode), *extra]) == 1
        assert json.loads(capsys.readouterr().out)["error"]["code"] == "INVALID_REQUEST"
    (tmp_path / "work").mkdir()
    assert check.main(cli(tmp_path, "baseline")) == 1
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "NEW_OUTPUT_REQUIRED"


def test_mount_reverified_and_no_adjacent_files(tmp_path):
    media, sha = bundle(tmp_path)
    (media / "other").write_text("ignored")
    private = tmp_path / "private"
    private.mkdir()
    receipt = check.stage(media, sha, IMAGE, private)
    flags, expected = check.mount(private, receipt)
    slot = "/tmp/graph-home/.lbdb/extension/0.15.0/linux_amd64"
    assert expected == f"{slot}/fts/libfts.lbug_extension"
    assert flags == ["-v", f"{private}:{slot}:ro,Z"]
    (private / "common/extra").touch()
    with pytest.raises(mcp.Failed, match="EXTENSION_MISMATCH"):
        check.mount(private, receipt)
    (private / "common/extra").unlink()
    (private / "fts" / check.FILE).write_bytes(b"changed")
    with pytest.raises(mcp.Failed, match="EXTENSION_MISMATCH"):
        check.mount(private, receipt)
    assert (media / check.FILE).read_bytes() == CONTENT


def provider(tmp_path, monkeypatch, mode, native, fault=None):
    args = cli(tmp_path, mode)
    if mode != "baseline":
        media, sha = bundle(tmp_path)
        args.extend(["--bundle", str(media), "--sha256", sha])
    events = []
    monkeypatch.setattr(receiver, "profile_for", lambda engine, image: dict(
        engine=engine, image=image, ladybug="0.15.4", gitnexus="1.6.3"))
    original = subprocess.run

    def offline(cmd):
        assert {"--network=none", "--pull=never", "--read-only", "--cap-drop=ALL",
                "--security-opt=no-new-privileges", "GITNEXUS_OFFLINE=1", "SPT_OFFLINE=1",
                "HOME=/tmp/graph-home", IMAGE} <= set(cmd)
        mounts = [cmd[i + 1] for i, item in enumerate(cmd) if item == "-v"]
        assert not any("/input:" in s for s in mounts)
        ext = [s for s in mounts if ".lbdb/extension" in s]
        assert len(ext) == int(mode != "baseline")
        assert all(s.endswith(":ro,Z") for s in ext)
        return mounts

    def run(cmd, **kwargs):
        if cmd[0] == "git":
            return original(cmd, **kwargs)
        mounts = offline(cmd)
        assert cmd[cmd.index("--entrypoint") + 1] == "node"
        events.append(cmd[-2])
        if events[-1] == "prepare":
            assert mode == "prepared"
            index, = [Path(s.split(":")[0]) for s in mounts if s.endswith(":/candidate:rw,Z")]
            assert index.parent.name in {"a", "b"}
            assert len(mounts) == 2
            if fault != "no_change":
                (index / "lbug").write_bytes(b"modified index")
            if fault == "prepare" or (fault == "prepare_b" and index.parent.name == "b"):
                return SimpleNamespace(returncode=17, stdout=b"prepared\n", stderr=b"private diagnostic")
            if fault == "timeout_prepare":
                raise subprocess.TimeoutExpired(cmd, 120, stderr=b"private diagnostic")
            return SimpleNamespace(returncode=0, stdout=b"prepared\n")
        assert len(mounts) == int(mode != "baseline")
        return SimpleNamespace(returncode=0, stdout=native.encode() + b"\n")

    def analyze(folder, commit, profile):
        events.append("analyze")
        (folder / "registry").mkdir()
        (folder / "index").mkdir()
        (folder / "index/lbug").write_bytes(b"initial index")
        fields = dict(lastCommit=commit, indexedAt="today", stats={"nodes": 5, "edges": 1})
        receiver.save(folder / "index/meta.json", {**fields, "repoPath": "/workspace"})
        row = dict(**fields, path="/workspace", name=mcp.REPOSITORY, storagePath="/workspace/.gitnexus")
        receiver.save(folder / "registry/registry.json", [row])
        return receiver.generation(folder, commit, profile)

    async def dispatch(cmd, expected, log, *, reader):
        mounts = offline(cmd)
        assert any("/empty:/workspace:ro,Z" in s for s in mounts)
        assert any("/index:/workspace/.gitnexus:ro,Z" in s for s in mounts)
        assert any("/registry:/registry:ro,Z" in s for s in mounts)
        assert not any("/project:" in s for s in mounts)
        if reader is mcp.probe:
            events.append("edge")
            if fault == "edge":
                raise mcp.Failed("WRONG_EDGE")
            return {label: dict(uid="Function:src/meter.c:" + expected[key]["name"])
                    for label, key in (("from", "caller"), ("to", "callee"))}
        events.append("keywords")
        assert reader is check.source_readiness._read
        state, graph = expected
        right = graph["callee"]
        monkeypatch.setattr(queries, "RIGHT", queries._symbol(right["name"], right["line"] - 1))
        if fault == "mutation":
            (tmp_path / "work/a/index/lbug").write_bytes(b"unexpected change")
        return await reader(queries._provider(state, fault, []), expected)

    monkeypatch.setattr(receiver, "analyze", analyze)
    monkeypatch.setattr(mcp, "inspect_graph", dispatch)
    monkeypatch.setattr(subprocess, "run", run)
    return args, events


@pytest.mark.parametrize(("mode", "native", "fault", "code"), [
    ("baseline", "FTS_NOT_INSTALLED", "empty", "FTS_NOT_INSTALLED"),
    ("mounted", "loaded", "empty", "QUERY_CONTROL_MISSED"),
    ("mounted", "loaded", "identical", "QUERY_IDENTICAL_RESULTS"),
    ("mounted", "loaded", "warning", "PROVIDER_WARNING"),
    ("mounted", "loaded", "failed", "QUERY_SHAPE"),
    ("prepared", "loaded", "partial", "QUERY_SHAPE"),
    ("prepared", "loaded", "ambiguous", "QUERY_SHAPE"),
    ("prepared", "loaded", "warn-definition", "PROVIDER_WARNING"),
    ("prepared", "loaded", "fts", "FTS_UNAVAILABLE"),
    ("prepared", "loaded", None, None),
])
def test_preserve_distinct_evidence(tmp_path, monkeypatch, capsys, mode, native, fault, code):
    args, events = provider(tmp_path, monkeypatch, mode, native, fault)
    assert check.main(args) == (2 if code else 0)
    output = capsys.readouterr().out
    assert "private provider diagnostic" not in output
    answer = json.loads(output)
    assert answer == receiver.read(tmp_path / "work/result.json")
    assert answer["error"] == ({"code": code} if code else None)
    assert answer["status"] == ("partial" if code else "ok")
    result = answer["result"]
    assert result["native"] == native
    visits = ["analyze", "prepare"] if mode == "prepared" else ["analyze"]
    assert events == ["probe"] + (visits + ["edge", "keywords"]) * 2
    assert [r["graph"]["callee"]["name"] for r in result["trials"]] == list(receiver.CALLEES)
    for row in result["trials"]:
        assert row["graph"]["caller"]["line"] == 10
        assert (row["analyzed_sha256"] != row["state_sha256"]) == (mode == "prepared")
        assert row["query"]["status"] == ("inconclusive" if fault else "passed")
        assert len(row["query"]["controls"]) == (0 if code == "QUERY_SHAPE" or fault == "warn-definition" else 2)
    assert not list((tmp_path / "work").rglob(check.FILE))


@pytest.mark.parametrize("raw", [b"loaded", b"loaded \n", b"\nloaded\n", b"loaded\n\n",
                                 b"loaded\nfailed\n", b"prepared\n", b"\xff\n"])
def test_require_one_complete_native_reply(tmp_path, monkeypatch, raw):
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0, stdout=raw))
    profile = dict(engine="podman", image=IMAGE, extensions=None)
    with pytest.raises(mcp.Failed, match="BAD_PROBE_OUTPUT"):
        check.native(profile, tmp_path, tmp_path)


@pytest.mark.parametrize("reason", ["FTS_NOT_INSTALLED", "FTS_NOT_MAPPED", "FTS_LOAD_FAILED"])
def test_supplied_extension_must_load_before_build(tmp_path, monkeypatch, capsys, reason):
    args, events = provider(tmp_path, monkeypatch, "mounted", reason)
    assert check.main(args) == 2
    answer = json.loads(capsys.readouterr().out)
    assert answer["result"]["native"] == reason and answer["result"]["trials"] == []
    assert events == ["probe"]


@pytest.mark.parametrize(("fault", "stage", "code"), [
    ("mutation", "keywords", "STATE_CHANGED"), ("registry", "keywords", "STALE_REGISTRY"),
    ("registry-envelope", "keywords", "WRONG_REGISTRY"),
    ("no_change", "verify", "CHECK_PREPARATION"), ("edge", "edge", "WRONG_EDGE"),
    ("timeout_prepare", "prepare", "TIMEOUT"),
])
def test_refuse_failed_or_inconsistent_graph(tmp_path, monkeypatch, capsys, fault, stage, code):
    args, events = provider(tmp_path, monkeypatch, "prepared", "loaded", fault)
    assert check.main(args) == 1
    output = capsys.readouterr()
    assert not output.err and "private diagnostic" not in output.out
    reply = json.loads(output.out)
    assert reply["status"] == "error"
    assert reply["result"]["trials"] == [] and reply["result"]["native"] == "loaded"
    first = receiver.git(tmp_path / "work/a/project", "rev-parse", "HEAD")
    assert reply["error"] == dict(code=code, stage=stage, commit=first)
    if stage != "keywords":
        assert "keywords" not in events


@pytest.mark.parametrize(("fault", "failed", "completed"), [("prepare", "a", 0), ("prepare_b", "b", 1)])
def test_preparation_failure_preserves_only_completed_trials(tmp_path, monkeypatch, capsys, fault, failed, completed):
    args, events = provider(tmp_path, monkeypatch, "prepared", "loaded", fault)
    assert check.main(args) == 1
    output = capsys.readouterr()
    assert not output.err and "private diagnostic" not in output.out
    reply = json.loads(output.out)
    root = tmp_path / "work"
    assert reply == receiver.read(root / "result.json")
    commit = receiver.git(root / failed / "project", "rev-parse", "HEAD")
    assert reply["status"] == "error"
    assert reply["error"] == dict(code="FTS_PREPARATION_FAILED", stage="prepare", commit=commit, engine_returncode=17)
    result = reply["result"]
    assert result["profile"]["mode"] == "prepared" and result["native"] == "loaded"
    assert events[-1] == "prepare"
    assert len(result["trials"]) == events.count("edge") == events.count("keywords") == completed
    if completed:
        prior, = result["trials"]
        assert prior["commit"] == receiver.git(root / "a/project", "rev-parse", "HEAD") != commit
        assert prior["graph"]["callee"]["name"] == "scale_reading"
        assert prior["query"]["status"] == "passed"


@pytest.mark.parametrize("returncode", [False, None, "private diagnostic", 300, -200])
def test_never_echo_invalid_exit_data(tmp_path, monkeypatch, capsys, returncode):
    args, _ = provider(tmp_path, monkeypatch, "baseline", "loaded")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: SimpleNamespace(
        returncode=returncode, stdout=b"loaded\n", stderr=b"private diagnostic"))
    assert check.main(args) == 1
    output = capsys.readouterr()
    assert not output.err and "private diagnostic" not in output.out
    reply = json.loads(output.out)
    assert reply["error"] == {"stage": "native", "code": "NATIVE_PROBE_FAILED"}
    assert reply["result"]["native"] is None and reply["result"]["trials"] == []
