"""Exercise the receiving-user probe without a daemon."""

from types import SimpleNamespace

import pytest

from scripts import check_runtime_mounts as probe


@pytest.mark.parametrize("engine,mode,expected", [
    ("docker", "image", []), ("docker", "host", ["--user=1234:5678"]),
    ("podman", "host", ["--userns=keep-id", "--user=1234:5678"]),
    ("podman", "mapped", ["--userns=keep-id:uid=1001,gid=1001"]),
])
def test_identity_flags(monkeypatch, engine, mode, expected):
    monkeypatch.setattr(probe.os, "getuid", lambda: 1234)
    monkeypatch.setattr(probe.os, "getgid", lambda: 5678)
    assert probe.identity(engine, mode)[0] == expected


def test_unsupported_mapping(monkeypatch, tmp_path):
    with pytest.raises(probe.Failed, match="MAPPING_REQUIRES_PODMAN"):
        probe.identity("docker", "mapped")
    monkeypatch.setattr(probe.os, "getuid", lambda: 0)
    with pytest.raises(probe.Failed, match="USE_RECEIVING_USER"):
        probe.check("docker", "sample", "host", tmp_path, {})


@pytest.mark.parametrize("mode,expected", [
    ("ok", None), ("root", "CONTAINER_ROOT"), ("read", "INPUT_UNREADABLE"),
    ("write", "OUTPUT_UNWRITABLE"), ("reopen", "REOPEN_FAILED"), ("bad-output", "FILE_MODE_MISMATCH"),
    ("unavailable", "CHECK_RUNTIME_IMAGE_AND_SHELL"),
])
def test_host_round_trip(monkeypatch, tmp_path, mode, expected):
    # A source suite can itself run under unshare -Urn as namespace root.
    uid, gid = probe.os.getuid(), probe.os.getgid()
    if uid == 0:
        monkeypatch.setattr(probe.os, "getuid", lambda: 1234)
        real = probe.check_file

        def checked_as_owner(path, content):
            with monkeypatch.context() as temporary:
                temporary.setattr(probe.os, "getuid", lambda: uid)
                real(path, content)

        monkeypatch.setattr(probe, "check_file", checked_as_owner)
    called = []
    existing = tmp_path / "preserve"
    existing.write_text("unchanged")

    def engine(argv, **kwargs):
        assert argv[:3] == ["podman", "run", "--rm"]
        assert {"--network=none", "--pull=never", "--read-only", "--cap-drop=ALL",
                "--userns=keep-id:uid=1001,gid=1001"} <= set(argv)
        assert kwargs["timeout"] > 0 and kwargs["capture_output"]
        mounts = [argv[i+1] for i, token in enumerate(argv) if token == "-v"]
        assert len(mounts) == 2 and mounts[0].endswith(":ro,Z") and mounts[1].endswith(":rw,Z")
        source, out = [probe.Path(s.split(":")[0]) for s in mounts]
        assert (source / "sample").read_bytes() == b"private input"
        assert source.parent.parent == tmp_path == out.parent.parent
        assert source.stat().st_mode & 0o777 == out.stat().st_mode & 0o777 == 0o700
        called.append(argv[-1])
        path = out / "sample"
        if mode == "unavailable":
            return SimpleNamespace(returncode=125, stdout=b"")
        if argv[-1] == "first":
            assert not path.exists()
            if mode in ("root", "read", "write"):
                code = {"root": 20, "read": 21, "write": 22}[mode]
                return SimpleNamespace(returncode=code, stdout=b"1001 1001\n")
            path.write_bytes(b"created")
            path.chmod(0o644 if mode == "bad-output" else 0o600)
        else:
            assert path.read_bytes() == b"edited"
            if mode == "reopen":
                return SimpleNamespace(returncode=23, stdout=b"1001 1001\n")
            path.write_bytes(b"reopened")
        return SimpleNamespace(returncode=0, stdout=b"1001 1001\n")

    monkeypatch.setattr(probe.subprocess, "run", engine)
    args = ("podman", "local", "mapped", tmp_path, {})
    if expected:
        with pytest.raises(probe.Failed, match=expected):
            probe.check(*args)
    else:
        result = probe.check(*args)
        assert result["owner_matches"] and result["reopened"] and result["deleted"]
        assert called == ["first", "second"]
    assert list(tmp_path.iterdir()) == [existing] and existing.read_text() == "unchanged"


def test_wrong_owner_fails(monkeypatch, tmp_path):
    item = tmp_path / "owned"
    item.write_bytes(b"created")
    monkeypatch.setattr(probe.os, "getuid", lambda: item.stat().st_uid + 1)
    with pytest.raises(probe.Failed, match="HOST_OWNER_MISMATCH"):
        probe.check_file(item, b"created")
