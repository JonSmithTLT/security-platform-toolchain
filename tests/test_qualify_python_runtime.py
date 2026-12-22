"""Contract tests for receiver qualification, without requiring an image engine."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from scripts import qualify_python_runtime as receiver


def test_profile_binds_approved_bytes_lock_imports_and_installed_versions(monkeypatch):
    lock = (receiver.ROOT / receiver.LOCK).read_bytes().replace(b"\r\n", b"\n")
    pins = dict(line.split("==") for line in lock.decode().splitlines() if "==" in line and not line.startswith(" "))
    requirements = "".join(f"{name}=={pin}\n" for name, pin in pins.items())
    manifest = json.dumps({
        "format": "spt.wheel-profile/1", "profile": "runtime", "source_lock": receiver.LOCK,
        "source_lock_sha256": receiver.sha(lock), "requirements_sha256": receiver.sha(requirements.encode()),
    })
    digest = receiver.sha(manifest.encode())
    installed = {**pins, "pip": "25.2"}
    observed = dict(manifest=manifest, requirements=requirements, versions=installed, uid=1001, gid=1001,
                    python="3.11.15", implementation="cpython", ssl="OpenSSL 3", fts5=["quiet ferry"])

    def probe(argv):
        assert "--user" not in argv and "--network=none" in argv and "--pull=never" in argv
        assert argv[-6:-2] == ["python3", "-I", "-B", "-c"]
        names, modules = json.loads(argv[-1])
        assert sorted(names) == sorted(pins)
        assert {"yaml", "dotenv", "dateutil", "typing_extensions"} <= set(modules)
        return subprocess.CompletedProcess(argv, 0, json.dumps({**observed, "imports": modules}))

    monkeypatch.setattr(receiver, "run", probe)
    check = receiver.check_runtime
    verified = check("docker", "runtime", digest)
    assert verified["pins"] == len(pins) and verified["installed_count"] == len(installed)
    assert verified["installed_versions"] == installed
    for field, value in (("manifest", manifest + "\n"), ("requirements", ""), ("uid", 0),
                         ("fts5", None), ("versions", {**pins, "requests": "0"})):
        with monkeypatch.context() as patch:
            patch.setitem(observed, field, value)
            with pytest.raises(ValueError):
                check("docker", "runtime", digest)
    observed["manifest"] = manifest.replace(receiver.sha(lock), "0" * 64)
    with pytest.raises(ValueError, match="source_lock_sha256"):
        check("docker", "runtime", receiver.sha(observed["manifest"].encode()))


REF = f"{1:064x}"


def arguments(output, engine="podman"):
    path = output.parent / "build.json"
    images = {"python-runtime": dict(id="sha256:" + REF, tag="python-runtime:test")}
    result = dict(profile_sha256="a" * 64, images=images)
    path.write_text(json.dumps(dict(status="ok", error=None, result=result)))
    return ["--engine", engine, "--output", str(output), "--profile-sha256", "a" * 64,
            "--build-receipt", str(path)]


@pytest.mark.parametrize("case", ["failed-build", "wrong-profile", "missing", "extra", "tag"])
def test_only_complete_build_receipts_with_a_full_image_id(tmp_path, case):
    path = Path(arguments(tmp_path / "out")[-1])
    data = json.loads(path.read_bytes())
    images = data["result"]["images"]
    if case == "failed-build":
        data["status"] = "error"
    elif case == "wrong-profile":
        data["result"]["profile_sha256"] = "b" * 64
    elif case == "missing":
        del images["python-runtime"]
    elif case == "extra":
        images["other"] = dict(id="sha256:" + "2" * 64, tag="other:test")
    else:
        images["python-runtime"]["id"] = "unrelated:latest"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        receiver.from_receipt(path, "a" * 64)


@pytest.mark.skipif(os.name != "posix", reason="Linux mount paths")
@pytest.mark.parametrize("engine", ["docker", "podman"])
def test_offline_default_jobs_and_explicit_hold(tmp_path, monkeypatch, capsys, engine):
    monkeypatch.setattr(os, "getuid", lambda: 2001, raising=False)
    monkeypatch.setattr(os, "getgid", lambda: 2002, raising=False)
    monkeypatch.setattr(receiver, "check_runtime", lambda *args: {"pins": 1})
    scripts = []

    def run(argv, **kwargs):
        scripts.append(Path(argv[3]).name)
        assert kwargs["check"] and argv[4:6] == ["--engine", engine]
        assert argv[-1] == REF
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", run)
    output = tmp_path / "new"
    args = arguments(output, engine) + ["--defer-symbolic"]
    assert receiver.main(args) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary == json.loads((output / "qualification.json").read_text())
    assert summary["status"] == "ok" and summary["symbolic"] == "legacy-hold"
    assert "profile/symbolic" not in summary["checks"]
    assert scripts == ["qualify_file_jobs.py"] and summary["checks"]["file-jobs"] == "passed"
    with pytest.raises(SystemExit):
        receiver.main(args)


@pytest.mark.skipif(os.name != "posix", reason="Linux mount paths")
def test_explicit_symbolic_scope_and_failure_stage(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(os, "getuid", lambda: 2001, raising=False)
    monkeypatch.setattr(receiver, "check_runtime", lambda engine, ref, digest, extra: {"extra": extra})
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: None)
    with pytest.raises(SystemExit):
        receiver.main(arguments(tmp_path / "unset"))
    assert not (tmp_path / "unset").exists()

    def missing_input(argv, code):
        assert argv[-3:] == ["-e", "TARGET_BINARY=", "f" * 64] and code == 1
        return subprocess.CompletedProcess(argv, 1, b"", diagnostic)

    monkeypatch.setattr(receiver, "run", missing_input)
    for diagnostic, code in ((b"engine unavailable", 1), (b"TARGET_BINARY must be set", 0)):
        assert receiver.main(arguments(tmp_path / str(code)) + ["--symbolic", "f" * 64]) == code
        report = json.loads(capsys.readouterr().out)
        assert report["checks"]["profile/symbolic"]["extra"] is True
        if code:
            assert report["stage"] == "symbolic-missing-input" and report["status"] == "error"
        else:
            assert report["symbolic"] == "imports-and-missing-input-only"
