"""Fetch synthetic wheel groups with a stand-in for pip. No test uses the network."""

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from packaging.tags import compatible_tags, cpython_tags
from packaging.utils import parse_wheel_filename
import pytest

from scripts import fetch_wheelhouse as sender, lock_wheels as locks


WHEELS = {
    "core-python": {"zeta": ("2015.4.28", "zeta-2015.04.28-py3-none-any.whl"),
                    "two-parts": ("3.0", "two_parts-3.0-cp312-cp312-manylinux_2_28_x86_64.whl")},
    "rag-light": {"beta": ("1.5", "beta-1.5-py3-none-any.whl")},
}


def sha(name):
    return hashlib.sha256(name.encode()).hexdigest()


def write_locks(folder):
    """Commit-ready inputs, locks and ledger, as lock_wheels.py writes them."""
    folder.mkdir(parents=True)
    ledger = []
    for group, wheels in WHEELS.items():
        source = "".join(f"{name}\n" for name in wheels).encode()
        rows = sorted((f"{sha(file)}  {group}/{file}\n" for _, file in wheels.values()), key=lambda row: row[66:])
        pins = "".join(f"{name}=={version}\n" for name, (version, _) in sorted(wheels.items()))
        (folder / f"{group}.in").write_bytes(source)
        (folder / f"{group}.lock").write_bytes(
            (locks.header("3.12", group, source) + locks.rows_line(rows) + pins).encode())
        ledger += rows
    locks.ledger_path(folder).write_bytes("".join(ledger).encode())
    return folder


@pytest.fixture
def folder(tmp_path):
    return write_locks(tmp_path / "requirements" / "py312")


@pytest.fixture
def pip(monkeypatch):
    """Answer like pip download: one file for each pin. A wheel's bytes are its own name."""
    calls, faults = [], {}
    names = {name: file for wheels in WHEELS.values() for name, (_, file) in wheels.items()}

    def run(command, *, env, timeout, stdin, stdout, stderr, encoding, errors):
        assert stdin == subprocess.DEVNULL and timeout > 0 and env["PIP_CONFIG_FILE"] == os.devnull
        target, pins = Path(command[-3]), Path(command[-1]).read_text().splitlines()
        calls.append((command, pins))
        fault = faults.get(target.name)
        if fault == "timeout":
            raise subprocess.TimeoutExpired(command, timeout)
        if fault == "error":
            return subprocess.CompletedProcess(command, 1, stdout="ERROR: no matching distribution\n")
        for pin in pins:
            file = names[pin.split("==")[0]]
            (target / file).write_text(file)
        if fault == "changed":
            (target / file).write_text("other bytes")
        elif fault == "missing":
            (target / file).unlink()
        elif fault == "extra":
            (target / "extra-1.0-py3-none-any.whl").touch()
        return subprocess.CompletedProcess(command, 0, stdout="")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(sender.host_pip, "python", lambda folder: "/a/python/with/pip")
    return calls, faults


def test_only_the_ledger_decides_what_pip_may_take(tmp_path, folder, pip, monkeypatch):
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://unapproved.invalid")
    assert sender.fetch(tmp_path / "out", locks=folder) == (2, 3)
    platforms = [part for name in locks.PLATFORMS for part in ("--platform", name)]
    for command, pins in pip[0]:
        assert command[:-4] == [
            "/a/python/with/pip", "-I", "-B", "-m", "pip", "--isolated", "--no-input", "--disable-pip-version-check",
            "--cache-dir", command[9], "download", "--index-url", "https://pypi.org/simple",
            "--python-version", "3.12.16", "--implementation", "cp", "--abi", "cp312", *platforms,
            "--no-deps", "--require-hashes", "--only-binary=:all:",
        ]
        assert command[-4] == "--dest" and command[-2] == "-r"
        assert all(re.fullmatch(r"\S+==\S+ --hash=sha256:[0-9a-f]{64}", pin) for pin in pins)
    # The version comes from the lock. A wheel name can write the same version in another way.
    zeta = WHEELS["core-python"]["zeta"][1]
    assert f"zeta==2015.4.28 --hash=sha256:{sha(zeta)}" in pip[0][0][1]


def test_published_folder_repeats_the_ledger(tmp_path, folder, pip):
    out = tmp_path / "out"
    sender.fetch(out, locks=folder)
    ledger = locks.ledger_path(folder).read_bytes()
    assert (out / "SHA256SUMS").read_bytes() == ledger
    files = {path.relative_to(out).as_posix() for path in out.rglob("*") if path.is_file()}
    assert files == {row[66:] for row in ledger.decode().splitlines()} | {"SHA256SUMS", "wheelhouse-manifest.json"}
    data = json.loads((out / "wheelhouse-manifest.json").read_text())
    assert {key: data[key] for key in ("schema_version", "python", "platform")} == {
        "schema_version": "1.0.0", "python": "3.12", "platform": "linux_x86_64"}
    entry = next(row for row in data["wheels"] if row["package"] == "two_parts")
    file = WHEELS["core-python"]["two-parts"][1]
    assert entry == {"package": "two_parts", "version": "3.0", "filename": file, "group": "core-python",
                     "sha256": sha(file), "python_target": "cp312", "platform_target": "linux_x86_64",
                     "source_lock": "core-python.lock"}
    assert {path.name for path in tmp_path.iterdir()} == {"requirements", "out"}
    # No date, or two archives of the same wheels would differ.
    assert not re.search(r"\d{4}-\d\d-\d\d", json.dumps(data))


def test_one_group_only(tmp_path, folder, pip):
    out = tmp_path / "out"
    assert sender.fetch(out, ["rag-light"], locks=folder) == (1, 1)
    assert {path.name for path in out.iterdir()} == {"rag-light", "SHA256SUMS", "wheelhouse-manifest.json"}
    assert (out / "SHA256SUMS").read_text().count("\n") == 1 and len(pip[0]) == 1


@pytest.mark.parametrize("fault", ["error", "timeout", "changed", "missing", "extra"])
def test_any_failed_group_fails_the_run_and_publishes_nothing(tmp_path, folder, pip, fault):
    calls, faults = pip
    faults["core-python"] = fault
    with pytest.raises(sender.Problem, match="^core-python: "):
        sender.fetch(tmp_path / "out", locks=folder)
    assert len(calls) == 2, "the other groups must still run, so that one run names every failure"
    faults["rag-light"] = "error"
    with pytest.raises(sender.Problem, match="(?s)^core-python: .*\nrag-light: "):
        sender.fetch(tmp_path / "out", locks=folder)
    assert {path.name for path in tmp_path.iterdir()} == {"requirements"}


def test_disagreeing_locks_unknown_groups_and_old_folders_stop_before_pip(tmp_path, folder, pip, monkeypatch, capsys):
    monkeypatch.setattr(sender, "LOCKS", folder)
    out = tmp_path / "out"
    assert sender.main([str(out), "--group", "other"]) == 1
    assert "no such group in py312: other" in capsys.readouterr().err
    out.mkdir()
    assert sender.main([str(out)]) == 1 and "exists" in capsys.readouterr().err
    out.rmdir()
    ledger = locks.ledger_path(folder)
    ledger.write_bytes(ledger.read_bytes().replace(sha(WHEELS["rag-light"]["beta"][1]).encode(), b"0" * 64))
    assert sender.main([str(out)]) == 1 and "does not match its rows" in capsys.readouterr().err
    assert not pip[0] and not out.exists()


def test_target_accepts_every_committed_wheel():
    """pip builds its tags from the options of the download. Each approved wheel must fit them."""
    tags = {*cpython_tags((3, 12), [sender.ABI], locks.PLATFORMS),
            *compatible_tags((3, 12), sender.ABI, locks.PLATFORMS)}
    groups, pins = sender.approved(sender.LOCKS)
    assert groups.keys() == {"core-python"} and groups["core-python"].keys() == pins["core-python"].keys()
    assert all(parse_wheel_filename(file)[3] & tags for wheels in groups.values() for file, _ in wheels.values())
