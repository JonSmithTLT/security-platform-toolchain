"""Exercise the connected sender with local synthetic wheels and no network."""

import json
import os
import shutil
import subprocess
import sys

import pytest

from scripts import fetch_wheel_inputs as sender, lock_wheels, wheel_profile
from test_wheel_profile import approve, sha, supply


def test_pip_error_names_known_pin_without_returning_raw_log(tmp_path):
    pins = tmp_path / "pins"
    pins.write_text("sample==1.0 --hash=sha256:example\n")
    log = b"ERROR: THESE PACKAGES DO NOT MATCH THE HASHES: sample==1.0 from untrusted location"
    error = subprocess.CalledProcessError(1, "pip", stderr=log)
    assert sender.diagnostic(error, pins) == "wheel hash mismatch (sample==1.0)"


def test_reviewed_approvals_cover_each_delivered_lock_exactly():
    approved = wheel_profile.approvals(sender.SUMS)
    groups = {wheel_profile.GROUPS[profile] for profile in sender.PROFILES}
    assert groups <= {path.split("/")[0] for path in approved}
    for profile in sender.PROFILES:
        rows = sender.requirements(profile, approved).splitlines()
        pins, _, _ = wheel_profile.selection(profile)
        assert [line.split()[0] for line in rows] == [f"{name}=={pins[name]}" for name in sorted(pins)]


def run(capsys, dest, *args, error=None):
    code = sender.main([str(dest), *args])
    reply = json.loads(capsys.readouterr().out)
    if error:
        assert code == 1 and reply["status"] == "error" and reply["result"] is None
        assert reply["error"]["code"] == error, reply
    else:
        assert code == 0 and reply["status"] == "ok" and reply["error"] is None, reply
        return reply["result"]


@pytest.fixture
def source(monkeypatch, tmp_path):
    groups = {wheel_profile.GROUPS[profile]: None for profile in sender.PROFILES}
    sums = tmp_path / "approved"
    for group in groups:
        groups[group] = supply(tmp_path, group)
    sums.write_text("".join(approve(folder).read_text() for folder, _ in groups.values()))
    monkeypatch.setattr(sender, "SUMS", sums)
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "unapproved")
    calls = []

    platforms = [part for name in lock_wheels.PLATFORMS for part in ("--platform", name)]
    assert platforms[:2] == ["--platform", "manylinux_2_28_x86_64"]

    def pip(command, *, env, check, timeout, stdin, stdout, stderr):
        folder, pins = command[-3], command[-1]
        calls.append(folder)
        assert env["PIP_CONFIG_FILE"] == os.devnull and "PIP_EXTRA_INDEX_URL" not in env
        assert stdin == stdout == subprocess.DEVNULL and stderr == subprocess.PIPE and check and timeout > 0
        assert command == [
            sys.executable, "-I", "-B", "-m", "pip", "--isolated", "--no-input",
            "--disable-pip-version-check", "--no-cache-dir", "download", "--index-url", "https://pypi.org/simple",
            *platforms, "--python-version", "3.12.16", "--implementation", "cp", "--abi", "cp312",
            "--no-deps", "--require-hashes", "--only-binary=:all:", "--dest", folder, "-r", pins,
        ]
        original, versions = groups[folder.name]
        expected = []
        for name, version in sorted(versions.items()):
            path = original / f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
            expected.append(f"{name}=={version} --hash=sha256:{sha(path)}")
            shutil.copyfile(path, folder / path.name)
        assert pins.read_text().splitlines() == expected

    monkeypatch.setattr(subprocess, "run", pip)
    return calls


@pytest.mark.parametrize("selected", [("runtime",), ("security-research",), ("rag",),
                                      ("rag", "runtime"), ("runtime", "security-research", "rag")])
def test_only_selected_groups_are_published(tmp_path, capsys, source, selected):
    dest = tmp_path / "wheel inputs"
    receipt = run(capsys, dest, "--select", *selected)
    assert receipt["destination"] == str(dest) and set(receipt["profiles"]) == set(selected)
    groups = [wheel_profile.GROUPS[profile] for profile in selected]
    assert [path.name for path in source] == groups
    assert {path.name for path in dest.iterdir()} == set(groups)
    for profile in selected:
        digest = wheel_profile.assemble(profile, dest, tmp_path / profile, sender.SUMS)
        group = wheel_profile.GROUPS[profile]
        assert receipt["profiles"][profile] == {
            "group": group, "wheel_count": len(list((dest / group).iterdir())), "manifest_sha256": digest,
        }
    run(capsys, dest, "--select", *selected, error="NEW_DESTINATION")
    assert len(source) == len(selected)


@pytest.mark.parametrize("args", [[], ["reporting"], ["rag", "--select", "runtime"],
                                  ["runtime", "--extra-index-url", "unapproved"]])
def test_no_unapproved_download_options(tmp_path, capsys, source, args):
    dest = tmp_path / "out"
    run(capsys, dest, "--select", *args, error="USAGE")
    run(capsys, dest, "--select", "rag", "rag", error="SELECTION")
    assert not source and not dest.exists()


@pytest.mark.parametrize("problem", ["missing", "wrong-target", "duplicate", "version"])
def test_all_requested_approvals_checked_before_network(tmp_path, capsys, source, problem):
    lines = sender.SUMS.read_text().splitlines()
    row = next(line for line in lines if "  rag-light/numpy-" in line)
    lines.remove(row)
    if problem == "wrong-target":
        lines.append(row.replace("py3-none-any", "cp311-cp311-manylinux2014_x86_64"))
    elif problem == "duplicate":
        lines += [row, row.replace("py3-none-any", "cp312-cp312-manylinux2014_x86_64")]
    elif problem == "version":
        lines.append(row.split("numpy-")[0] + "numpy-0.0.1-py3-none-any.whl")
    sender.SUMS.write_text("\n".join(lines) + "\n")
    dest = tmp_path / "out"
    run(capsys, dest, "--select", "runtime", "rag", error="INVALID_SOURCE")
    assert not source and not dest.exists()


@pytest.mark.parametrize(("problem", "code"), [
    ("failure", "DOWNLOAD_FAILED"), ("timeout", "DOWNLOAD_FAILED"), ("tampered", "INVALID_SOURCE"),
    ("missing", "INVALID_SOURCE"), ("collision", "IO_ERROR"),
])
def test_last_group_failure_never_replaces_or_publishes(tmp_path, capsys, monkeypatch, source, problem, code):
    dest = tmp_path / "out"
    original = subprocess.run

    def interrupted(*args, **kwargs):
        original(*args, **kwargs)
        if len(source) == 2:
            path = next(source[-1].iterdir())
            if problem == "failure":
                raise subprocess.CalledProcessError(1, "pip")
            if problem == "timeout":
                raise subprocess.TimeoutExpired("pip", 600)
            if problem == "tampered":
                path.write_bytes(b"wrong bytes")
            elif problem == "missing":
                path.unlink()
            else:
                dest.mkdir()

    monkeypatch.setattr(subprocess, "run", interrupted)
    run(capsys, dest, "--select", "runtime", "rag", error=code)
    assert len(source) == 2 and not any(path.exists() for path in source)
    assert (dest.is_dir() and not list(dest.iterdir())) if problem == "collision" else not dest.exists()
