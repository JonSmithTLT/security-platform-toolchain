"""Use tiny metadata-only wheels. Real offline installs are a separate acceptance check."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

from scripts import wheel_profile as profiles


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "wheel_profile.py"
REPORTING = {"attrs", "jsonschema", "jsonschema-specifications", "referencing", "rpds-py", "typing-extensions"}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wheel(folder, name, version, tag="py3-none-any", *, internal=None, python=">=3.9", extra=""):
    stem = f"{name.replace('-', '_')}-{version}"
    path = folder / f"{stem}-{tag}.whl"
    with ZipFile(path, "w") as archive:
        archive.writestr(f"{stem}.dist-info/WHEEL", f"Wheel-Version: 1.0\nTag: {internal or tag}\n")
        archive.writestr(f"{stem}.dist-info/METADATA",
                         f"Name: {name}\nVersion: {version}\nRequires-Python: {python}\n{extra}")
    return path


def approve(folder):
    path = folder.parent / "SHA256SUMS"
    path.write_text("".join(f"{sha(file)}  {folder.name}/{file.name}\n" for file in folder.iterdir()))
    return path


def supply(tmp_path, group):
    folder = tmp_path / "input" / group
    folder.mkdir(parents=True)
    pins = {}
    for line in (ROOT / "requirements" / "py311" / f"{group}.lock").read_text().splitlines():
        if line and not line.lstrip().startswith("#"):
            name, version = line.split("==")
            pins[name] = version
            wheel(folder, name, version)
    return folder, pins


@pytest.mark.parametrize(("profile", "group"), [
    ("reporting", "core-python"), ("security-research", "security-research-python"), ("rag", "rag-light"),
])
def test_independent_profile_and_hash_locked_install_file(tmp_path, profile, group):
    source, pins = supply(tmp_path, group)
    target = tmp_path / "out"
    selected = REPORTING if profile == "reporting" else set(pins)
    expected = []
    for name in sorted(selected):
        file = next(source.glob(f"{name.replace('-', '_')}-*.whl"))
        expected.append(f"{name}=={pins[name]} --hash=sha256:{sha(file)}")
    digest = profiles.assemble(profile, source.parent, target, approve(source))
    assert profiles.verify(profile, target, digest) == digest == sha(target / "wheel-profile.json")
    with pytest.raises(ValueError, match="digest"):
        profiles.verify(profile, target, None)
    assert (target / "requirements.txt").read_text().splitlines() == expected
    assert len(list((target / "wheels").iterdir())) == len(selected)
    with pytest.raises(ValueError, match="new output"):
        profiles.assemble(profile, source.parent, target, approve(source))
    assert profiles.verify(profile, target, digest) == digest


def test_cli_accepts_compatible_native_and_abi3_wheels(tmp_path):
    source, pins = supply(tmp_path, "core-python")
    for path in source.iterdir():
        path.unlink()
    for name in REPORTING:
        tag = "cp311-cp311-manylinux_2_17_x86_64" if name == "rpds-py" else "cp39-abi3-manylinux2014_x86_64"
        wheel(source, name, pins[name], tag)
    target = tmp_path / "out"
    command = [sys.executable, str(SCRIPT)]
    run = subprocess.run([*command, "assemble", "reporting", source.parent, target, "--checksums", approve(source)],
                         capture_output=True, check=True, timeout=10)
    digest = sha(target / "wheel-profile.json")
    assert json.loads(run.stdout) == {"profile": "reporting", "manifest_sha256": digest}
    check = [*command, "verify", "reporting", target, "--manifest-sha256"]
    assert subprocess.run([*check, digest], capture_output=True, check=True, timeout=10).stdout == run.stdout
    assert subprocess.run([*check, "0" * 64], capture_output=True, timeout=10).returncode == 1


@pytest.mark.parametrize("problem", [
    "missing", "extra", "duplicate", "version", "modified", "missing-hash", "duplicate-hash",
    "cp312-cp312-manylinux2014_x86_64", "cp311-cp311-manylinux_2_28_x86_64", "cp311-cp311-manylinux2014_aarch64",
    "internal-tag", "requires-python", "duplicate-name", "duplicate-version", "duplicate-python",
])
def test_bad_input_never_publishes(tmp_path, problem):
    source, pins = supply(tmp_path, "rag-light")
    name = "numpy"
    path = next(source.glob("numpy-*.whl"))
    if problem == "extra":
        wheel(source, "extra", "1.0")
    elif problem == "duplicate":
        wheel(source, name, pins[name], "cp311-cp311-manylinux2014_x86_64")
    elif problem == "version":
        path.unlink()
        wheel(source, name, "0.0.1")
    elif problem.startswith("cp"):
        path.unlink()
        wheel(source, name, pins[name], problem)
    elif problem == "internal-tag":
        wheel(source, name, pins[name], internal="cp312-cp312-win_amd64")
    elif problem == "requires-python":
        wheel(source, name, pins[name], python=">=3.12")
    elif problem.startswith("duplicate-") and problem != "duplicate-hash":
        field = {"duplicate-name": "Name: other", "duplicate-version": "Version: 0.0.1",
                 "duplicate-python": "Requires-Python: >=3.12"}[problem]
        wheel(source, name, pins[name], extra=field + "\n")
    sums = approve(source)
    if problem == "missing":
        path.unlink()
    elif problem == "modified":
        path.write_bytes(path.read_bytes() + b"x")
    elif problem == "missing-hash":
        sums.write_text("")
    elif problem == "duplicate-hash":
        sums.write_text(sums.read_text() * 2)
    target = tmp_path / "out"
    with pytest.raises(ValueError):
        profiles.assemble("rag", source.parent, target, sums)
    assert not target.exists()


@pytest.mark.parametrize("problem", ["missing", "extra", "changed", "linked", "wheel-profile.json", "requirements.txt"])
def test_transfer_must_match_approved_inventory(tmp_path, problem):
    source, _ = supply(tmp_path, "rag-light")
    target = tmp_path / "out"
    digest = profiles.assemble("rag", source.parent, target, approve(source))
    path = next((target / "wheels").iterdir())
    if problem == "missing":
        path.unlink()
    elif problem == "extra":
        wheel(target / "wheels", "extra", "1.0")
    elif problem == "changed":
        path.write_bytes(path.read_bytes() + b"x")
    elif problem == "linked":
        path.unlink()
        path.symlink_to(source / path.name)
    else:
        (target / problem).write_text("")
    with pytest.raises(ValueError):
        profiles.verify("rag", target, digest)


def test_split_metadata_is_rejected_before_publication(tmp_path):
    source, pins = supply(tmp_path, "rag-light")
    path = next(source.glob("numpy-*.whl"))
    with ZipFile(path, "w") as archive:
        archive.writestr("first.dist-info/WHEEL", "Wheel-Version: 1.0\nTag: py3-none-any\n")
        archive.writestr("second.dist-info/METADATA", f"Name: numpy\nVersion: {pins['numpy']}\n")
    target = tmp_path / "out"
    with pytest.raises(ValueError, match="one metadata directory"):
        profiles.assemble("rag", source.parent, target, approve(source))
    assert not target.exists()


def test_source_lock_line_endings_only_are_portable(tmp_path, monkeypatch):
    source, _ = supply(tmp_path, "core-python")
    lock = tmp_path / "core-python.lock"
    original = (profiles.LOCKS / lock.name).read_bytes().replace(b"\r\n", b"\n")
    monkeypatch.setattr(profiles, "LOCKS", tmp_path)
    lock.write_bytes(original.replace(b"\n", b"\r\n"))
    target = tmp_path / "out"
    digest = profiles.assemble("reporting", source.parent, target, approve(source))
    lock.write_bytes(original)
    assert profiles.verify("reporting", target, digest) == digest
    lock.write_bytes(original + b"# change\n")
    with pytest.raises(ValueError, match="approved digest"):
        profiles.verify("reporting", target, digest)
    lock.write_bytes(original)
    install = target / "requirements.txt"
    install.write_bytes(install.read_bytes().replace(b"\n", b"\r\n"))
    with pytest.raises(ValueError, match="installation requirements"):
        profiles.verify("reporting", target, digest)
