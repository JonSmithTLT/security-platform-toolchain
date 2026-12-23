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


def wheel(folder, name, version, tag="py3-none-any", *, internal=None, python=">=3.9", extra="", metadata_stem=None):
    stem = f"{name.replace('-', '_')}-{version}"
    path = folder / f"{stem}-{tag}.whl"
    info = f"{metadata_stem or stem}.dist-info"
    with ZipFile(path, "w") as archive:
        archive.writestr(f"{info}/WHEEL", f"Wheel-Version: 1.0\nTag: {internal or tag}\n")
        archive.writestr(f"{info}/METADATA",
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
    for line in (ROOT / "requirements" / "py312" / f"{group}.lock").read_text().splitlines():
        if line and not line.lstrip().startswith("#"):
            name, version = line.split("==")
            pins[name] = version
            wheel(folder, name, version)
    return folder, pins


@pytest.mark.parametrize(("profile", "group"), [
    ("reporting", "core-python"), ("runtime", "core-python"),
    ("security-research", "security-research-python"), ("rag", "rag-light"),
])
def test_independent_profile_and_hash_locked_install_file(tmp_path, profile, group):
    source, pins = supply(tmp_path, group)
    target = tmp_path / "out"
    selected = REPORTING if profile == "reporting" else set(pins)
    expected = []
    inventory = []
    for name in sorted(selected):
        file = next(source.glob(f"{name.replace('-', '_')}-*.whl"))
        expected.append(f"{name}=={pins[name]} --hash=sha256:{sha(file)}")
        inventory.append({"filename": file.name, "sha256": sha(file), "size_bytes": file.stat().st_size})
    digest = profiles.assemble(profile, source.parent, target, approve(source))
    assert profiles.verify(profile, target, digest) == digest == sha(target / "wheel-profile.json")
    lock = f"requirements/py312/{group}.lock"
    install = ("\n".join(expected) + "\n").encode("ascii")
    manifest = {
        "format": "spt.wheel-profile/1",
        "profile": profile,
        "target": "cp312-manylinux_2_28_x86_64",
        "source_lock": lock,
        "source_lock_sha256": hashlib.sha256((ROOT / lock).read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
        "requirements_sha256": hashlib.sha256(install).hexdigest(),
        "wheels": inventory,
    }
    encoded = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    assert (target / "wheel-profile.json").read_bytes() == encoded
    with pytest.raises(ValueError, match="digest"):
        profiles.verify(profile, target, None)
    assert (target / "requirements.txt").read_bytes() == install
    assert len(list((target / "wheels").iterdir())) == len(selected)
    with pytest.raises(ValueError, match="new output"):
        profiles.assemble(profile, source.parent, target, approve(source))
    assert profiles.verify(profile, target, digest) == digest


def test_shared_core_supply_keeps_approvals_and_profiles_distinct(tmp_path):
    source, _ = supply(tmp_path, "core-python")
    reporting, runtime = tmp_path / "reporting", tmp_path / "runtime"
    sums = approve(source)
    full = profiles.assemble("runtime", source.parent, runtime, sums)
    small = profiles.assemble("reporting", source.parent, reporting, sums)
    assert small != full
    # Keep every wheel in the source but approve only those required for reporting.
    wheels = list((reporting / "wheels").iterdir())
    assert len(wheels) == 6
    for path in wheels:
        assert path.read_bytes() == (runtime / "wheels" / path.name).read_bytes()
    sums.write_text("".join(f"{sha(path)}  core-python/{path.name}\n" for path in wheels))
    assert profiles.assemble("reporting", source.parent, tmp_path / "again", sums) == small
    with pytest.raises(ValueError, match="checksum"):
        profiles.assemble("runtime", source.parent, tmp_path / "unapproved", sums)
    assert not (tmp_path / "unapproved").exists()
    with pytest.raises(ValueError, match="missing wheels"):
        profiles.verify("runtime", reporting, small)
    with pytest.raises(ValueError, match="unexpected package"):
        profiles.verify("reporting", runtime, full)
    with pytest.raises(ValueError, match="approved digest"):
        profiles.verify("runtime", runtime, small)
    assert profiles.verify("reporting", reporting, small) == small
    assert profiles.verify("runtime", runtime, full) == full


@pytest.mark.parametrize(("profile", "group"), [
    ("rag", "rag-light"), ("security-research", "security-research-python"),
])
def test_optional_wheel_cannot_borrow_a_core_approval(tmp_path, profile, group):
    source, _ = supply(tmp_path, group)
    sums = approve(source)
    # Correct bytes and filename, but one approval belongs to a different group.
    sums.write_text(sums.read_text().replace(f"  {group}/", "  core-python/", 1))
    with pytest.raises(ValueError, match="checksum"):
        profiles.assemble(profile, source.parent, tmp_path / "out", sums)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("profile", ["reporting", "runtime"])
def test_cli_accepts_compatible_native_and_abi3_wheels(tmp_path, profile):
    source, pins = supply(tmp_path, "core-python")
    for path in source.iterdir():
        path.unlink()
    selected = REPORTING if profile == "reporting" else pins
    for name in selected:
        tag = "cp312-cp312-manylinux_2_28_x86_64" if name == "rpds-py" else "cp39-abi3-manylinux2014_x86_64"
        wheel(source, name, pins[name], tag)
    target = tmp_path / "out"
    command = [sys.executable, str(SCRIPT)]
    run = subprocess.run([*command, "assemble", profile, source.parent, target, "--checksums", approve(source)],
                         capture_output=True, check=True, timeout=10)
    digest = sha(target / "wheel-profile.json")
    assert json.loads(run.stdout) == {"profile": profile, "manifest_sha256": digest}
    check = [*command, "verify", profile, target, "--manifest-sha256"]
    assert subprocess.run([*check, digest], capture_output=True, check=True, timeout=10).stdout == run.stdout
    assert subprocess.run([*check, "0" * 64], capture_output=True, timeout=10).returncode == 1


@pytest.mark.parametrize(("profile", "group", "name"), [
    ("rag", "rag-light", "numpy"), ("runtime", "core-python", "pyyaml"),
])
@pytest.mark.parametrize("problem", [
    "missing", "extra", "duplicate", "version", "modified", "missing-hash", "duplicate-hash",
    "cp311-cp311-manylinux2014_x86_64", "cp313-cp313-manylinux2014_x86_64", "cp312-cp312-manylinux_2_29_x86_64",
    "cp312-cp312-manylinux2014_aarch64",
    "internal-tag", "requires-python", "duplicate-name", "duplicate-version", "duplicate-python",
    "wrong-directory-name", "wrong-directory-version",
])
def test_bad_input_never_publishes(tmp_path, problem, profile, group, name):
    source, pins = supply(tmp_path, group)
    path = next(source.glob(f"{name}-*.whl"))
    if problem == "extra":
        wheel(source, "extra", "1.0")
    elif problem == "duplicate":
        wheel(source, name, pins[name], "cp312-cp312-manylinux2014_x86_64")
    elif problem == "version":
        path.unlink()
        wheel(source, name, "0.0.1")
    elif problem.startswith("cp"):
        path.unlink()
        wheel(source, name, pins[name], problem)
    elif problem == "internal-tag":
        wheel(source, name, pins[name], internal="cp312-cp312-win_amd64")
    elif problem == "requires-python":
        wheel(source, name, pins[name], python=">=3.13")
    elif problem == "wrong-directory-name":
        wheel(source, name, pins[name], metadata_stem=f"other-{pins[name]}")
    elif problem == "wrong-directory-version":
        wheel(source, name, pins[name], metadata_stem=f"{name}-0.0.1")
    elif problem.startswith("duplicate-") and problem != "duplicate-hash":
        field = {"duplicate-name": "Name: other", "duplicate-version": "Version: 0.0.1",
                 "duplicate-python": "Requires-Python: >=3.13"}[problem]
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
        profiles.assemble(profile, source.parent, target, sums)
    assert not target.exists()


@pytest.mark.parametrize(("profile", "group"), [("rag", "rag-light"), ("runtime", "core-python")])
@pytest.mark.parametrize("problem", ["missing", "extra", "changed", "linked", "wheel-profile.json", "requirements.txt"])
def test_transfer_must_match_approved_inventory(tmp_path, problem, profile, group):
    source, _ = supply(tmp_path, group)
    target = tmp_path / "out"
    digest = profiles.assemble(profile, source.parent, target, approve(source))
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
        profiles.verify(profile, target, digest)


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


@pytest.mark.parametrize("profile", ["reporting", "runtime"])
def test_source_lock_line_endings_only_are_portable(tmp_path, monkeypatch, profile):
    source, _ = supply(tmp_path, "core-python")
    lock = tmp_path / "core-python.lock"
    original = (profiles.LOCKS / lock.name).read_bytes().replace(b"\r\n", b"\n")
    monkeypatch.setattr(profiles, "LOCKS", tmp_path)
    lock.write_bytes(original.replace(b"\n", b"\r\n"))
    target = tmp_path / "out"
    digest = profiles.assemble(profile, source.parent, target, approve(source))
    lock.write_bytes(original)
    assert profiles.verify(profile, target, digest) == digest
    lock.write_bytes(original + b"# change\n")
    with pytest.raises(ValueError, match="approved digest"):
        profiles.verify(profile, target, digest)
    lock.write_bytes(original)
    install = target / "requirements.txt"
    install.write_bytes(install.read_bytes().replace(b"\n", b"\r\n"))
    with pytest.raises(ValueError, match="installation requirements"):
        profiles.verify(profile, target, digest)
