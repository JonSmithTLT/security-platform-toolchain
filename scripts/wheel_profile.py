"""Assemble or verify one offline CPython 3.12 wheel profile from local files."""

import argparse
import hashlib
import json
import re
import shutil
import sys
import tempfile
from email.parser import BytesHeaderParser
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from packaging.specifiers import SpecifierSet
from packaging.tags import compatible_tags, cpython_tags, parse_tag
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version


if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import lock_wheels


LOCKS = lock_wheels.REQUIREMENTS / "py312"
# This ledger covers every wheel group. A profile needs only its own rows.
CHECKSUMS = LOCKS.parent / "py312-wheels.sha256"
# Reporting can reuse the runtime supply, but has its own six-wheel identity.
GROUPS = {
    "reporting": "core-python",
    "runtime": "core-python",
    "security-research": "security-research-python",
    "rag": "rag-light",
}
REPORTING = {"attrs", "jsonschema", "jsonschema-specifications", "referencing", "rpds-py", "typing-extensions"}
# Rocky Linux 8. A wheel must suit this release, whatever Python patch or glibc the checking machine has.
TARGET = "cp312-manylinux_2_28_x86_64"
PYTHON = lock_wheels.PYTHONS["3.12"]
PLATFORMS = lock_wheels.PLATFORMS
TAGS = set(cpython_tags((3, 12), ["cp312"], PLATFORMS)) | set(compatible_tags((3, 12), "cp312", PLATFORMS))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def selection(profile):
    raw = (LOCKS / f"{GROUPS[profile]}.lock").read_bytes()
    # Git can check out the same committed text as CRLF on the sender.
    # Hash the LF representation. Keep wheel and installation file checks byte-exact.
    raw = raw.replace(b"\r\n", b"\n")
    pins = {}
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([\w.-]+)==([^\s]+)", line)
        require(match, "expected one exact pin per lock line")
        name = canonicalize_name(match[1], validate=True)
        require(name not in pins, f"duplicate pin for {name}")
        pins[name] = str(Version(match[2]))
    selected = REPORTING if profile == "reporting" else set(pins)
    require(selected and selected <= pins.keys(), "incomplete profile lock")
    return pins, selected, hashlib.sha256(raw).hexdigest()


def approvals(path):
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([^/]+/[^/]+\.whl)", line)
        require(match, "expected SHA256SUMS with group/filename.whl paths")
        require(match[2] not in result, "duplicate checksum path")
        result[match[2]] = match[1]
    return result


def directory(path):
    require(path.is_dir() and not path.is_symlink(), "expected an ordinary directory")
    return path


def find_wheels(path, pins, selected):
    files = {}
    for file in directory(path).iterdir():
        require(file.is_file() and not file.is_symlink(), "expected regular wheel files")
        name, version, _, tags = parse_wheel_filename(file.name)
        require(pins.get(name) == str(version), f"unexpected package or version for {name}")
        require(name not in files, f"duplicate wheel for {name}")
        require(TAGS & tags, f"wrong wheel target for {name}")
        files[name] = file
    missing = selected - files.keys()
    require(not missing, "missing wheels for " + ", ".join(sorted(missing)))
    return files


def check_metadata(path, name, version):
    # Check the archive's declarations as well as the filename. Never import a wheel.
    with ZipFile(path) as archive:
        roots = {item.filename.partition("/")[0] for item in archive.infolist()
                 if item.filename.partition("/")[0].endswith(".dist-info")}
        require(len(roots) == 1, f"expected one metadata directory for {name}")
        root = roots.pop()
        distribution, sep, release = root.removesuffix(".dist-info").rpartition("-")
        require(sep and canonicalize_name(distribution, validate=True) == name and str(Version(release)) == version,
                f"wrong metadata directory for {name}")

        def headers(kind):
            entries = [item for item in archive.infolist() if item.filename == f"{root}/{kind}"]
            require(len(entries) == 1, f"expected one {kind} for {name}")
            return BytesHeaderParser().parsebytes(archive.read(entries[0]))

        metadata = headers("METADATA")
        for field in ("Name", "Version"):
            require(len(metadata.get_all(field, [])) == 1, f"expected one {field} for {name}")
        require(len(metadata.get_all("Requires-Python", [])) <= 1, f"duplicate Python requirement for {name}")
        require(canonicalize_name(metadata.get("Name", "")) == name, f"wrong metadata name for {name}")
        require(str(Version(metadata.get("Version", ""))) == version, f"wrong metadata version for {name}")
        python = SpecifierSet(metadata.get("Requires-Python", ""))
        require(python.contains(PYTHON), f"incompatible Python requirement for {name}")
        advertised = parse_wheel_filename(path.name)[3] & TAGS
        require(any(parse_tag(tag) & advertised for tag in headers("WHEEL").get_all("Tag", [])),
                f"wrong internal wheel tag for {name}")


def describe(profile, wheels, *, approved=None, expected=None):
    require((approved is None) != (expected is None), "supply approved checksums or a manifest digest")
    pins, selected, lock_hash = selection(profile)
    files = find_wheels(wheels, {name: pins[name] for name in selected}, selected)
    group = GROUPS[profile]
    entries = []
    lines = []
    for name in sorted(selected):
        file = files[name]
        with file.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if approved is not None:
            require(approved.get(f"{group}/{file.name}") == digest, f"missing or incorrect checksum for {name}")

        entries.append({"filename": file.name, "sha256": digest, "size_bytes": file.stat().st_size})
        lines.append(f"{name}=={pins[name]} --hash=sha256:{digest}\n")
    requirements = "".join(lines).encode("ascii")
    manifest = {
        "format": "spt.wheel-profile/1",
        "profile": profile,
        "target": TARGET,
        "source_lock": f"requirements/py312/{group}.lock",
        "source_lock_sha256": lock_hash,
        "requirements_sha256": hashlib.sha256(requirements).hexdigest(),
        "wheels": entries,
    }
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fingerprint = hashlib.sha256(raw).hexdigest()
    if expected is not None:
        require(fingerprint == expected, "profile does not match approved digest")
    # Read ZIP metadata only after matching the independently approved bytes.
    for name, path in files.items():
        check_metadata(path, name, pins[name])
    return requirements, raw, fingerprint


def assemble(profile, source, destination, checksums):
    require(not destination.exists() and not destination.is_symlink(), "select a new output directory")
    require(not destination.resolve().is_relative_to(source.resolve()), "output must be outside the source")
    pins, selected, _ = selection(profile)
    files = find_wheels(directory(source) / GROUPS[profile], pins, selected)
    approved = approvals(checksums)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        stage = Path(temporary) / "profile"
        wheels = stage / "wheels"
        wheels.mkdir(parents=True)
        for name in selected:
            shutil.copyfile(files[name], wheels / files[name].name)
        requirements, manifest, digest = describe(profile, wheels, approved=approved)
        (stage / "requirements.txt").write_bytes(requirements)
        (stage / "wheel-profile.json").write_bytes(manifest)
        stage.rename(destination)
    return digest


def verify(profile, folder, expected):
    require(isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected), "invalid manifest digest")
    require({p.name for p in directory(folder).iterdir()} == {"wheel-profile.json", "requirements.txt", "wheels"},
            "unexpected or missing profile files")
    for name in ("wheel-profile.json", "requirements.txt"):
        path = folder / name
        require(path.is_file() and not path.is_symlink(), "expected regular profile files")
    requirements, manifest, digest = describe(profile, folder / "wheels", expected=expected)
    require((folder / "wheel-profile.json").read_bytes() == manifest, "manifest differs from inventory")
    require((folder / "requirements.txt").read_bytes() == requirements, "incorrect installation requirements")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("assemble", help="copy selected wheels to a new folder")
    build.add_argument("profile", choices=GROUPS)
    build.add_argument("source", type=Path, help="existing py312 root containing group directories")
    build.add_argument("destination", type=Path)
    build.add_argument("--checksums", type=Path, required=True, help="independently approved SHA256SUMS")
    check = commands.add_parser("verify", help="check a profile before installing")
    check.add_argument("profile", choices=GROUPS)
    check.add_argument("folder", type=Path)
    check.add_argument("--manifest-sha256", required=True, help="independently supplied manifest digest")
    args = parser.parse_args()
    try:
        require(sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 12), "use CPython 3.12")
        if args.command == "assemble":
            digest = assemble(args.profile, args.source, args.destination, args.checksums)
        else:
            digest = verify(args.profile, args.folder, args.manifest_sha256)
    except (ValueError, OSError, BadZipFile, RuntimeError) as exc:
        parser.exit(1, f"wheel profile failed: {exc}\n")
    print(json.dumps({"profile": args.profile, "manifest_sha256": digest}))


if __name__ == "__main__":
    main()
