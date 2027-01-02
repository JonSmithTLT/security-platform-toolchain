#!/usr/bin/env -S python3.12 -I -B
"""Download the CPython 3.12 wheelhouse: the wheels that the committed ledger names, and nothing else.

requirements/py312-wheels.sha256 names one wheel and its SHA-256 for every pin in requirements/py312.
pip gets these hashes, and this script compares every downloaded file with the ledger again.
The new folder holds one folder per group, SHA256SUMS and wheelhouse-manifest.json. SHA256SUMS holds the
ledger rows of the selected groups. The folder appears only if every group is complete.
This script writes nowhere else.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import host_pip
from scripts import lock_wheels
from scripts.lock_wheels import Problem, require


PYTHON = "3.12"
ABI = "cp" + PYTHON.replace(".", "")
LOCKS = lock_wheels.REQUIREMENTS / f"py{PYTHON.replace('.', '')}"


def approved(folder):
    """The pins and ledger rows of each group. Refuse files that disagree before any download."""
    lock_wheels.check(PYTHON, folder)
    groups = {}
    for row in lock_wheels.committed(lock_wheels.ledger_path(folder)).decode("utf-8").splitlines():
        group, filename = row[66:].split("/")
        groups.setdefault(group, {})[lock_wheels.parse_wheel(filename)[0]] = (filename, row[:64])
    pins = {}
    for group in groups:
        text = lock_wheels.committed(folder / f"{group}.lock").decode("utf-8")
        pins[group] = lock_wheels.read_pins(text, f"{group}.lock")
    return groups, pins


def download(python, group, requirements, folder, cache):
    """Let pip take exactly one approved file for each pin."""
    command = [
        python, "-I", "-B", "-m", "pip", "--isolated", "--no-input", "--disable-pip-version-check",
        "--cache-dir", str(cache), "download", "--index-url", "https://pypi.org/simple",
        # The target is fixed. A newer build host must not get wheels for its own glibc or Python.
        "--python-version", lock_wheels.PYTHONS[PYTHON], "--implementation", "cp", "--abi", ABI,
        *(part for name in lock_wheels.PLATFORMS for part in ("--platform", name)),
        "--no-deps", "--require-hashes", "--only-binary=:all:", "--dest", str(folder), "-r", str(requirements),
    ]
    # Ignore the pip settings of the host. Keep its proxy variables: the hashes decide what is accepted.
    env = {**os.environ, "PIP_CONFIG_FILE": os.devnull}
    try:
        proc = subprocess.run(command, env=env, timeout=3600, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        raise Problem(f"{group}: pip did not finish in {exc.timeout} seconds") from exc
    require(proc.returncode == 0, f"{group}: pip download failed\n{proc.stdout[-4000:].strip()}")


def verify(group, folder, wheels):
    """Compare names and bytes with the ledger, without trusting pip's own check."""
    found = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in folder.iterdir()}
    different = sorted({name for name, _ in found.items() ^ dict(wheels.values()).items()})
    require(not different, f"{group}: these files differ from the ledger: {', '.join(different)}")


def manifest(groups):
    entries = []
    for group, wheels in groups.items():
        for filename, digest in sorted(wheels.values()):
            package, version = filename.split("-")[:2]
            entries.append({
                "package": package, "version": version, "filename": filename, "group": group, "sha256": digest,
                "python_target": ABI, "platform_target": "linux_x86_64",
                "source_lock": f"{group}.lock",
            })
    return {"schema_version": "1.0.0", "python": PYTHON, "platform": "linux_x86_64",
            "wheels": entries}


def fetch(destination, selected=(), locks=None):
    locks = locks or LOCKS
    destination = destination.absolute()
    require(not os.path.lexists(destination), f"{destination} exists. Choose a new folder.")
    require(destination.parent.is_dir(), f"{destination.parent} is not a folder")
    groups, pins = approved(locks)
    unknown = sorted(set(selected) - groups.keys())
    require(not unknown, f"no such group in {locks.name}: {', '.join(unknown)}")
    groups = {group: wheels for group, wheels in groups.items() if not selected or group in selected}
    problems = []
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        work = Path(temporary)
        stage = work / "wheels"
        try:
            python = host_pip.python(work / "python")
        except ValueError as exc:
            raise Problem(str(exc)) from exc
        for group, wheels in groups.items():
            folder = stage / group
            folder.mkdir(parents=True)
            requirements = work / f"{group}.txt"
            requirements.write_text("".join(f"{name}=={version} --hash=sha256:{wheels[name][1]}\n"
                                            for name, version in pins[group].items()), encoding="ascii")
            try:
                download(python, group, requirements, folder, work / "cache")
                verify(group, folder, wheels)
            except Problem as exc:
                problems.append(str(exc))
                print(f"FAILED {group}", flush=True)
            else:
                print(f"{group}: {len(wheels)} wheels", flush=True)
        # Try every group, so that one run names every failure. Publish nothing if one failed.
        require(not problems, "\n".join(problems))
        rows = [f"{digest}  {group}/{filename}\n"
                for group, wheels in groups.items() for filename, digest in wheels.values()]
        (stage / "SHA256SUMS").write_bytes("".join(rows).encode("utf-8"))
        (stage / "wheelhouse-manifest.json").write_bytes(
            (json.dumps(manifest(groups), indent=2) + "\n").encode("utf-8"))
        stage.rename(destination)
    return len(groups), len(rows)


def main(argv=None):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "commands"))
    import command_help

    me = command_help.typed()
    parser = command_help.Parser(
        prog=me, description="Downloads the Python packages that an image needs, each checked against the checksum in this repository.",
        guide="docs/tasks/offline-search-image.md", then="Carry the folder to the machine without internet.",
        calls=[(f"{me} --group core-python wheels", "The packages of spt-search, into the new folder wheels"), (f"{me} wheels", "Those of every image")])
    parser.add_argument("destination", type=Path, help="new folder for the wheels; its parent must exist")
    parser.add_argument("--group", action="append", default=[], help="only this group. Can be given again (default: all)")
    args = parser.parse_args(argv)
    try:
        groups, wheels = fetch(args.destination, args.group)
    except (Problem, OSError) as exc:
        print(f"fetch_wheelhouse: {exc}", file=sys.stderr)
        return 1
    print(f"{groups} groups, {wheels} wheels, all match {LOCKS.name}-wheels.sha256")
    return 0


if __name__ == "__main__":
    sys.exit(main())
