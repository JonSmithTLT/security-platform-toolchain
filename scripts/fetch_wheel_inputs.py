#!/usr/bin/env -S python3.12 -I -B
"""Download selected, hash-approved CPython 3.12 wheels on a connected Linux sender."""

import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from zipfile import BadZipFile

from packaging.utils import parse_wheel_filename


if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import wheel_profile
from scripts.research_delivery import publish, spt


PROFILES = ("runtime", "security-research", "rag")
SUMS = wheel_profile.CHECKSUMS


def requirements(profile, approved):
    """Only emit validated lock pins with one authorized target wheel each."""
    pins, selected, _ = wheel_profile.selection(profile)
    group = wheel_profile.GROUPS[profile]
    rows = {}
    for path, digest in approved.items():
        parent, filename = path.split("/")
        if parent != group:
            continue
        name, version, _, tags = parse_wheel_filename(filename)
        spt.require(name not in rows and pins.get(name) == str(version) and tags & wheel_profile.TAGS,
                    "INVALID_SOURCE", f"Check duplicate, version or target in py312-wheels.sha256 for {path}.")
        rows[name] = f"{name}=={version} --hash=sha256:{digest}\n"
    spt.require(rows.keys() == selected, "INVALID_SOURCE", f"Match {group} checksums to its full lock.")
    return "".join(rows[name] for name in sorted(rows))


def diagnostic(error, pins):
    # Report only trusted labels and pins. Do not echo registry URLs or arbitrary pip output.
    log = (error.stderr or b"")[-16384:].decode(errors="replace").lower()
    categories = [
        ("do not match the hashes", "wheel hash mismatch"),
        ("certificate verify failed", "certificate verification failed"),
        ("connection", "connection failed"),
        ("no matching distribution", "no matching binary"),
        ("no space left", "insufficient space"),
    ]
    reason = next((label for marker, label in categories if marker in log), "check access, hashes and disk space")
    pin = next((row.split()[0] for row in pins.read_text().splitlines() if row.split()[0].lower() in log), None)
    return f"{reason} ({pin})" if pin else reason


def download(pins, folder):
    command = [
        sys.executable, "-I", "-B", "-m", "pip", "--isolated", "--no-input",
        "--disable-pip-version-check", "--no-cache-dir", "download", "--index-url", "https://pypi.org/simple",
        *(part for name in wheel_profile.PLATFORMS for part in ("--platform", name)),
        "--python-version", wheel_profile.PYTHON, "--implementation", "cp", "--abi", "cp312",
        "--no-deps", "--require-hashes", "--only-binary=:all:", "--dest", folder, "-r", pins,
    ]
    # Ignore sender pip configuration, including system indexes and find-links.
    env = {"PIP_CONFIG_FILE": os.devnull, "HOME": str(pins.parent), "PATH": os.defpath}
    try:
        subprocess.run(command, env=env, check=True, timeout=600, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        reason = f"exit {exc.returncode}" if isinstance(exc, subprocess.CalledProcessError) else "timeout"
        raise spt.Problem("DOWNLOAD_FAILED", f"pip {reason} downloading {folder.name}. "
                          f"{diagnostic(exc, pins)}.") from exc


def fetch(destination, requested):
    spt.require(sys.platform == "linux" and platform.machine() in ("x86_64", "amd64")
                and sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 12),
                "UNSUPPORTED", "Use Linux x86-64 with CPython 3.12.")
    spt.require(requested and len(set(requested)) == len(requested) and set(requested) <= set(PROFILES),
                "SELECTION", "Select one or more wheel profiles, each only once.")
    destination = destination.absolute()
    spt.directory(destination.parent)
    spt.require(not os.path.lexists(destination), "NEW_DESTINATION", "Choose a new wheel source directory.")
    approved = wheel_profile.approvals(SUMS)
    plans = {profile: requirements(profile, approved) for profile in requested}
    result = {}
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        stage = Path(tmp) / "py312"
        for profile, rows in plans.items():
            group = wheel_profile.GROUPS[profile]
            folder = stage / group
            folder.mkdir(parents=True)
            pins = Path(tmp) / f"{group}.txt"
            pins.write_text(rows, encoding="ascii")
            download(pins, folder)
            _, manifest, digest = wheel_profile.describe(profile, folder, approved=approved)
            result[profile] = {"group": group, "wheel_count": len(json.loads(manifest)["wheels"]),
                               "manifest_sha256": digest}
        publish(stage, destination)
    return {"destination": str(destination), "profiles": result}


class Parser(spt.Parser):
    def error(self, message):
        raise spt.Problem("USAGE", "Check arguments with fetch_wheel_inputs.py --help.")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("destination", type=Path, help="new py312 source directory")
    parser.add_argument("--select", required=True, nargs="+", choices=PROFILES, action=spt.Once)
    try:
        args = parser.parse_args(argv)
        result = fetch(args.destination, args.select)
    except spt.Problem as exc:
        code, message = exc.code, str(exc)
    except (ValueError, BadZipFile) as exc:
        code, message = "INVALID_SOURCE", f"Check py312-wheels.sha256, locks and downloaded wheels. {exc}"
    except (RuntimeError, OSError) as exc:
        code, message = "IO_ERROR", f"Check source files, space and atomic publication support. {exc}"
    else:
        print(json.dumps({"status": "ok", "result": result, "error": None}))
        return 0
    print(json.dumps({"status": "error", "result": None, "error": {"code": code, "message": message}}))
    return 1


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
