#!/usr/bin/env python3
"""Qualify locally loaded Python runtime images as a non-root Linux recipient."""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

if __package__:
    from .qualify_file_jobs import expect, require, sha
else:  # Direct invocation with python -I.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from qualify_file_jobs import expect, require, sha


ROOT = Path(__file__).resolve().parents[1]
LOCK = "requirements/py312/core-python.lock"
PARENT = "python-runtime"
# Probe the actual default interpreter and UID before applying any mount mapping.
PROBE = """
import importlib, json, os, re, sqlite3, ssl, sys
from importlib.metadata import distributions, version
from pathlib import Path

base = Path('/usr/local/share/spt/python-runtime')
names, modules = json.loads(sys.argv[1])
installed = {re.sub('[-_.]+', '-', dist.name).lower() for dist in distributions()}
for module in modules:
    importlib.import_module(module)
db = sqlite3.connect(':memory:')
db.execute('create virtual table docs using fts5(text)')
db.execute("insert into docs values ('quiet ferry')")
hit = db.execute("select text from docs where docs match 'ferry'").fetchone()
print(json.dumps({
    'uid': os.getuid(), 'gid': os.getgid(), 'implementation': sys.implementation.name,
    'python': sys.version.split()[0], 'ssl': ssl.OPENSSL_VERSION, 'fts5': hit,
    'manifest': (base / 'wheel-profile.json').read_bytes().decode(),
    'requirements': (base / 'requirements.txt').read_bytes().decode(),
    'versions': {name: version(name) for name in installed.union(names)}, 'imports': modules,
}))
"""


def command(engine):
    return [engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec"]


def run(argv, code=0):
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
    require(proc.returncode == code, f"expected exit {code}, got {proc.returncode}: "
            + proc.stderr[-800:].decode(errors="replace"))
    return proc


def check_runtime(engine, image, digest, symbolic=False):
    raw = (ROOT / LOCK).read_bytes().replace(b"\r\n", b"\n")
    pins = dict(line.split("==") for line in raw.decode().splitlines() if line and not line.lstrip().startswith("#"))
    aliases = {"pyyaml": "yaml", "python-dotenv": "dotenv", "python-dateutil": "dateutil"}
    direct = (ROOT / LOCK).with_suffix(".in").read_text(encoding="utf-8").splitlines()
    names = [line.split("==")[0] for line in direct if line and not line.startswith("#")]
    modules = [aliases.get(name, name.replace("-", "_")) for name in names]
    if symbolic:
        pins["angr"] = "9.2.127"
        modules.append("angr")
    proc = run([*command(engine), image, "python3", "-I", "-B", "-c", PROBE, json.dumps([list(pins), modules])])
    data = json.loads(proc.stdout)
    expect(data, uid=1001, gid=1001, implementation="cpython", imports=modules, fts5=["quiet ferry"])
    require(data["python"].startswith("3.12.") and data["ssl"].startswith("OpenSSL "), "wrong Python or SSL")
    require(sha(data["manifest"].encode()) == digest, "unapproved runtime profile")
    expect(json.loads(data["manifest"]), format="spt.wheel-profile/1", profile="runtime",
           source_lock=LOCK, source_lock_sha256=sha(raw), requirements_sha256=sha(data["requirements"].encode()))
    for name, version in pins.items():
        require(data["versions"][name] == version, f"expected {name}=={version}, got {data['versions'][name]}")
    return {"python": data["python"], "ssl": data["ssl"], "imports": len(modules), "pins": len(pins),
            "installed_count": len(data["versions"]), "installed_versions": data["versions"]}


def qualify(args, images, output, summary):
    # Preserve partial evidence and the failed stage if a downstream image fails.
    checks = summary["checks"]
    for name, ref in images.items():
        summary["stage"] = "profile/" + name
        checks[summary["stage"]] = check_runtime(args.engine, ref, args.profile_sha256, name == "symbolic")

    # Run the file jobs inside the parent itself, without mixing their stdout with JSON.
    summary["stage"] = "file-jobs"
    script = Path(__file__).with_name("qualify_file_jobs.py")
    subprocess.run([sys.executable, "-I", "-B", script, "--engine", args.engine, "--output", output / "file-jobs",
                    images[PARENT]], stdin=subprocess.DEVNULL, stdout=sys.stderr,
                   check=True, timeout=1200)
    checks["file-jobs"] = "passed"

    if args.symbolic:
        summary["stage"] = "symbolic-missing-input"
        proc = run([*command(args.engine), "-e", "TARGET_BINARY=", args.symbolic], code=1)
        require(b"TARGET_BINARY must be set" in proc.stderr, "expected the missing input diagnostic")
        summary["symbolic"] = "imports-and-missing-input-only"


def from_receipt(path, expected):
    # Use immutable full local IDs. A tag could have moved since the build.
    require(path.is_file() and not path.is_symlink(), "supply a regular local build receipt")
    receipt = json.loads(path.read_bytes())
    expect(receipt, status="ok", error=None)
    result = receipt["result"]
    expect(result, profile_sha256=expected)
    require(set(result["images"]) == {PARENT}, "build just the parent with python-runtime-offline")
    ref = result["images"][PARENT]["id"]
    require(isinstance(ref, str) and re.fullmatch("sha256:[0-9a-f]{64}", ref), "expected a full image ID")
    return {PARENT: ref.removeprefix("sha256:")}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("docker", "podman"), required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory for qualification evidence")
    parser.add_argument("--profile-sha256", required=True, help="approved runtime wheel-profile.json digest")
    parser.add_argument("--build-receipt", type=Path, required=True, help="trusted local python-runtime-offline JSON")
    extra = parser.add_mutually_exclusive_group(required=True)
    extra.add_argument("--symbolic", metavar="REF", help="test imports and missing-input handling only")
    extra.add_argument("--defer-symbolic", action="store_true", help="record an unqualified legacy hold")
    args = parser.parse_args(argv)

    if not hasattr(os, "getuid") or os.getuid() == 0:
        parser.error("use a non-root Linux receiving user")
    if not re.fullmatch("[a-f0-9]{64}", args.profile_sha256):
        parser.error("expected a lowercase SHA-256 digest")
    if args.symbolic is not None and not re.fullmatch(r"[0-9a-f]{64}", args.symbolic):
        parser.error("use a full local symbolic image ID without the sha256 prefix")
    output = args.output.resolve()
    if args.output.is_symlink() or ":" in str(output):
        parser.error("choose a new output path without a colon")
    try:
        output.mkdir(mode=0o700)
    except OSError as exc:
        parser.error(str(exc))

    summary = {"engine": args.engine, "stage": "build-receipt", "profile_sha256": args.profile_sha256,
               "symbolic": "legacy-hold" if args.defer_symbolic else "untested", "checks": {}}
    try:
        images = from_receipt(args.build_receipt, args.profile_sha256)
        if args.symbolic:
            images["symbolic"] = args.symbolic
        summary["images"] = images
        qualify(args, images, output, summary)
        summary.update(status="ok", stage="complete")
    except (KeyError, IndexError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        summary.update(status="error", error=str(exc))
    payload = json.dumps(summary, sort_keys=True)
    (output / "qualification.json").write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return int(summary["status"] != "ok")


if __name__ == "__main__":
    raise SystemExit(main())
