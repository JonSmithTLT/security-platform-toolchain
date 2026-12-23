#!/usr/bin/env -S python3.12 -I
"""Check a selected research installation against an independently trusted inventory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


ROLES = ("reporting", "saved-jobs", "source-search", "ghidra-reader")
LIMIT = 8 * 1024 * 1024
FORMAT = "spt.research-inventory/1"


def encode(value):
    # Match spt's material digest, independent of the size of transfer parts.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def bom(components):
    """File-level CycloneDX. Opaque archives stay opaque."""
    entries = []
    for name in ROLES:
        entry = components[name]
        entries.append({
            "bom-ref": name, "name": name, "version": str(entry["version"]),
            "type": "library" if name == "reporting" else "application",
            "components": [
                {"type": "file", "name": path, "bom-ref": f"{name}/{path}",
                 "hashes": [{"alg": "SHA-256", "content": info["sha256"]}]}
                for path, info in sorted(entry["files"].items())
            ],
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": entries}


def write_evidence(directory, components):
    """Called only on the composer's validated, assembled spt.material descriptors."""
    if components.keys() != set(ROLES) or any(
        set(info) != {"bytes", "sha256"} for c in components.values() for info in c["files"].values()
    ):
        raise ValueError("Expected four component material descriptors.")
    outputs = {
        "inventory.json": encode({"format": FORMAT, "components": components}),
        "bom.cdx.json": encode(bom(components)),
        "delivery_verify.py": Path(__file__).read_bytes(),
    }
    for name, raw in outputs.items():
        if len(raw) > LIMIT:
            raise ValueError("Evidence exceeds the verification limit.")
        with (directory / name).open("xb") as stream:
            stream.write(raw)


class Problem(Exception):
    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


def read_file(path):
    if path.resolve() != path or not stat.S_ISREG(path.lstat().st_mode):
        raise Problem("UNSAFE_PATH", "Use an ordinary file without links.")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise Problem("SIZE_LIMIT", "Check the retained launcher and evidence file sizes.")
    return raw


def status(args):
    raw = read_file(args.launcher.absolute())
    if digest(raw) != args.launcher_sha256:
        raise Problem("WRONG_LAUNCHER", "Restore the retained launcher or check its independent digest.")
    # Run only the bytes just checked. The read-only status command needs no
    # adjacent files. It verifies every active file before describing the set.
    proc = subprocess.run(
        [sys.executable, "-I", "-B", "-", "status", "--root", str(args.root.absolute()), "--json"],
        input=raw, capture_output=True, timeout=600,
    )
    failure = Problem("STATUS_FAILED", "Run the trusted launcher status command and check the installation.")
    if not proc.stdout or len(proc.stdout) > LIMIT:
        raise failure
    reply = json.loads(proc.stdout)
    if proc.returncode or reply["status"] != "ok":
        if isinstance(reply.get("error"), dict):
            raise Problem(reply["error"]["code"], reply["error"]["message"])
        raise failure
    result = reply["result"]
    if result["kind"] != "active" or result["root"] != str(args.root.absolute()):
        raise failure
    return result


def verify(args):
    selected = set(ROLES if args.select is None else args.select) - {"verify"}
    if not selected or selected - set(ROLES):
        raise Problem("SELECTION", "Select one or more of " + ", ".join(ROLES) + ".")
    state = status(args)
    active = state["active"]
    evidence = active.get("verify")
    here = Path(__file__).absolute()
    if not evidence or Path(evidence["path"]) / "delivery_verify.py" != here:
        raise Problem("INACTIVE_VERIFIER", "Use delivery_verify.py from the active verify component.")
    if evidence["sha256"] != args.verify_sha256:
        raise Problem("WRONG_INVENTORY", "Check the independent verify component digest for this delivery.")
    document = json.loads(read_file(here.with_name("inventory.json")))
    components = document["components"]
    if (document["format"] != FORMAT or components.keys() != set(ROLES)
            or read_file(here.with_name("bom.cdx.json")) != encode(bom(components))):
        raise Problem("INVALID_EVIDENCE", "Request the inventory and matching file list from the sender.")
    # In this profile only saved-jobs adds a prerequisite (reporting).
    for name in tuple(selected):
        selected.update(components[name]["requires"])
    checked = {}
    for name in sorted(selected):
        if name not in active:
            raise Problem("MISSING_COMPONENT", f"Install {name} or select the intended subset.")
        expected = components[name]
        item = active[name]
        if item["sha256"] != digest(encode(expected)):
            raise Problem("INVENTORY_MISMATCH",
                          f"{name} differs from this inventory. Check the update receipt or restore the prior set.")
        checked[name] = {"version": item["version"], "sha256": item["sha256"],
                         "files": len(expected["files"]), "bytes": item["bytes"]}
    return {"kind": "verified", "revision": state["revision"], "verify_sha256": evidence["sha256"],
            "checked": checked, "omitted": sorted(set(ROLES) - selected),
            "other_active": sorted(active.keys() - selected - {"verify"})}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Problem("USAGE", "See --help. Supply the installation, launcher and two independent digests.")


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("Repeated argument")
        setattr(namespace, self.dest, values)


def arguments(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", required=True, type=Path, action=Once)
    parser.add_argument("--launcher", required=True, type=Path, action=Once)
    parser.add_argument("--launcher-sha256", required=True, action=Once, help="Trusted launcher file digest")
    parser.add_argument("--verify-sha256", required=True, action=Once, help="Trusted verify component digest")
    parser.add_argument("--select", nargs="+", action=Once, metavar="ID", help="Default to all four payloads")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not all(re.fullmatch("[0-9a-f]{64}", v) for v in (args.launcher_sha256, args.verify_sha256)):
        parser.error("Invalid digest")
    return args


def main(argv):
    try:
        args = arguments(argv)
        result = verify(args)
    except Problem as exc:
        code, message = exc.code, str(exc)
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        code, message = "IO_ERROR", "Check the paths, permissions and launcher status, then retry."
    except (KeyError, TypeError, AttributeError, ValueError):
        code, message = "INVALID_EVIDENCE", "Check the installed inventory and launcher response."
    else:
        if args.json:
            print(json.dumps({"status": "ok", "result": result, "error": None}))
        else:
            print("Verified installed files against the research inventory.")
            for name, info in result["checked"].items():
                print(f"{name} revision {info['version']}  {info['files']} files  {info['bytes']} bytes")
            if result["omitted"]:
                print("Omitted from comparison  " + ", ".join(result["omitted"]))
            if result["other_active"]:
                print("Other active components  " + ", ".join(result["other_active"]))
        return 0
    if "--json" in argv:
        print(json.dumps({"status": "error", "result": None, "error": {"code": code, "message": message}}))
    else:
        print(f"{code}  {message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
