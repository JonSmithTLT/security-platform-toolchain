#!/usr/bin/env python3
"""Transfer an opt-in reader from a verified build, or load and check its selected image."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

if __package__:
    from . import check_runtime_mounts, image_component
else:
    import check_runtime_mounts
    import image_component


require = image_component.require
ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "catalog/versions/ghidra-reader.json"
COMPONENT = "ghidra-reader"
GUIDE = "docs/tasks/reader-component.md"
RECOVERY = "docs/tasks/ghidra-recovery.md"
DECLARATION = "commands/ghidra_reader/compatibility.json"
PART_BYTES = 128 * 1024 * 1024
TAG = "localhost/spt-ghidra-reader:"
DIGEST = r"[0-9a-f]{64}"


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "DUPLICATE_KEY")
    return obj


def receipt(path, config, *, transferred=False):
    record = json.loads(path.read_bytes(), object_pairs_hook=unique)
    fields = {"image_id", "tag", "profile_sha256"}
    if transferred:
        fields.update({"build_sha256", "wheel_count"})
    require(isinstance(record, dict) and record.keys() == fields
            and re.fullmatch(r"(?:sha256:)?" + DIGEST, record["image_id"])
            and re.fullmatch(TAG + r"[0-9a-f]{24}", record["tag"]), "BAD_BUILD_RECEIPT")
    if transferred:
        require(re.fullmatch(DIGEST, record["build_sha256"])
                and record["tag"] == TAG + record["build_sha256"][:24]
                and type(record["wheel_count"]) is int and record["wheel_count"] > 0, "BAD_BUILD_RECEIPT")
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    require(record["profile_sha256"] == hashlib.sha256(canonical).hexdigest(), "PROFILE_MISMATCH")
    return record


def doctor(engine, local, record, config):
    flags, (uid, gid) = check_runtime_mounts.identity(engine, "mapped" if engine == "podman" else "host")
    proc = subprocess.run([
        engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m", *flags, local, "doctor",
    ], capture_output=True, timeout=120)
    require(proc.returncode == 0, "DOCTOR_FAILED")
    reply = json.loads(proc.stdout, object_pairs_hook=unique)
    require(reply["status"] == "ok" and reply["error"] is None, "DOCTOR_FAILED")
    actual = reply["result"]
    build = actual["build_sha256"]
    require(re.fullmatch(DIGEST, build) and record["tag"] == TAG + build[:24], "READER_MISMATCH")
    jdk = config["temurin"]["version"]
    expected_python = config["python"]["version"]
    if expected_python == "3.11":
        actual_python = actual.get("python", "")
        require(isinstance(actual_python, str) and re.fullmatch(r"3\.11\.[0-9]+", actual_python), "READER_MISMATCH")
        expected_python = actual_python
    expected = {
        "profile_sha256": record["profile_sha256"], "build_sha256": record.get("build_sha256", build),
        "ghidra": config["ghidra"]["version"], "temurin": "Temurin-" + jdk,
        "java_major": int(jdk.partition("+")[0].split(".")[0]), "python": expected_python,
        "mcp": config["mcp"]["version"], "wheel_count": record["wheel_count"], "uid": uid, "gid": gid,
    }
    require(actual == expected, "READER_MISMATCH")
    return expected


def confirm_recovery(engine, local, folder):
    """Never advertise checkpoint support by pairing a new sender with an older reader."""
    flags, _ = check_runtime_mounts.identity(engine, "mapped" if engine == "podman" else "host")
    proc = subprocess.run([
        engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m", *flags, local, "version",
    ], capture_output=True, timeout=30)
    require(proc.returncode == 0, "RECOVERY_MISMATCH")
    expected = json.loads((folder / DECLARATION).read_bytes(), object_pairs_hook=unique)
    response = json.loads(proc.stdout, object_pairs_hook=unique)
    # Compare typed JSON values as well as the complete set of declared fields.
    require(json.dumps(response, sort_keys=True) ==
            json.dumps({"status": "ok", "result": expected, "error": None}, sort_keys=True), "RECOVERY_MISMATCH")


def payload(with_recovery=False):
    if with_recovery:
        yield RECOVERY, RECOVERY
        yield DECLARATION, DECLARATION
    for path in (
        "LICENSE", GUIDE, "docs/tasks/component-setup.md", "docs/tasks/linux-container-access.md",
        "docs/tasks/ghidra-reader.md", "docs/tasks/ghidra-server.md", "docs/tasks/ghidra-data.md",
        "docs/tasks/ghidra-research.md", "docs/tasks/ghidra-globals.md",
        "docs/tasks/ghidra-local.md", "docs/tasks/ghidra-export.md", "docs/tasks/ghidra-verbose-export.md",
        "docs/contributing/ghidra-results.md",
        "docs/contributing/evidence-export.md", "scripts/reader_component.py", "scripts/image_component.py",
        "scripts/image_config_id.py", "scripts/check_runtime_mounts.py",
    ):
        yield path, path
    for name in ("temperature.c", "settings.c", "local_session.py"):
        yield "examples/ghidra-reader/" + name, name
    search = (ROOT / "commands/saved_search.files").read_text().splitlines()
    for path in [*search, "commands/listing_client.py", "commands/ghidra_reader/wire.py"]:
        require(path.startswith(("common/", "commands/", "schemas/"))
                and ".." not in Path(path).parts and not (ROOT / path).is_symlink(), "BAD_SEARCH_INPUT")
        yield path, "search/" + path


def pack(args):
    require(0 < args.version < 2**31, "BAD_VERSION")
    require(not os.path.lexists(args.delivery), "NEW_DELIVERY")
    config = json.loads(args.profile.read_bytes(), object_pairs_hook=unique)
    record = receipt(args.build_receipt, config)
    # Only the sender needs the reviewed release profile validator and lock.
    proc = subprocess.run([sys.executable, "-I", ROOT / "commands/ghidra_reader/profile.py",
                           "--profile", args.profile, "plan"], capture_output=True, timeout=30)
    require(proc.returncode == 0, "PROFILE_MISMATCH")
    plan = json.loads(proc.stdout)
    require(plan["profile_sha256"] == record["profile_sha256"], "PROFILE_MISMATCH")
    record["wheel_count"] = plan["wheel_count"]
    tag, local = record["tag"], record["image_id"].removeprefix("sha256:")
    require(image_component.local_image(args.engine, tag) == (tag, local), "BUILD_IMAGE_MISMATCH")
    record["build_sha256"] = doctor(args.engine, local, record, config)["build_sha256"]
    recovery = getattr(args, "with_recovery", False)
    if recovery:
        confirm_recovery(args.engine, local, ROOT)
    descriptor = {"title": "Read one saved Ghidra program", "version": args.version,
                  "requires": {}, "guide": RECOVERY if recovery else GUIDE}
    with tempfile.TemporaryDirectory(dir=args.delivery.parent) as tmp:
        source = Path(tmp)
        (source / "components.json").write_text(json.dumps({COMPONENT: descriptor}))
        folder = source / COMPONENT
        for path, relative in payload(recovery):
            target = folder / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, target)
        (folder / "reader.json").write_text(json.dumps(record, sort_keys=True) + "\n")
        (folder / "profile.json").write_text(json.dumps(config, sort_keys=True, indent=2) + "\n")
        result = image_component.save(args.engine, tag, folder, ROOT / "scripts/spt",
                                      args.delivery, PART_BYTES, expected_image=local)
    return {**result, **record}


def load(args):
    revision, item = image_component.selected(args.launcher, args.root, COMPONENT)
    folder = Path(item["path"])
    config = json.loads((folder / "profile.json").read_bytes(), object_pairs_hook=unique)
    record = receipt(folder / "reader.json", config, transferred=True)
    result = image_component.load(args.engine, record["tag"], item)
    identity = doctor(args.engine, result["image_id"], record, config)
    if Path(item["guide"]) == folder / RECOVERY:
        confirm_recovery(args.engine, result["image_id"], folder)
    return {"component": COMPONENT, "revision": revision, **result, "doctor": identity,
            "profile_sha256": identity["profile_sha256"], "build_sha256": identity["build_sha256"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    sender = commands.add_parser("pack", help="check the build and create a new reader delivery")
    receiver = commands.add_parser("load", help="verify selection, load if absent and run the offline doctor")
    for command in (sender, receiver):
        command.add_argument("--engine", choices=("docker", "podman"), required=True)
    sender.add_argument("--build-receipt", type=Path, required=True, help="JSON from commands.ghidra_reader.build")
    sender.add_argument("--profile", type=Path, default=DEFAULT)
    sender.add_argument("--version", type=int, required=True)
    sender.add_argument("--with-recovery", action="store_true",
                        help="verify and transfer the experimental recovery contract and guide")
    sender.add_argument("--delivery", type=Path, required=True)
    receiver.add_argument("--launcher", type=Path, required=True, help="independently verified spt launcher")
    receiver.add_argument("--root", type=Path, required=True, help="private installation root")
    return image_component.run(parser.parse_args(), pack, load)


if __name__ == "__main__":
    raise SystemExit(main())
