#!/usr/bin/env python3
"""Verify a supplied local Native image as its non-root receiving user."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path


SAMPLE = Path(__file__).resolve().parents[1] / "examples/native-ci"


def require(condition, reason):
    if not condition:
        raise SystemExit(f"Native qualification failed: {reason}")


def verify_artifacts(out, job):
    manifest = json.loads((out / "manifest.json").read_bytes())
    require(manifest["job_id"] == job, "wrong manifest")
    entries = {entry["path"]: entry for entry in manifest["artifacts"]}
    require(len(entries) == len(manifest["artifacts"]), "duplicate manifest path")
    files = {p.relative_to(out).as_posix(): p for p in out.rglob("*") if p.is_file()}
    require(set(entries) == files.keys() - {"manifest.json"}, "missing or unexpected files")
    for name, path in files.items():
        info = path.stat()
        require((info.st_uid, info.st_gid) == (os.getuid(), os.getgid()) and os.access(path, os.R_OK | os.W_OK),
                "a file is not owned and editable by the recipient")
        if name in entries:
            require(info.st_size == entries[name]["size_bytes"]
                    and hashlib.sha256(path.read_bytes()).hexdigest() == entries[name]["sha256"],
                    "wrong artifact size or digest")


def qualify(engine, image, source, output):
    identity = (["--userns=keep-id:uid=1001,gid=1001"] if engine == "podman" else
                ["--user", f"{os.getuid()}:{os.getgid()}"])
    command = [
        engine, "run", "--rm", "--pull=never", "--network=none", "--read-only",
        *identity, "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m", "-v", f"{source}:/workspace:ro,Z",
    ]
    # The last case has two passing tests but the caller expected three.
    for preset, expected, status, stage in [
        ("debug", 2, "success", "test"),
        ("sanitized", 2, "success", "test"),
        ("failing", 2, "failure", "test"),
        ("empty", 2, "error", "test"),
        ("missing", 2, "failure", "configure"),
        ("debug", 3, "error", "test"),
    ]:
        job = f"native-{preset}-{uuid.uuid4().hex[:12]}"
        out = output / f"{preset}-{expected}"
        out.mkdir(mode=0o700)
        print(f"Checking {out.name}", flush=True)
        run = subprocess.run(
            [*command, "-v", f"{out}:/artifacts:rw,Z", "-e", f"JOB_ID={job}",
             image, preset, "--expect-tests", str(expected)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=120,
        )
        report = json.loads((out / "job-report.json").read_bytes())
        require(report == json.loads(run.stdout) and report["job_id"] == job, "job identity")
        require(run.returncode == report["exit_code"] and (run.returncode == 0) == (status == "success"),
                "process status")
        require((report["status"], report["stage"]) == (status, stage), "job outcome")
        meta = report["metadata"]
        require(meta["os"].startswith("Rocky Linux 8.") and meta["configure_preset"] == preset,
                "platform or preset")
        ids = (1001, 1001) if engine == "podman" else (os.getuid(), os.getgid())
        require((int(meta["uid"]), int(meta["gid"])) == ids, "runtime UID or GID")
        verify_artifacts(out, job)
        results = out / "results/native-ci"
        raw = results / "raw"
        result = json.loads((results / "tool-result.json").read_bytes())
        require(result["status"] == status and result.get("tests") == report.get("tests"),
                "normalized result")
        require((out / "logs/native-ci.log").stat().st_size > 0, "empty transcript")
        if preset in {"empty", "missing"}:
            require(report.get("tests", {}).get("executed", 0) == 0, "unexpected tests")
            continue
        counts = report["tests"]
        require(counts["executed"] == 2 and counts["failed"] == int(preset == "failing"),
                "unexpected test results")
        tests = {t.attrib["name"]: t for t in ET.parse(raw / "ctest.xml").findall("testcase")}
        require(set(tests) == {"arithmetic", "instrumentation"}, "missing example test")
        require((tests["arithmetic"].find("failure") is not None) == (preset == "failing"),
                "arithmetic control")
        marker = "ASan=1 UBSan=1" if preset == "sanitized" else "ASan=0 UBSan=0"
        require(marker in tests["instrumentation"].findtext("system-out", ""), "runtime libraries")
        if preset == "sanitized":
            versions = (raw / "native-rpms.txt").read_text().splitlines()
            print(meta["os"], marker)
            print(*[rpm for rpm in versions if rpm.startswith(("cmake-", "gcc-", "ninja-build-"))])
    print("All six Native qualification cases passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("podman", "docker"), required=True)
    parser.add_argument("--output", type=Path, help="retain case reports in this new directory")
    parser.add_argument("image", help="local image name or ID")
    args = parser.parse_args()
    require(os.getuid() != 0, "use the receiving user")
    require(args.image and not args.image.startswith("-") and not any(c.isspace() for c in args.image),
            "expected a local image reference")
    with tempfile.TemporaryDirectory(prefix="native-proof-") as temp:
        work = Path(temp).resolve()
        source = work / "source"
        shutil.copytree(SAMPLE, source)
        output = args.output.resolve() if args.output else work / "results"
        output.mkdir(mode=0o700)
        source.chmod(0o555)
        try:
            qualify(args.engine, args.image, source, output)
            require(source.stat().st_mode & 0o777 == 0o555, "source permissions changed")
        finally:
            source.chmod(0o700)


if __name__ == "__main__":
    main()
