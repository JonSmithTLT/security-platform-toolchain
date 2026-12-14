"""Run one trusted CMake preset workflow in the Rocky 8 developer image."""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = Path("/workspace")
RPM_LIST = ROOT / "native-rpms.txt"


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Build and test a clean, read-only /workspace with Ninja on Rocky 8.",
        epilog="Set JOB_ID and mount a fresh writable /artifacts. Example: debug --expect-tests 2",
        allow_abbrev=False,
    )
    parser.add_argument("preset", help="configure preset (also the default build and test preset)")
    parser.add_argument("--build-preset", help="build preset for the same tree")
    parser.add_argument("--test-preset", help="CTest preset for the same tree")
    parser.add_argument("--expect-tests", type=int, help="required number executed, excluding skips")
    parser.add_argument("--revision", help="source revision declared by the caller")
    args = parser.parse_args(argv)
    args.job_id = os.environ.get("JOB_ID", "").strip()
    if not args.job_id:
        parser.error("set JOB_ID to a unique job identifier")
    if args.expect_tests is not None and args.expect_tests < 1:
        parser.error("--expect-tests must be positive")
    for name in (args.preset, args.build_preset, args.test_preset):
        if name is not None and (not name.strip() or name.startswith("-")):
            parser.error("expected a preset name")
    return args


def clean_tree(_directory, names):
    # A stale build tree can let an unrelated build or test preset pass.
    if {"CMakeCache.txt", "CTestTestfile.cmake", "build.ninja"}.intersection(names):
        raise ValueError("stage clean sources without a previous CMake or Ninja build")
    return {".git"}


def stage_project(source):
    shutil.copytree(WORKSPACE, source, symlinks=True, ignore=clean_tree)
    # copytree preserves modes, even on a 0555 source tree. Only make the
    # disposable copy's directories writable. Never follow project symlinks.
    for directory, _, _ in os.walk(source, followlinks=False):
        os.chmod(directory, 0o700)


def ninja_build(source):
    # Read CMake's effective generator, including inherited presets. An embedded
    # dependency using its own generator says nothing about the parent project.
    for cache in source.rglob("CMakeCache.txt"):
        entries = cache.read_text(encoding="utf-8", errors="replace").splitlines()
        if f"CMAKE_HOME_DIRECTORY:INTERNAL={source}" in entries:
            return ("CMAKE_GENERATOR:INTERNAL=Ninja" in entries
                    and (cache.parent / "build.ninja").is_file())
    return False


def junit(path):
    """Count only tests that actually ran, preserving the selected test names."""
    if not path.is_file():
        raise ValueError("no CTest JUnit output, check the preset and test registration")
    suite = ET.parse(path).getroot()
    tests = suite.findall("testcase")
    if suite.tag != "testsuite" or int(suite.get("tests", "-1")) != len(tests):
        raise ValueError("inconsistent CTest JUnit suite")
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    cases = []
    for test in tests:
        state = test.get("status")
        if not test.get("name", "").strip():
            raise ValueError("missing CTest case name")
        if test.find("failure") is not None or test.find("error") is not None or state == "fail":
            outcome = "failed"
        elif test.find("skipped") is not None or state in {"notrun", "disabled", "skipped"}:
            outcome = "skipped"
        elif state == "run":
            outcome = "passed"
        else:
            raise ValueError("unknown CTest JUnit status")
        counts[outcome] += 1
        cases.append({"name": test.attrib["name"], "outcome": outcome})
    for label, actual in (("failures", "failed"), ("errors", "failed"),
                          ("disabled", "skipped"), ("skipped", "skipped")):
        if not 0 <= int(suite.get(label, "0")) <= counts[actual]:
            raise ValueError("inconsistent CTest JUnit totals")
    counts["executed"] = counts["passed"] + counts["failed"]
    return counts, cases


def execute(args, raw, log, report, result):
    release = platform.freedesktop_os_release()
    if release["ID"] != "rocky" or release["VERSION_ID"].split(".")[0] != "8":
        raise ValueError("the native task requires Rocky Linux 8 inside the image")
    meta = report["metadata"]
    meta["os"] = release["PRETTY_NAME"]
    shutil.copyfile(RPM_LIST, raw / "native-rpms.txt")
    if not (WORKSPACE / "CMakePresets.json").is_file():
        raise ValueError("mount a project with CMakePresets.json at /workspace")
    xml = raw / "ctest.xml"
    with tempfile.TemporaryDirectory(prefix="native-") as scratch:
        source = Path(scratch) / "src"
        stage_project(source)
        steps = [
            ("configure", ["cmake", "--preset", meta["configure_preset"]]),
            ("build", ["cmake", "--build", "--preset", meta["build_preset"], "--parallel", "2"]),
            ("test", ["ctest", "--preset", meta["test_preset"], "--no-tests=error",
                      "--output-on-failure", "--output-junit", str(xml)]),
        ]
        for stage, command in steps:
            report["stage"] = stage
            print(f"--- {stage} ---", file=log, flush=True)
            child = subprocess.run(
                command, cwd=source, stdout=log, stderr=subprocess.STDOUT,
                env={**os.environ, "HOME": scratch}, stdin=subprocess.DEVNULL,
            )
            code = child.returncode
            report["exit_code"] = 128 - code if code < 0 else code
            if stage == "test":
                counts, result["cases"] = junit(xml)
                report["tests"] = result["tests"] = counts
                if not counts["executed"]:
                    raise ValueError("no tests executed")
                if counts["failed"]:
                    report.update(status="failure", message="CTest reported failed tests")
                    return
                if args.expect_tests and counts["executed"] != args.expect_tests:
                    raise ValueError(f"expected {args.expect_tests} tests, ran {counts['executed']}")
            if code:
                report.update(status="failure", message=f"{stage} failed, see logs/native-ci.log")
                return
            if stage == "configure" and not ninja_build(source):
                raise ValueError("expected a Ninja build directory below the source copy")
    report.update(status="success", message="build and tests passed")


def write_json(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


def run(args, output):
    if os.geteuid() == 0:
        raise ValueError("use a non-root identity")
    if not output.is_dir() or any(output.iterdir()):
        raise ValueError("mount a fresh empty output directory at ARTIFACTS_DIR")
    logs = output / "logs"
    logs.mkdir()
    results = output / "results/native-ci"
    raw = results / "raw"
    raw.mkdir(parents=True)
    started = time.monotonic()
    report = {
        "schema_version": "1.0.0", "tool": "native-ci", "job_id": args.job_id,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": "error", "stage": "prepare", "exit_code": 1,
        "metadata": {
            "configure_preset": args.preset, "build_preset": args.build_preset or args.preset,
            "test_preset": args.test_preset or args.preset,
            "uid": str(os.geteuid()), "gid": str(os.getegid()),
        },
    }
    if args.revision:
        report["metadata"]["declared_revision"] = args.revision
    result = {"schema_version": "1.0.0", "tool": "native-ci", "findings": []}
    with (logs / "native-ci.log").open("x", encoding="utf-8") as log:
        try:
            execute(args, raw, log, report, result)
        except (ValueError, OSError, KeyError, ET.ParseError) as error:
            report.update(status="error", message=str(error))
        if report["status"] != "success":
            report["exit_code"] = report["exit_code"] or 1
        print(report["message"], file=log)
    report["duration_seconds"] = int(time.monotonic() - started)
    result.update(status=report["status"], stage=report["stage"])
    write_json(results / "tool-result.json", result)
    write_json(output / "job-report.json", report)
    subprocess.run(
        [sys.executable, "-I", str(ROOT / "common/emit-artifact-manifest.py"),
         "--artifacts-dir", str(output), "--job-id", args.job_id],
        check=True, stdout=sys.stderr,
    )
    print(json.dumps(report))
    return report["exit_code"]


def main(argv=None):
    args = parse_args(argv)
    os.umask(0o077)
    try:
        return run(args, Path(os.environ.get("ARTIFACTS_DIR", "/artifacts")).resolve())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"native-ci: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
