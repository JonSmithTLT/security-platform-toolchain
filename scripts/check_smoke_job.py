#!/usr/bin/env python3
"""Check one functional-smoke fixture without changing the producer's evidence."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
TOOL_ALIASES = {
    "normalizers": "result-normalizers",
    "harness-builder-afl": "harness-builder",
    "harness-builder-libfuzzer": "harness-builder",
    "fuzz-afl": "fuzzing",
    "fuzz-libfuzzer": "fuzzing",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def expect(report, **fields):
    for key, value in fields.items():
        actual = report.get(key)
        require(type(actual) is type(value) and actual == value, f"expected {key}={value}")


# These fixtures deliberately produce failed jobs.
EXPECTED_FAILURES = ("secrets", "replay-runner", "osv-scanner", "image-scanner", "fuzz-libfuzzer")
# These wrappers exit 10 on findings, and their fixtures have findings.
FINDINGS_EXIT = ("secrets", "osv-scanner", "image-scanner")


def expected_exit_code(name):
    # Every other fixture exits 0.
    return 10 if name in FINDINGS_EXIT else 0


def check_report(path, job_id, tool, status, exit_code=0):
    report = read(path)
    expect(report, job_id=job_id, tool=tool, status=status)
    if "exit_code" in report:
        expect(report, exit_code=exit_code)
    return report


def check_fixture(name, root, report):
    # The negative controls deliberately produce failed jobs.
    # An arbitrary failure, empty result or nonzero wrapper exit is never enough.
    if name == "secrets":
        hits = read(root / "results/secrets/raw/gitleaks.json")
        require(isinstance(hits, list) and any(
            Path(hit["File"]).name == "secrets.txt" for hit in hits
        ), "missing the expected synthetic file match")
        require(all(hit.get("Secret") == "REDACTED" for hit in hits), "unredacted secret in the report")
        expect(report, finding_count=len(hits), exit_code=10, gitleaks_state="ran", gitleaks_dir_state="ran")
    elif name == "osv-scanner":
        raw = read(root / "results/osv-scanner/raw/osv-scanner.json")
        ids = [group["ids"] for row in raw["results"] for package in row["packages"] for group in package["groups"]]
        require(ids == [["SPT-SMOKE-0001"]], "missing the expected fixture advisory")
        result = read(root / "results/osv-scanner/tool-result.json")
        finding, = result["findings"]
        expect(finding, rule_id="SPT-SMOKE-0001", severity="high", location={"file": "requirements.txt"})
        expect(report, exit_code=10, osv_scanner_exit_code=1, package_count=1, affected_package_count=1,
               vulnerability_count=1, db_layout="osv-scanner", db_ecosystems="PyPI")
    elif name == "image-scanner":
        # The fixture's requirements.txt pins requests 2.31.0, which has known advisories.
        matches = read(root / "results/image-scanner/raw/grype.json")["matches"]
        require(isinstance(matches, list) and any(
            match["artifact"]["name"] == "requests" and match["artifact"]["version"] == "2.31.0"
            for match in matches
        ), "missing the expected requests 2.31.0 match")
        result = read(root / "results/image-scanner/tool-result.json")
        expect(result["summary"], total=len(matches))
        expect(report, exit_code=10, finding_count=len(matches))
        require(report.get("grype_db_freshness") in ("ok", "warn"), "the job report does not name a usable database")
    elif name == "diff-impact":
        impact = read(root / "results/diff-impact/raw/impact.json")
        names = impact["changed_files"]
        require(isinstance(names, list) and "app.py" in names and "requirements.txt" in names,
                "missing fixture inputs from inventory")
        expect(impact, mode="inventory", changed_file_count=len(names))
        expect(report, mode="inventory", changed_file_count=len(names))
    elif name == "replay-runner":
        expect(report, crashes_total=1, crashes_reproduced=1)
        replay = read(root / "results/replay-runner/normalized/replay-result.json")
        expect(replay, status="still_repro")
        row, = replay["results"]
        expect(row, input="/crashes/crash-1", status="still_repro", timeout=False, exit_code=134)
    elif name == "fuzz-libfuzzer":
        # The harness aborts on input that starts with CRSH, and libFuzzer stops at its first crash.
        expect(report, engine="libfuzzer", crash_count=1, hang_count=0)
        crash, = read(root / "results/fuzzing/normalized/crashes.json")["crashes"]
        expect(crash, engine="libfuzzer", kind="crash")
        saved = root / "results/fuzzing/evidence/crashes" / Path(crash["path"]).name
        require(saved.read_bytes().startswith(b"CRSH"), "the saved input does not reach the planted crash")
    elif name == "yara":
        # Each rule file has one rule that matches the sample.
        result = read(root / "results/yara/tool-result.json")
        rules = {finding["rule_id"] for finding in result["findings"]}
        require(rules == {"DemoSecretString", "DemoPrivateKey"}, "missing a match from one of the rule files")
        expect(report, finding_count=len(result["findings"]))
    elif name == "eval-runner":
        expect(report, pass_count=1, fail_count=0)
        evaluation = read(root / "results/eval-runner/raw/eval-results.json")
        expect(evaluation, case_count=1, pass_count=1, fail_count=0)
        row, = evaluation["results"]
        expect(row, name="advisory mentions CWE", file=str(root.parent / "intel/advisory.md"), passed=True)


def check_manifest(root, job_id):
    manifest = read(root / "manifest.json")
    expect(manifest, job_id=job_id)
    entries = {row["path"]: row for row in manifest["artifacts"]}
    require(len(entries) == len(manifest["artifacts"]), "duplicate artifact path")
    # Compare the files we actually inspect, including raw fixture evidence.
    # Never use paths from the manifest to select files outside this job.
    files = {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}
    require("job-report.json" in entries and set(entries) == files.keys() - {"manifest.json"},
            "manifest inventory mismatch")
    for name, entry in entries.items():
        path = files[name]
        require(not path.is_symlink(), "unexpected artifact link")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        try:
            expect(entry, size_bytes=path.stat().st_size, sha256=digest.hexdigest())
        except ValueError as exc:
            raise ValueError(f"{name}: {exc}") from exc


def required_validations(root, name, *schema_dirs):
    """Coverage is independent of the validator's decision to include a file."""
    required = {
        "job-report.json": "job-report.schema.json",
        "manifest.json": "artifact-manifest.schema.json",
    }
    # A missing file must not silently reduce the minimum coverage.
    if name not in {"c-cpp-analysis", "secrets"}:
        tool = TOOL_ALIASES.get(name, name)
        required[f"results/{tool}/tool-result.json"] = "tool-result.schema.json"
    if name == "normalizers":
        required["results/semgrep/tool-result.json"] = "tool-result.schema.json"
    for path in root.glob("results/*/tool-result.json"):
        required[path.relative_to(root).as_posix()] = "tool-result.schema.json"
    for path in root.glob("results/*/normalized/*.json"):
        schema = path.stem + ".schema.json"
        if any((directory / schema).is_file() for directory in schema_dirs):
            required[path.relative_to(root).as_posix()] = schema
    return required


def check_validation(root, output, job_id, name):
    validator = check_report(output / "job-report.json", job_id, "schema-validator", "success")
    summary = read(output / "results/schema-validator/raw/validation-summary.json")
    # The validator checks a directory, so paths are relative to the producer.
    required = required_validations(root, name, SCHEMAS)

    expect(summary, target=".", validated_count=len(required), error_count=0)
    expect(validator, validated_count=len(required), error_count=0)
    checks = summary["validations"]
    require(isinstance(checks, list) and len(checks) == len(required), "incomplete validation")
    for row in checks:
        path = row["path"]
        require(path in required, "unexpected or duplicate validation")
        expect(row, schema=required.pop(path), valid=True, errors=[])


def check_job(name, root, output):
    """Read the evidence again for identity, status, checksums, fixture facts and coverage.

    Only the validate job checks the files against their schemas.
    """
    job_id = f"functional-{name}"
    check_manifest(root, job_id)
    status = "failure" if name in EXPECTED_FAILURES else "success"
    report = check_report(root / "job-report.json", job_id, TOOL_ALIASES.get(name, name), status,
                          expected_exit_code(name))
    check_fixture(name, root, report)
    check_validation(root, output, f"{job_id}-validator", name)


def check(name, root, output, image):
    root, output = root.resolve(), output.resolve()
    require(root.is_dir(), "missing producer directory")
    require(root != output and root not in output.parents, "validator output overlaps producer")
    output.parent.mkdir(parents=True, exist_ok=True)
    # Run the validate file job from this checkout as the caller. Fixtures name host paths,
    # so mount each folder at its own path. The job refuses an output that exists.
    subprocess.run([
        "docker", "run", "--rm", "--network", "none", "--pull=never", "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{ROOT}:{ROOT}:ro", "-v", f"{root}:{root}:ro", "-v", f"{output.parent}:{output.parent}:rw",
        "-e", f"JOB_ID=functional-{name}-validator", image,
        "python3", "-I", "-B", f"{ROOT}/scripts/file_jobs.py", "validate", "--smoke", name,
        "--input", f"{root}", "--artifacts", f"{output}",
    ], check=True)
    check_job(name, root, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("producer", type=Path)
    parser.add_argument("validation", type=Path)
    parser.add_argument("runtime_image", help="local python-runtime image reference")
    args = parser.parse_args()
    try:
        check(args.name, args.producer, args.validation, args.runtime_image)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError) as exc:
        print(f"Smoke check failed for {args.name}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
