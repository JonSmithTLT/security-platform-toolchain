"""Check an SPT JSON file or verify a completed job against independent expectations."""

import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
from types import SimpleNamespace


SMOKE = (
    "normalizers", "sbom", "secrets", "osv-scanner", "image-scanner",
    "re-lightweight", "diff-impact",
)

ANSWER = "answers/spt.answer.1.json"
# The errors of an answer with which the job itself worked. tool-result.json then says failure.
FAILURES = ("TESTS_FAILED", "CONFIGURE_FAILED", "BUILD_FAILED", "TEST_RUN_FAILED", "STOPPED", "LOG_MALFORMED", "CRASH_NOT_REPRODUCED")


def configure(parser, command):
    parser.add_argument("--input", type=Path, required=True, help="SPT JSON file or completed job directory")
    parser.add_argument("--mode", choices=("schemas", "job"),
                        help="Defaults to schemas for a file and job for a directory")
    parser.add_argument("--expect-job-id", help="Required producer ID for job mode")
    parser.add_argument("--expect-tool", help="Required producer tool for job mode")
    parser.add_argument("--expect-status", choices=("success", "failure", "error"), help="Defaults to success")
    parser.add_argument("--smoke", choices=SMOKE, help="Use functional-smoke expectations and fixture checks")
    parser.add_argument("--manifest-sha256", help="Compare against a trusted producer receipt in job mode")


def _stamp(path):
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns


def _inventory(source):
    if any(path.is_symlink() for path in (source, *source.parents)):
        raise ValueError("Choose an input without symbolic links.")
    if source.is_file():
        return {source: _stamp(source)}
    if not source.is_dir():
        raise ValueError("Choose an existing regular file or job directory.")

    def unreadable(error):
        raise error

    files = {source: _stamp(source)}
    for folder, dirs, names in os.walk(source, onerror=unreadable):
        for name in dirs + names:
            path = Path(folder) / name
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise ValueError("Use only regular files and directories without links.")
            files[path] = _stamp(path)
    return files


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key.")
    return result


def _finite(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("Non-finite JSON number.")
    return value


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique,
                      parse_float=_finite, parse_constant=_finite)


def _same(left, right):
    # Python compares True equal to 1, including in nested raw result objects.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def _folder(schema, job):
    return job.schemas if (job.schemas / schema).is_file() else job.path("schemas")


def _schema_of_report(path, schema):
    """Fuzzing, replays, builds and tests write their report as the one form of every SPT answer. Other jobs do not yet."""
    try:
        return ANSWER if _read(path).get("schema") == "spt.answer/1" else schema
    except (OSError, ValueError, AttributeError, RecursionError):
        return schema


def _validate(path, schema, job):
    try:
        value = _read(path)
        job.emitter._validate(value, _folder(schema, job) / schema)
        if schema == ANSWER:
            # The answer names the form of its data. The pattern in the schema of the answer leaves no way out of this folder.
            schema = f"answers/{str(value['data_schema']).replace('/', '.')}.json"
            if not (_folder(schema, job) / schema).is_file():
                return [f"Unknown data schema {value['data_schema']}. Check it with the SPT that made the job."]
            job.emitter._validate(value["data"], _folder(schema, job) / schema)
    except job.emitter.jsonschema.ValidationError as exc:
        return [f"Invalid field at {exc.json_path}. Check the {exc.validator} rule in {schema}."]
    except json.JSONDecodeError as exc:
        return [f"Invalid JSON at line {exc.lineno}, column {exc.colno}."]
    except (OSError, ValueError, RecursionError):
        return ["Check file access, UTF-8 JSON, unique keys, finite values and the installed schema."]
    return []


def _producer(report, result):
    """What the report says of its job, in the words of --expect-status."""
    if report.get("schema") != "spt.answer/1":
        return report
    if report["status"] not in ("ok", "partial", "error") or report["next"] is not None:
        raise ValueError("This is not the answer of a job that has ended.")
    data, error = report["data"], report["error"]
    job = data["job"]
    if error and not job["exit_code"]:
        raise ValueError("The report has an error, and says that the command ended without one.")
    status = "error" if error else "failure" if job["exit_code"] else "success"
    # Failed tests are an error of the answer, and a failure of a job that worked.
    if error and error["code"] in FAILURES and result.get("status") == "failure" and job["exit_code"]:
        status = "failure"
    return dict(job_id=job["id"], tool=job["tool"], status=status, exit_code=job["exit_code"],
                **{name: data[name] for name in ("results", "artifact_manifest") if name in data})


def _expectations(args, mode, smoke):
    fields = (args.expect_job_id, args.expect_tool, args.expect_status)
    if mode == "schemas":
        if any(value is not None for value in (*fields, args.smoke, args.manifest_sha256)):
            raise ValueError("Job expectations require a directory and --mode job.")
        return {}
    if not args.input.is_dir():
        raise ValueError("Whole-job validation needs a directory.")
    if args.smoke:
        if any(value is not None for value in fields):
            raise ValueError("Use --smoke alone to set all fixture expectations.")
        status = "failure" if args.smoke in smoke.EXPECTED_FAILURES else "success"
        return dict(job_id=f"functional-{args.smoke}", tool=smoke.TOOL_ALIASES.get(args.smoke, args.smoke),
                    status=status)
    if not (args.expect_job_id or "").strip() or not (args.expect_tool or "").strip():
        raise ValueError("Supply --expect-job-id and --expect-tool from the producer request.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.expect_tool):
        raise ValueError("Provide a single SPT tool name.")
    return dict(job_id=args.expect_job_id, tool=args.expect_tool, status=args.expect_status or "success")


def _check_job(args, expected, validations, smoke, job):
    root = args.input.resolve()
    checked = {row["path"]: row["schema"] for row in validations}
    primary = f"results/{expected['tool']}/tool-result.json"
    required = {"job-report.json", "manifest.json"}
    if args.smoke != "secrets":
        required.add(primary)
    if args.smoke == "normalizers":
        required.add("results/semgrep/tool-result.json")
    missing = required - checked.keys()
    if missing:
        raise ValueError("Missing required evidence: " + ", ".join(sorted(missing)))
    if args.smoke:
        intended = smoke.required_validations(root, args.smoke, job.schemas, job.path("schemas"))
        if checked != intended:
            paths = {key for key in checked.keys() | intended.keys() if checked.get(key) != intended.get(key)}
            raise ValueError("Unexpected smoke coverage for: " + ", ".join(sorted(paths)))
    if not all((root / name).is_dir() for name in ("logs", "results")):
        raise ValueError("A whole job needs logs and results directories.")

    with (root / "manifest.json").open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if args.manifest_sha256 is not None and args.manifest_sha256 != digest:
        raise ValueError("Manifest SHA-256 disagrees with the producer receipt.")
    smoke.check_manifest(root, expected["job_id"])
    report = _producer(_read(root / "job-report.json"), _read(root / primary) if primary in checked else {})
    smoke.expect(report, **expected)
    if (args.smoke or expected["status"] == "success") and "exit_code" in report:
        smoke.expect(report, exit_code=smoke.expected_exit_code(args.smoke) if args.smoke else 0)
    if "artifact_manifest" in report and not _same(report["artifact_manifest"], _read(root / "manifest.json")):
        raise ValueError("Inline manifest disagrees with manifest.json.")
    if primary in checked:
        result = _read(root / primary)
        smoke.expect(result, tool=expected["tool"])
        if "status" in result:
            smoke.expect(result, status=expected["status"])
        if "results" in report and not _same(report["results"], result):
            raise ValueError("Inline results disagree with the producer tool-result.json.")
    elif "results" in report:
        raise ValueError("Inline results need a matching producer tool-result.json.")
    if args.smoke:
        if args.smoke == "normalizers":
            smoke.expect(_read(root / "results/semgrep/tool-result.json"), tool="semgrep")
        smoke.check_fixture(args.smoke, root, report)
    return digest


def execute(args, job):
    validator = job.schemas.parent / "commands/file_jobs/workers/schema-validator.py"
    worker = SimpleNamespace(**runpy.run_path(str(validator)))
    smoke = SimpleNamespace(**runpy.run_path(str(job.path("scripts/check_smoke_job.py"))))
    source = args.input
    directory = source.is_dir()
    mode = args.mode or ("job" if directory else "schemas")
    target = "." if directory else str(source)
    validations, skipped, findings, contract_errors = [], [], [], []
    expected, verified = {}, None
    try:
        files = _inventory(source)
        expected = _expectations(args, mode, smoke)
        candidates = [path for path in worker.candidate_files(source) if worker.schema_for(path)]
        for path in sorted(files.keys() - set(candidates)):
            if path.is_file() and (path.suffix.lower() == ".json" or not directory):
                skipped.append(path.relative_to(source).as_posix() if directory else str(path))
        if not candidates:
            raise ValueError("No supported SPT JSON files. Check the filename and job layout.")
        for path in candidates:
            name = path.relative_to(source).as_posix() if directory else str(path)
            schema = worker.schema_for(path)
            if path.name == "job-report.json":
                schema = _schema_of_report(path, schema)
            errors = _validate(path, schema, job)
            validations.append(dict(path=name, schema=schema, valid=not errors, errors=errors))
            for message in errors:
                findings.append(worker.make_finding(name, schema, message, len(findings) + 1))
        digest = None
        if mode == "job" and not findings:
            digest = _check_job(args, expected, validations, smoke, job)
        if files != _inventory(source):
            raise ValueError("Input changed while validating. Retry from a stable copy.")
        verified = digest
    except (OSError, KeyError, TypeError, AttributeError, RecursionError):
        contract_errors.append("Check access, file layout and required fixture fields in the completed job.")
    except ValueError as exc:
        contract_errors.append(str(exc))
    for message in contract_errors:
        findings.append(worker.make_finding(target, "validation-contract", message, len(findings) + 1))

    counts = dict(validated_count=len(validations), skipped_count=len(skipped), error_count=len(findings))
    details = dict(mode=mode, receipt_checked=verified is not None and args.manifest_sha256 is not None)
    if verified:
        details.update({f"producer_{key}": value for key, value in expected.items()})
    summary = dict(schema_version="1.0.0", generated_at=worker.utc_now(), target=target,
                   expectations=expected, smoke=args.smoke, verified_manifest_sha256=verified,
                   validations=validations, skipped=skipped, contract_errors=contract_errors, **counts, **details)
    (job.raw / "validation-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    result = dict(schema_version="1.0.0", tool=job.tool, target=str(source), findings=findings,
                  summary=dict(total=len(findings), critical=0, high=len(findings), medium=0, low=0, info=0))
    job.log.write_text(" ".join(f"{k}={v}" for k, v in counts.items()) + "\n", encoding="utf-8")
    message = findings[0]["message"] + " See validation-summary.json." if findings else ""
    return job.finish(int(bool(findings)), source, result=result, message=message, **counts, **details)
