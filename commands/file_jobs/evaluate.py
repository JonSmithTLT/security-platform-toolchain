"""Run file-content assertions with the original evaluation worker."""

import json
from pathlib import Path


def configure(parser, command):
    parser.add_argument("--cases", required=True, type=Path, help="JSONL file of file/contains assertions")


def _cases(path):
    if not path.is_file():
        raise ValueError("Choose a readable JSONL case file.")
    expected = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        case = json.loads(line)
        if (not isinstance(case, dict)
                or any(not isinstance(case.get(k), str) or not case[k] for k in ("file", "contains"))
                or ("name" in case and not isinstance(case["name"], str))):
            raise ValueError(f"Case on line {number} needs file and contains strings and an optional name.")
        target = Path(case["file"])
        if target.exists() and not target.is_file():
            raise ValueError(f"Expected a regular file for the case on line {number}.")
        expected.append((case.get("name", str(target)), str(target)))
    if not expected:
        raise ValueError("No cases to evaluate. Supply at least one assertion.")
    return expected


def _counts(payload, expected, code):
    rows = payload["results"]
    if (not isinstance(rows, list) or not rows or len(rows) != len(expected)
            or any(type(row["passed"]) is not bool or (row["name"], row["file"]) != identity
                   for row, identity in zip(rows, expected))):
        raise ValueError("Evaluation output does not match the selected cases.")
    passed = sum(row["passed"] for row in rows)
    failed = len(rows) - passed
    counts = {"case_count": len(rows), "pass_count": passed, "fail_count": failed}
    if (any(type(payload[k]) is not int or payload[k] != v for k, v in counts.items())
            or code != int(failed > 0)):
        raise ValueError("Evaluation counts or exit status disagree with the executed cases.")
    return counts


def execute(args, job):
    target = str(args.cases)
    raw = job.raw / "eval-results.json"
    try:
        expected = _cases(args.cases)
        worker = job.run("commands/file_jobs/workers/eval-runner.py", f"--cases={target}", "--results-out", str(raw))
        if not raw.is_file():
            raise ValueError("Evaluation did not produce results. Check the case files and job log.")
        counts = _counts(json.loads(raw.read_text(encoding="utf-8")), expected, worker.returncode)
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        return job.finish(1, target, message=str(exc), case_count=0, pass_count=0, fail_count=0)

    # Match the image summary and keep the per-case verdicts in the raw evidence.
    failed = counts["fail_count"]
    result = {
        "schema_version": "1.0.0", "tool": job.tool, "target": target,
        "summary": {"total": failed, "critical": 0, "high": failed, "medium": 0, "low": 0, "info": 0},
        "findings": [],
    }
    message = f"{failed} assertion(s) failed. Inspect eval-results.json." if failed else ""
    return job.finish(worker.returncode, target, result=result, message=message, **counts)
