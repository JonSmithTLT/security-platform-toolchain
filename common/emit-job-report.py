#!/usr/bin/env python3
"""
common/emit-job-report.py
Write job-report.json: what became of a job, in the one form of every SPT answer (docs/tasks/answers.md).
The facts are checked against schemas/job-report.schema.json before they become an answer.

Usage:
    emit-job-report.py [OPTIONS]

Options:
    --schema PATH         Path to job-report.schema.json
                          (default: /usr/local/share/spt/schemas/job-report.schema.json)
    --output PATH         Output file path
                          (default: $ARTIFACTS_DIR/job-report.json)
    --tool NAME           Tool name (overrides SPT_TOOL env var)
    --job-id ID           Job identifier (overrides JOB_ID env var)
    --status STATUS       Job status: success | failure | error (overrides SPT_STATUS)
    --results-file PATH   Path to a tool-result JSON file to embed
    --manifest-file PATH  Path to an artifact-manifest JSON file to embed
    --extra KEY=VALUE     Extra top-level fields (may be repeated)
    --extra-string KEY=VALUE  Preserve label text including leading zeros
    --error CODE MESSAGE  Why the job failed. With --status error only
    --gap CODE MESSAGE COUNT  What the job could not do (may be repeated). COUNT can be empty
    --gaps JSON           The same as a list of objects with code, message, count and at
    --only-print          Print it as one line, and write no file: for a job that can't write

Environment variables (all overridable by CLI flags):
    JOB_ID        — unique identifier for this pipeline run
    SPT_TOOL      — tool name (e.g. secrets, sbom)
    SPT_STATUS    — success | failure | error
    ARTIFACTS_DIR — directory where job-report.json is written (default: /artifacts)
    SPT_SCHEMA    — path to job-report.schema.json
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
import warnings
from pathlib import Path
from typing import Any

warnings.filterwarnings("ignore", category=DeprecationWarning)


# ── Optional jsonschema validation ─────────────────────────────────────────
try:
    import jsonschema  # type: ignore
    _HAS_JSONSCHEMA = True
except ImportError:
    _HAS_JSONSCHEMA = False


# In the repository, a file delivery and the Ghidra reader they lie in commands/, in the other images beside logging.sh.
for _place in (str(Path(__file__).resolve().parents[1] / "commands"), "/usr/local/lib/spt"):
    if (Path(_place) / "job_answers.py").is_file():
        sys.path.insert(0, _place)
        break
import job_answers  # noqa: E402


def _text(value: str) -> str:
    return value.encode(errors="replace").decode()


def _say(text: str) -> None:
    """A line on standard error. If nobody reads it any more, the report is still written."""
    try:
        os.write(2, (text + "\n").encode(errors="backslashreplace"))
    except OSError:
        pass


def _load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _schema_store(schema_dir: Path) -> dict[str, Any]:
    store: dict[str, Any] = {}
    for schema_file in schema_dir.glob("*.schema.json"):
        schema = _load_json(schema_file)
        store[schema_file.name] = schema
        store[(schema_dir.resolve().as_uri() + "/" + schema_file.name)] = schema
        if "$id" in schema:
            store[schema["$id"]] = schema
    return store


def _validate(instance: dict, schema_path: Path) -> None:
    if not _HAS_JSONSCHEMA:
        print(
            "[WARN] jsonschema not installed; skipping schema validation.",
            file=sys.stderr,
        )
        return
    schema = _load_json(schema_path)
    schema_dir = schema_path.parent
    resolver = jsonschema.RefResolver(
        base_uri=schema_dir.resolve().as_uri() + "/",
        referrer=schema,
        store=_schema_store(schema_dir),
    )
    validator = jsonschema.Draft7Validator(schema, resolver=resolver)
    errors = validator.iter_errors(instance)
    error = jsonschema.exceptions.best_match(errors)
    if error is not None:
        raise error


def _coerce_extra_value(value: str) -> Any:
    lowered = value.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered == "null":
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def _parse_extra(pairs: list[str], *, as_text: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for pair in pairs or []:
        if "=" not in pair:
            option = "--extra-string" if as_text else "--extra"
            raise ValueError(f"{option} must be KEY=VALUE, got: {pair!r}")
        k, _, v = pair.partition("=")
        result[k.strip()] = v if as_text else _coerce_extra_value(v)
    return result


def build_report(
    *,
    tool: str,
    job_id: str,
    status: str,
    results: Any | None,
    manifest: Any | None,
    extra: dict[str, Any],
) -> dict:
    report: dict[str, Any] = {
        "schema_version": "1.0.0",
        "job_id": job_id,
        "tool": tool,
        "status": status,
        "timestamp": _utc_now(),
    }
    if results is not None:
        report["results"] = results
    if manifest is not None:
        report["artifact_manifest"] = manifest
    report.update(extra)
    return report


def as_answer(report: dict[str, Any], *, gaps: list[dict[str, Any]] = (), error: tuple[str, str] | None = None) -> dict[str, Any]:
    """The answer for this report. Its tool is its stage, because such a job has only one."""
    if seconds := report.setdefault("duration_seconds", None):  # The report has the time of its end, the answer that of its start.
        began = datetime.datetime.fromisoformat(report["timestamp"].replace("Z", "+00:00")) - datetime.timedelta(seconds=seconds)
        report = {**report, "timestamp": began.isoformat(timespec="seconds").replace("+00:00", "Z")}
    failed = {"error_code": error[0], "message": error[1]} if error else {}
    return job_answers.of({"stage": report["tool"], "exit_code": 0 if report["status"] == "success" else 1, **report, **failed, "gaps": gaps})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate and write a JSON job-report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--schema",
        default=os.environ.get(
            "SPT_SCHEMA",
            "/usr/local/share/spt/schemas/job-report.schema.json",
        ),
        help="Path to job-report.schema.json",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output path for job-report.json (default: $ARTIFACTS_DIR/job-report.json)",
    )
    parser.add_argument("--tool", default=os.environ.get("SPT_TOOL", ""))
    parser.add_argument("--job-id", default=os.environ.get("JOB_ID") or "unknown")
    parser.add_argument(
        "--status",
        default=os.environ.get("SPT_STATUS", "success"),
        choices=["success", "failure", "error"],
    )
    parser.add_argument("--results-file", default=None, help="Path to tool-result JSON")
    parser.add_argument(
        "--manifest-file", default=None, help="Path to artifact-manifest JSON"
    )
    parser.add_argument(
        "--extra",
        action="append",
        metavar="KEY=VALUE",
        default=[],
        help="Extra top-level fields (repeatable)",
    )
    parser.add_argument(
        "--extra-string",
        action="append",
        metavar="KEY=VALUE",
        default=[],
        help="Extra text labels, preserving the exact value (repeatable)",
    )
    parser.add_argument("--error", nargs=2, metavar=("CODE", "MESSAGE"), default=None, help="Why the job failed")
    parser.add_argument("--gap", nargs=3, action="append", metavar=("CODE", "MESSAGE", "COUNT"), default=[],
                        help="What the job could not do (repeatable). COUNT can be empty")
    parser.add_argument("--gaps", type=json.loads, default=[], metavar="JSON", help="The same, as a list of objects")
    parser.add_argument("--only-print", action="store_true", help="Print the answer for a program, and write no file")
    args = parser.parse_args(argv)
    # A file name or a cut text need not be UTF-8, but an answer is.
    args.gap = [[_text(part) for part in gap] for gap in args.gap]
    args.error = [_text(part) for part in args.error] if args.error else None
    args.extra, args.extra_string = [_text(pair) for pair in args.extra], [_text(pair) for pair in args.extra_string]
    if args.error and args.status != "error":
        parser.error("--error needs --status error")

    # ── Resolve output path ────────────────────────────────────────────────
    if args.output:
        output_path = Path(args.output)
    else:
        artifacts_dir = os.environ.get("ARTIFACTS_DIR", "/artifacts")
        output_path = Path(artifacts_dir) / "job-report.json"

    # ── Load optional embedded files ───────────────────────────────────────
    results = _load_json(Path(args.results_file)) if args.results_file else None
    manifest = _load_json(Path(args.manifest_file)) if args.manifest_file else None

    # ── Build report ───────────────────────────────────────────────────────
    extra = _parse_extra(args.extra)
    labels = _parse_extra(args.extra_string, as_text=True)
    if extra.keys() & labels.keys():
        parser.error("choose only one type for each extra field")
    extra.update(labels)
    report = build_report(
        tool=args.tool,
        job_id=args.job_id,
        status=args.status,
        results=results,
        manifest=manifest,
        extra=extra,
    )
    gaps = args.gaps + [job_answers.gap(code, message, count=int(count) if count else None) for code, message, count in args.gap]

    # ── Validate against schema ────────────────────────────────────────────
    schema_path = Path(args.schema)
    if schema_path.exists():
        _validate(report, schema_path)
    else:
        print(
            f"[WARN] Schema not found at {schema_path}; skipping validation.",
            file=sys.stderr,
        )

    # ── Write output ───────────────────────────────────────────────────────
    told = as_answer(report, gaps=gaps, error=args.error)
    if args.only_print:
        try:
            os.write(1, (json.dumps(told) + "\n").encode())
        except OSError as exc:
            _say(f"[ERROR] Could not write the answer to standard output: {exc.strerror}")
            return 1
        return 0
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        json.dump(told, fh, indent=2)
        fh.write("\n")

    _say(f"[INFO] Job report written to {output_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
