"""Project saved reports with the existing parsers, outside the source tree."""

import json
import runpy
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


def configure(parser, command):
    parser.add_argument("--input", required=True, type=Path, help="One report or a directory of tool/raw reports")
    parser.add_argument("--format", default="auto", help="Detect by filename or use a normalizer format key")


def _entries(folder):
    if folder.is_symlink():
        raise ValueError(f"Choose a selection without the symbolic link at {folder}.")
    entries = list(folder.iterdir()) if folder.is_dir() else []
    for entry in entries:
        if entry.is_symlink():
            raise ValueError(f"Choose a selection without the symbolic link at {entry}.")
    return entries


def _select(source, worker, fmt):
    if not source.is_dir():
        return [source]
    if fmt != "auto":
        raise ValueError("Use --format auto for a directory or select one report file.")
    # Glob may silently skip unreadable branches. Probe only the levels the worker selects.
    if any(parent.is_symlink() for parent in source.parents):
        raise ValueError("Choose a batch without symbolic links in its path.")
    for tool in _entries(source):
        for entry in _entries(tool / "raw"):
            if entry.name == "afl-out":
                for run in _entries(entry):
                    _entries(run / "crashes")
    files = worker["candidate_files"](source)
    if not files:
        raise ValueError("No supported reports in the selected directory.")
    return files


def _objects(rows):
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError("Expected an array of report objects.")
    return rows


def _required_text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Expected a nonblank {field}.")
    return value


def _osv(path, data, parse, raw):
    # Flatten for the legacy reader, keeping one source per advisory in reader order.
    packages, sources = [], []
    for row in _objects(data["results"]):
        if "packages" in row and "vulnerabilities" in row:
            raise ValueError("Choose either grouped or flat OSV results.")
        for package in _objects(row.get("packages", [row])):
            for advisory in _objects(package["vulnerabilities"]):
                _required_text(advisory.get("id"), "OSV advisory id")
                sources.append(row.get("source"))
            packages.append(package)
    with tempfile.TemporaryDirectory(dir=raw) as private:
        adapted = Path(private) / "osv.json"
        _write(adapted, {"results": packages})
        tool, result = parse(adapted)
    result["target"] = str(path)
    for item, source in zip(result["findings"], sources, strict=True):
        if source is not None:
            item["raw"]["source"] = source
            manifest = source.get("path") if isinstance(source, dict) else None
            if isinstance(manifest, str) and manifest.strip():
                item["location"] = {"file": manifest}
        if item.get("cve") is None:
            item.pop("cve", None)  # Optional strings may not be null.
    return tool, result


def _convert(path, fmt, worker, raw):
    """Reject malformed report shapes before calling the original parsers."""
    if not path.is_file() or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError("Select a regular report without symbolic links.")
    parse = worker["NORMALIZERS"][fmt]
    if fmt == "afl-crash":
        return parse(path)  # This reader only inventories the file.
    if fmt == "valgrind-xml":
        if ET.parse(path).getroot().tag != "valgrindoutput":
            raise ValueError("Expected a Valgrind XML report.")
        return parse(path)
    text = path.read_text(encoding="utf-8")
    if not text.strip() and not (fmt == "trufflehog" and text == ""):
        raise ValueError("The selected report is empty.")
    if fmt in ("sanitizer", "valgrind-text"):
        return parse(path)
    if fmt == "trufflehog":
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            row = json.loads(line)
            detector = row.get("DetectorName") if isinstance(row, dict) else None
            _required_text(detector, f"TruffleHog DetectorName on line {number}")
        return parse(path)
    data = json.loads(text)
    if fmt == "gitleaks":
        for row in _objects(data):
            _required_text(row.get("RuleID") or row.get("rule"), "Gitleaks RuleID or rule")
    elif fmt in ("sarif", "codeql"):
        drivers = set()
        for run in _objects(data["runs"]):
            driver = run.get("tool", {}).get("driver", {}).get("name")
            drivers.add(_required_text(driver, "SARIF tool.driver.name"))
            if len(drivers) > 1:
                raise ValueError("Multiple SARIF drivers. Supply a separate report per producer.")
            for row in _objects(run.get("results", [])):
                if not (row.get("ruleId") or row.get("message")):
                    raise ValueError("Expected a SARIF result with a ruleId or message.")
    elif fmt == "osv":
        return _osv(path, data, parse, raw)
    else:
        for row in _objects(data["results"]):
            _required_text(row.get("check_id"), "Semgrep check_id")
    return parse(path)


def _output(job, source):
    # Never use a tool name supplied inside a report to construct a host path.
    slot = source.parent.parent.name if source.parent.name == "raw" else source.stem
    parent = job.artifacts / "results"
    if slot in ("", ".", "..") or (parent / slot).exists():
        number = 1
        while (parent / f"converted-{number}").exists():
            number += 1
        slot = f"converted-{number}"
    output = parent / slot / "tool-result.json"
    output.parent.mkdir()
    return output


def _write(path, data):
    text = json.dumps(data, indent=2, allow_nan=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", encoding="utf-8")


def execute(args, job):
    worker = runpy.run_path(str(job.path("commands/file_jobs/workers/result-normalizers.py")))
    target = str(args.input)
    normalized, errors, findings = [], [], []
    try:
        files = _select(args.input, worker, args.format)
    except (OSError, ValueError) as exc:
        files = []
        errors.append({"input": target, "error": str(exc)})
    for path in files:
        fmt = worker["detect"](path, args.format)
        if fmt not in worker["NORMALIZERS"]:
            errors.append({"input": str(path), "error": "Unknown report format. Check --format."})
            continue
        try:
            tool, result = _convert(path, fmt, worker, job.raw)
            job.validate_result(result)
            output = _output(job, path)
            _write(output, result)
        except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError,
                ET.ParseError, RecursionError) as exc:
            errors.append({"input": str(path), "error": f"{fmt} conversion failed: {exc}"})
            continue
        normalized.append({"input": str(path), "output": str(output), "tool": tool,
                           "findings": len(result["findings"])})
        findings.extend(dict(item, raw_source=str(path)) for item in result["findings"])
    findings = worker["join_crashes"](findings)

    counts = dict(normalized_count=len(normalized), finding_count=len(findings), error_count=len(errors))
    _write(job.raw / "normalization-summary.json", {
        "schema_version": "1.0.0", "generated_at": worker["utc_now"](), "input": target,
        **counts, "normalized": normalized, "errors": errors,
    })
    result = worker["tool_result"](job.tool, target, findings)
    _write(job.results / "normalized/result-normalizers.sarif", worker["tool_result_to_sarif"](result))
    job.log.write_text(" ".join(f"{k}={v}" for k, v in counts.items()) + "\n", encoding="utf-8")
    message = f'{errors[0]["error"]} See normalization-summary.json.' if errors else ""
    return job.finish(int(bool(errors)), target, result=result, message=message, **counts)
