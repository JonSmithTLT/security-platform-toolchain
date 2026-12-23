#!/usr/bin/env python3
"""Convert common raw security tool outputs to SPT tool-result JSON."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, unquote


SEVERITIES = {"critical", "high", "medium", "low", "info"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def severity(value: Any, default: str = "info") -> str:
    text = str(value or default).lower()
    aliases = {
        "error": "high",
        "warning": "medium",
        "warn": "medium",
        "note": "info",
        "unknown": "info",
    }
    text = aliases.get(text, text)
    return text if text in SEVERITIES else default


def stable_id(*parts: Any) -> str:
    digest = hashlib.sha256("|".join(str(part) for part in parts).encode("utf-8")).hexdigest()
    return digest[:16]


def location(path: Any = None, start: Any = None, end: Any = None, col: Any = None) -> dict[str, Any]:
    loc: dict[str, Any] = {}
    if path:
        loc["file"] = str(path)
    if isinstance(start, int) and start > 0:
        loc["line_start"] = start
    if isinstance(end, int) and end > 0:
        loc["line_end"] = end
    if isinstance(col, int) and col >= 0:
        loc["col_start"] = col
    return loc


def summarize(findings: list[dict[str, Any]]) -> dict[str, int]:
    summary = {"total": len(findings), "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        sev = severity(finding.get("severity"))
        summary[sev] += 1
    return summary


def sarif_level(value: Any) -> str:
    sev = severity(value)
    if sev in {"critical", "high"}:
        return "error"
    if sev == "medium":
        return "warning"
    return "note"


def tool_result(tool: str, target: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "tool": tool,
        "target": target,
        "summary": summarize(findings),
        "findings": findings,
    }


def is_url(text: str) -> bool:
    return re.match(r"[A-Za-z][A-Za-z0-9+.-]+://", text) is not None


def sarif_uri(path: str) -> str:
    """The path as a URI reference, which SARIF asks for: "my app/a.c" is "my%20app/a.c". A URL stays as it is."""
    return path if is_url(path) else quote(path, safe="/:@!$&'()*+,;=", errors="replace")


# What a finding can say about where its raw records are, by name and type.
RECORD_REFERENCE = {
    "segment": int, "part": int, "offset": int, "sequence_from": int, "sequence": str, "clean_start": str, "gaps": int,
    "file": str, "file_sha256": str, "file_omitted": str,
}


def record_reference(evidence: Any) -> dict[str, Any] | None:
    """A finding's reference to raw records, or None. Any other evidence of a tool can hold target data."""
    records = evidence.get("records") if isinstance(evidence, dict) else None
    if not (isinstance(records, list) and len(records) == 2 and all(type(item) is int for item in records)):
        return None
    return {"records": list(records),
            **{name: evidence[name] for name, kind in RECORD_REFERENCE.items() if type(evidence.get(name)) is kind}}


def tool_result_to_sarif(result: dict[str, Any]) -> dict[str, Any]:
    tool = str(result.get("tool") or "spt")
    rules: dict[str, dict[str, Any]] = {}
    sarif_results = []

    for finding in result.get("findings", []):
        if not isinstance(finding, dict):
            continue
        rule_id = str(finding.get("rule_id") or "spt-finding")
        title = str(finding.get("title") or rule_id)
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": title},
                "defaultConfiguration": {"level": sarif_level(finding.get("severity"))},
                "properties": {"sptSeverity": severity(finding.get("severity"))},
            },
        )

        sarif_result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": sarif_level(finding.get("severity")),
            "message": {"text": str(finding.get("message") or title)},
            "properties": {
                "sptFindingId": finding.get("id"),
                "sptSeverity": severity(finding.get("severity")),
            },
        }
        if finding.get("cve"):
            sarif_result["properties"]["cve"] = finding.get("cve")
        if finding.get("references"):
            sarif_result["properties"]["references"] = finding.get("references")

        loc = finding.get("location") or {}
        file_path = loc.get("file") if isinstance(loc, dict) else None
        if file_path:
            region: dict[str, Any] = {}
            if loc.get("line_start"):
                region["startLine"] = loc["line_start"]
            if loc.get("line_end"):
                region["endLine"] = loc["line_end"]
            if loc.get("col_start"):
                region["startColumn"] = loc["col_start"]
            sarif_result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": sarif_uri(str(file_path))},
                        "region": region,
                    }
                }
            ]

        # Optional fields, for findings that name a place instead of a file: the place, how often the
        # finding was seen in this run, and fingerprints that stay the same from one run to the next.
        if finding.get("logical_locations"):
            places = [
                {
                    "name": str(place["name"]),
                    "fullyQualifiedName": str(place["fully_qualified_name"]),
                    "kind": str(place["kind"]),
                }
                for place in finding["logical_locations"]
            ]
            sarif_result.setdefault("locations", [{}])[0]["logicalLocations"] = places
        if finding.get("occurrences"):
            sarif_result["occurrenceCount"] = finding["occurrences"]
        if finding.get("partial_fingerprints"):
            sarif_result["partialFingerprints"] = dict(finding["partial_fingerprints"])
        # Where the raw records of the finding are, and the earlier job that found it when that one could not
        # report it.
        reference = record_reference(finding.get("evidence"))
        if reference is not None:
            sarif_result["properties"]["evidence"] = reference
        if finding.get("carried_from"):
            sarif_result["properties"]["carried_from"] = finding["carried_from"]

        sarif_results.append(sarif_result)

    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool,
                        "rules": sorted(rules.values(), key=lambda item: item["id"]),
                    }
                },
                "results": sarif_results,
                "properties": {
                    "sptSchemaVersion": result.get("schema_version"),
                    "sptTarget": result.get("target"),
                },
            }
        ],
    }


def normalize_semgrep(path: Path) -> tuple[str, dict[str, Any]]:
    data = load_json(path)
    findings = []
    for item in data.get("results", []):
        extra = item.get("extra", {})
        start = item.get("start", {})
        end = item.get("end", {})
        check_id = item.get("check_id", "semgrep")
        findings.append(
            {
                "id": stable_id("semgrep", check_id, item.get("path"), start.get("line")),
                "title": extra.get("message") or check_id,
                "severity": severity(extra.get("severity")),
                "rule_id": check_id,
                "location": location(item.get("path"), start.get("line"), end.get("line"), start.get("col")),
                "message": extra.get("message") or "",
                "raw": item,
            }
        )
    return "semgrep", tool_result("semgrep", str(path), findings)


def normalize_sarif(path: Path) -> tuple[str, dict[str, Any]]:
    data = load_json(path)
    findings = []
    tool_name = "sarif"
    for run in data.get("runs", []):
        tool_name = run.get("tool", {}).get("driver", {}).get("name", tool_name)
        rules = {
            rule.get("id"): rule
            for rule in run.get("tool", {}).get("driver", {}).get("rules", [])
            if isinstance(rule, dict)
        }
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "sarif")
            rule = rules.get(rule_id, {})
            region = {}
            artifact = None
            locations = result.get("locations") or []
            if locations:
                physical = locations[0].get("physicalLocation", {})
                artifact = physical.get("artifactLocation", {}).get("uri")
                region = physical.get("region", {})
            level = result.get("level") or rule.get("defaultConfiguration", {}).get("level")
            title = rule.get("shortDescription", {}).get("text") or result.get("message", {}).get("text") or rule_id
            findings.append(
                {
                    "id": stable_id(tool_name, rule_id, artifact, region.get("startLine")),
                    "title": title,
                    "severity": severity(level),
                    "rule_id": rule_id,
                    "location": location(
                        artifact if not artifact or is_url(str(artifact)) else unquote(str(artifact)),
                        region.get("startLine"),
                        region.get("endLine"),
                        region.get("startColumn"),
                    ),
                    "message": result.get("message", {}).get("text", ""),
                    "raw": result,
                }
            )
    return tool_name.lower(), tool_result(tool_name.lower(), str(path), findings)


def normalize_gitleaks(path: Path) -> tuple[str, dict[str, Any]]:
    data = load_json(path)
    findings = []
    for item in data if isinstance(data, list) else []:
        rule_id = item.get("RuleID") or item.get("rule") or "gitleaks"
        file_path = item.get("File") or item.get("file")
        line = item.get("StartLine") or item.get("line")
        findings.append(
            {
                "id": stable_id("gitleaks", rule_id, file_path, line, item.get("Secret")),
                "title": item.get("Description") or f"Secret matched {rule_id}",
                "severity": "high",
                "rule_id": rule_id,
                "location": location(file_path, line, item.get("EndLine")),
                "message": item.get("Description") or "",
                "raw": item,
            }
        )
    return "gitleaks", tool_result("gitleaks", str(path), findings)


def cvss_severity(score: Any) -> str | None:
    """Map a CVSS base score, as OSV Scanner's max_severity gives it, to a severity."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    return "low" if value > 0 else "info"


def normalize_osv(path: Path) -> tuple[str, dict[str, Any]]:
    data = load_json(path)
    findings = []
    results = data.get("results", []) if isinstance(data, dict) else []
    for result in results:
        # OSV Scanner 2 nests packages under each source; older reports were flat.
        source = result.get("source") if isinstance(result.get("source"), dict) else None
        for entry in result.get("packages", [result]):
            package = entry.get("package", {})
            group_severity = {}
            for group in entry.get("groups") or []:
                for group_id in group.get("ids") or []:
                    group_severity[group_id] = cvss_severity(group.get("max_severity"))
            for vuln in entry.get("vulnerabilities", []):
                vuln_id = vuln.get("id") or "osv"
                # The group's highest CVSS score first, as the osv-scanner image does.
                level = group_severity.get(vuln_id) or (vuln.get("database_specific") or {}).get("severity")
                if source is None:
                    finding_id = stable_id("osv", package.get("name"), vuln_id)
                else:
                    finding_id = stable_id(
                        "osv", source.get("path"), package.get("ecosystem"), package.get("name"),
                        package.get("version"), vuln_id,
                    )
                finding = {
                    "id": finding_id,
                    "title": vuln.get("summary") or vuln_id,
                    "severity": severity(level, "medium"),
                    "rule_id": vuln_id,
                    "cve": next((alias for alias in vuln.get("aliases", []) if str(alias).startswith("CVE-")), None),
                    "message": vuln.get("details") or vuln.get("summary") or "",
                    "references": [ref.get("url") for ref in vuln.get("references", []) if ref.get("url")],
                    "raw": {"package": package, "vulnerability": vuln},
                }
                if source is not None:
                    finding["raw"]["source"] = source
                    if source.get("path"):
                        finding["location"] = location(source.get("path"))
                findings.append(finding)
    return "osv-scanner", tool_result("osv-scanner", str(path), findings)


def normalize_jsonl(path: Path, tool: str) -> tuple[str, dict[str, Any]]:
    findings = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            item = {"line": line}
        rule_id = item.get("DetectorName") or item.get("SourceName") or tool
        findings.append(
            {
                "id": stable_id(tool, line_number, item),
                "title": item.get("DetectorName") or item.get("reason") or f"{tool} finding",
                "severity": "high" if tool == "trufflehog" else "info",
                "rule_id": rule_id,
                "message": item.get("Raw") or item.get("Redacted") or "",
                "raw": item,
            }
        )
    return tool, tool_result(tool, str(path), findings)


def crash_report() -> Any:
    """commands/crash_report.py. Loaded only when needed: the qa-protocol image has this file but not that one."""
    commands = str(Path(__file__).resolve().parents[2] / "commands")
    if commands not in sys.path:
        sys.path.insert(0, commands)
    import crash_report as module

    return module


def normalize_sanitizer(path: Path) -> tuple[str, dict[str, Any]]:
    # The whole log, and null bytes that the program printed do not hide its reports.
    report = crash_report().parse_log(path.read_bytes().replace(b"\x00", b"?"))
    findings = crash_report().job_findings(crash_report().log_findings(report, str(path), log=path.name))
    return "sanitizer", tool_result("sanitizer", str(path), findings)


def join_crashes(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings of several reports, where crashes with one crash key become one finding that names its sources."""
    if any(finding.get("partial_fingerprints") for finding in findings):
        return crash_report().join_findings(findings)
    return findings


def normalize_valgrind_xml(path: Path) -> tuple[str, dict[str, Any]]:
    root = ET.parse(path).getroot()
    findings = []
    for index, error in enumerate(root.findall(".//error"), start=1):
        kind = (error.findtext("kind") or "valgrind-error").strip()
        what = (error.findtext("what") or error.findtext("xwhat/text") or kind).strip()
        frame = error.find(".//stack/frame")
        file_path = frame.findtext("file") if frame is not None else None
        line_text = frame.findtext("line") if frame is not None else None
        line = int(line_text) if line_text and line_text.isdigit() else None
        findings.append(
            {
                "id": stable_id("valgrind", kind, what, file_path, line, index),
                "title": what[:160],
                "severity": "high" if "Leak" not in kind else "medium",
                "rule_id": kind,
                "location": location(file_path, line),
                "message": what,
                "raw": {"kind": kind, "what": what},
            }
        )
    return "valgrind", tool_result("valgrind", str(path), findings)


def normalize_valgrind_text(path: Path) -> tuple[str, dict[str, Any]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    findings = []
    markers = ("Invalid read", "Invalid write", "Use of uninitialised", "definitely lost")
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not any(marker in line for marker in markers):
            continue
        findings.append(
            {
                "id": stable_id("valgrind", path, line_number, line),
                "title": line.strip()[:160],
                "severity": "high" if "Invalid" in line else "medium",
                "rule_id": "valgrind-text",
                "location": location(str(path), line_number),
                "message": line.strip(),
                "raw": {"line": line, "line_number": line_number},
            }
        )
    return "valgrind", tool_result("valgrind", str(path), findings)


def normalize_afl_crash(path: Path) -> tuple[str, dict[str, Any]]:
    finding = {
        "id": stable_id("afl", path.name),
        "title": f"AFL crash input: {path.name}",
        "severity": "high",
        "rule_id": "afl-crash",
        "location": location(str(path)),
        "message": f"Crash artifact discovered at {path}",
        "raw": {"path": str(path), "size_bytes": path.stat().st_size if path.exists() else 0},
    }
    return "afl", tool_result("afl", str(path), [finding])


def detect(path: Path, requested: str) -> str:
    if requested != "auto":
        return requested
    name = path.name.lower()
    if name.endswith(".sarif"):
        return "sarif"
    if name == "semgrep.json":
        return "semgrep"
    if name == "gitleaks.json":
        return "gitleaks"
    if name == "trufflehog.jsonl":
        return "trufflehog"
    if "osv" in name and name.endswith(".json"):
        return "osv"
    if name.endswith(".xml") and "valgrind" in name:
        return "valgrind-xml"
    if "valgrind" in name and (name.endswith(".log") or name.endswith(".txt")):
        return "valgrind-text"
    if "sanitizer" in name or name.startswith(("asan", "ubsan", "tsan", "msan")):
        return "sanitizer"
    if name.startswith("id:") or name.startswith("id_"):
        return "afl-crash"
    return "unknown"


NORMALIZERS: dict[str, Callable[[Path], tuple[str, dict[str, Any]]]] = {
    "semgrep": normalize_semgrep,
    "sarif": normalize_sarif,
    "codeql": normalize_sarif,
    "gitleaks": normalize_gitleaks,
    "osv": normalize_osv,
    "trufflehog": lambda path: normalize_jsonl(path, "trufflehog"),
    "sanitizer": normalize_sanitizer,
    "valgrind-xml": normalize_valgrind_xml,
    "valgrind-text": normalize_valgrind_text,
    "afl-crash": normalize_afl_crash,
}


def candidate_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    patterns = (
        "*/raw/*.sarif",
        "*/raw/semgrep.json",
        "*/raw/gitleaks.json",
        "*/raw/trufflehog.jsonl",
        "*/raw/*osv*.json",
        "*/raw/*valgrind*.xml",
        "*/raw/*valgrind*.log",
        "*/raw/*valgrind*.txt",
        "*/raw/*sanitizer*.log",
        "*/raw/*sanitizer*.txt",
        "*/raw/afl-out/*/crashes/id*",
    )
    files: list[Path] = []
    for pattern in patterns:
        files.extend(root.glob(pattern))
    return sorted(set(files))


def output_path_for(raw_path: Path, artifacts_dir: Path | None, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    if raw_path.parent.name == "raw":
        return raw_path.parent.parent / "tool-result.json"
    if artifacts_dir:
        return artifacts_dir / "results" / raw_path.stem / "tool-result.json"
    return raw_path.with_suffix(".tool-result.json")


def main() -> int:
    parser = argparse.ArgumentParser(description="Normalize raw tool output to SPT tool-result JSON.")
    parser.add_argument("--input", required=True)
    parser.add_argument("--format", default="auto")
    parser.add_argument("--output", default="")
    parser.add_argument("--summary-out", required=True)
    parser.add_argument("--aggregate-out", required=True)
    parser.add_argument("--sarif-out", default="")
    args = parser.parse_args()

    input_path = Path(args.input)
    files = candidate_files(input_path)
    artifacts_dir = Path("/artifacts")
    normalized = []
    errors = []
    aggregate_findings: list[dict[str, Any]] = []

    for raw_path in files:
        fmt = detect(raw_path, args.format)
        normalizer = NORMALIZERS.get(fmt)
        if normalizer is None:
            continue
        try:
            tool, result = normalizer(raw_path)
            out_path = output_path_for(raw_path, artifacts_dir, args.output if input_path.is_file() else None)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            normalized.append({"input": str(raw_path), "output": str(out_path), "tool": tool, "findings": len(result["findings"])})
            for finding in result["findings"]:
                copied = dict(finding)
                copied["raw_source"] = str(raw_path)
                aggregate_findings.append(copied)
        except Exception as exc:  # noqa: BLE001 - capture normalizer failure as summary data.
            errors.append({"input": str(raw_path), "error": str(exc)})
    aggregate_findings = join_crashes(aggregate_findings)

    summary = {
        "schema_version": "1.0.0",
        "generated_at": utc_now(),
        "input": str(input_path),
        "normalized_count": len(normalized),
        "finding_count": len(aggregate_findings),
        "error_count": len(errors),
        "normalized": normalized,
        "errors": errors,
    }
    aggregate = tool_result("result-normalizers", str(input_path), aggregate_findings)

    summary_out = Path(args.summary_out)
    aggregate_out = Path(args.aggregate_out)
    summary_out.parent.mkdir(parents=True, exist_ok=True)
    aggregate_out.parent.mkdir(parents=True, exist_ok=True)
    summary_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    aggregate_out.write_text(json.dumps(aggregate, indent=2) + "\n", encoding="utf-8")
    if args.sarif_out:
        sarif_out = Path(args.sarif_out)
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(json.dumps(tool_result_to_sarif(aggregate), indent=2) + "\n", encoding="utf-8")

    print(
        f"normalized={len(normalized)} findings={len(aggregate_findings)} errors={len(errors)}",
        file=sys.stderr,
    )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
