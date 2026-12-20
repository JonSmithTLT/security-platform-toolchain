"""Look up package names against an approved, separately dated offline index."""

import hashlib
import json
import re
import runpy
import sqlite3
from pathlib import Path


def configure(parser, command):
    parser.add_argument("--input", type=Path, required=True, help="requirements file or CycloneDX JSON")
    parser.add_argument("--data", type=Path, required=True, help="independent candidate snapshot directory")
    parser.add_argument("--data-sha256", required=True, help="approved snapshot manifest SHA-256")
    parser.add_argument("--max-age-days", required=True, type=int, help="maximum UTC calendar age, 0 for today")


class InputError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def requirements(text):
    for number, raw in enumerate(text.splitlines(), 1):
        line, comment, _ = raw.partition("#")
        if comment and line and not line[-1].isspace():
            raise InputError("INPUT_UNSUPPORTED", f"Line {number} needs whitespace before the comment.")
        line = line.strip()
        if not line:
            continue
        match = re.fullmatch(
            r"([a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?)(?:\s*==\s*([a-zA-Z0-9][a-zA-Z0-9.!_+-]*))?",
            line,
        )
        if not match:
            raise InputError("INPUT_UNSUPPORTED", f"Line {number} needs a name or name==version.")
        name, version = match.groups()
        yield f"line {number}", {"ecosystem": "PyPI", "name": name, "version": version or ""}


def components(rows, path="/components"):
    if not isinstance(rows, list):
        raise InputError("INPUT_INVALID", f"Expected an array at {path}.")
    for i, row in enumerate(rows):
        pointer = f"{path}/{i}"
        if (not isinstance(row, dict)
                or any(not isinstance(row.get(key, ""), str) or not row.get(key, "").isprintable()
                       for key in ("name", "version", "purl"))
                or not row.get("name", "").strip()):
            raise InputError("INPUT_INVALID", f"Check the component name, version and purl at {pointer}.")
        kind, _, value = row.get("purl", "").partition("/")
        types = {"pkg:pypi": "PyPI", "pkg:npm": "npm", "pkg:maven": "Maven"}
        yield pointer, {"name": row["name"].strip(), "version": row.get("version", "").strip(),
                        "ecosystem": types.get(kind, "unknown") if value else "unknown"}
        if "components" in row:
            yield from components(row["components"], pointer + "/components")


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise InputError("INPUT_INVALID", "Duplicate JSON property. Check the CycloneDX export.")
    return obj


def invalid_number(value):
    raise InputError("INPUT_INVALID", "Use finite JSON numbers in the CycloneDX export.")


def read_input(path):
    if any(item.is_symlink() for item in (path, *path.parents)):
        raise InputError("INPUT_INVALID", "Choose a regular query file without links.")
    if not path.exists():
        raise InputError("INPUT_MISSING", "Check the path to the local query file.")
    if not path.is_file():
        raise InputError("INPUT_INVALID", "Select one regular query file.")
    source = path.read_bytes()
    text = source.decode("utf-8")
    suffix = path.suffix.lower()
    if suffix in (".txt", ".in", ".lock"):
        packages = list(requirements(text))
    elif suffix == ".json":
        if not text.strip():
            raise InputError("INPUT_EMPTY", "Supply a CycloneDX document with at least one component.")
        bom = json.loads(text, object_pairs_hook=unique, parse_constant=invalid_number)
        if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
            raise InputError("INPUT_UNSUPPORTED", "Supply a CycloneDX JSON document.")
        packages = list(components(bom.get("components")))
    else:
        raise InputError("INPUT_UNSUPPORTED", "Use .txt, .in, .lock or CycloneDX .json.")
    if not packages:
        raise InputError("INPUT_EMPTY", "Supply at least one package to query.")
    return packages, hashlib.sha256(source).hexdigest()


def severity(score):
    if score is None:
        return "medium"  # Compatibility bucket only. Keep the missing score explicit.
    if type(score) not in (float, int) or not 0 <= score <= 10:
        raise ValueError("Invalid score in snapshot.")
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def lookup(conn, reader, packages):
    # Preserve the original name-only match. Index rows may concern another ecosystem.
    cache = {}
    findings = []
    for ordinal, (locator, package) in enumerate(packages, 1):
        name = package["name"]
        if name not in cache:
            rows = reader["package_candidates"](conn, package)
            cache[name] = sorted(rows, key=lambda row: (
                row["cve"], row["source_records"]["package_source"],
                row["package"]["ecosystem"] or "", row["package"]["name"],
            ))
        for index, row in enumerate(cache[name], 1):
            source = row["source_records"]["package_source"]
            if (not isinstance(source, str) or not source.strip() or not row["cve"].strip()
                    or not isinstance(row["affected_range"], list)):
                raise ValueError("Invalid candidate data.")
            matched = row["package"]
            known = package["ecosystem"] != "unknown" and matched["ecosystem"] not in (None, "", "unknown")
            candidate = dict(row, package=package, input_locator=locator,
                             matched_package={"ecosystem": matched["ecosystem"], "name": matched["name"]},
                             ecosystem_match=package["ecosystem"] == matched["ecosystem"] if known else None)
            score = candidate["cvss"]["score"]
            findings.append({
                "id": f"dependency-review-{ordinal}-{index}",
                "title": f"Candidate for {name} by package name ({row['cve']})",
                "severity": severity(score), "severity_basis": "cvss" if score is not None else "fallback",
                "rule_id": "dependency-cve-match", "cve": row["cve"],
                "message": "Package name match only. Version ranges have not been evaluated.",
                "raw": candidate,
            })
    return findings


def execute(args, job):
    target = str(args.input)
    shared = runpy.run_path(str(job.path("scripts/candidate_data.py")))
    reader = runpy.run_path(str(job.path("scripts/cve-index-smoke.py")))

    def fail(code, message):
        status, answer = job.finish(1, target, message=message, error_code=code, lookup_status="failed",
                                    dependency_input=target, version_evaluated=False)
        answer["error"]["detail_code"] = code
        return status, answer

    try:
        packages, digest = read_input(args.input)
    except InputError as exc:
        return fail(exc.code, str(exc))
    except (OSError, ValueError, RecursionError):
        return fail("INPUT_INVALID", "Check file access, UTF-8 and the complete query format.")

    try:
        with shared["open_snapshot"](args.data, args.data_sha256, args.max_age_days) as (conn, evidence):
            findings = lookup(conn, reader, packages)
        fields = {
            "dependency_input": target, "input_sha256": digest, "snapshot": evidence,
            "lookup_status": "candidates" if findings else "no_matches",
            "version_evaluated": False, "package_count": len(packages), "candidate_count": len(findings),
        }
        summary = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
        for finding in findings:
            summary[finding["severity"]] += 1
        summary["total"] = len(findings)
        result = {"schema_version": "1.0.0", "tool": job.tool, "target": target, "status": "success",
                  "summary": summary, "findings": findings, **fields}
        job.validate_result(result)
        raw = json.dumps({
            "schema_version": "1.0.0", "generated_at": reader["utc_now"](), **fields,
            "input_packages": [dict(package, input_locator=locator) for locator, package in packages],
            "candidates": [item["raw"] for item in findings],
        }, allow_nan=False, indent=2)
    except shared["SnapshotError"] as exc:
        return fail(exc.code, str(exc))
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError, RecursionError):
        return fail("DATA_INVALID", "Check the approved index and package records. Request a valid snapshot.")

    (job.raw / "enrichment-candidates.json").write_text(raw + "\n", encoding="utf-8")
    job.log.write_text(f"{len(packages)} packages, {len(findings)} name candidates. Versions unevaluated.\n",
                       encoding="utf-8")
    return job.finish(0, target, result=result, **fields)
