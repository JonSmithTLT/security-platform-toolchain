"""Source analysis, gcov coverage collection, and fixture packaging for Rocky 8 Native."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


DEFAULT_CLANG_TIDY_CHECKS = "-*,clang-analyzer-*,cert-*,bugprone-*"
TEMPLATES_DIR = Path("/opt/spt/harness-templates")
TEMPLATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HARNESS_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
SOURCE_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx"})
MAX_HARNESS_SOURCE_BYTES = 1024 * 1024

CPPCHECK_SEVERITY_MAP = {
    "error": "high",
    "warning": "medium",
    "style": "info",
    "performance": "low",
    "portability": "low",
    "information": "info",
}

TEMPLATE_ENGINE_MAP = {
    "unit-derived": "unit",
    "libfuzzer-c": "libfuzzer",
    "afl-c": "afl",
    "honggfuzz-c": "honggfuzz",
    "boofuzz-protocol": "boofuzz",
}


class CoverageMissingError(ValueError):
    """Raised when no .gcda coverage measurements were generated."""


class AnalysisIncompleteError(ValueError):
    """Raised when required build inputs (compile_commands.json) are missing."""


def _is_under_build_dir(rel_parts: tuple[str, ...]) -> bool:
    return "build" in rel_parts


def _collect_source_files(source_root: Path, limit: int = 200) -> list[Path]:
    files: list[Path] = []
    for path in sorted(source_root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(source_root)
        if _is_under_build_dir(rel.parts) or ".git" in rel.parts:
            continue
        if path.suffix.lower() in SOURCE_SUFFIXES:
            files.append(path)
            if len(files) >= limit:
                break
    return files


def parse_cppcheck_xml(xml_path: Path, source_root: Path | None = None) -> list[dict]:
    if not xml_path.is_file():
        return []
    tree = ET.parse(xml_path)
    root = tree.getroot()
    findings: list[dict] = []
    for idx, elem in enumerate(root.findall("./errors/error"), start=1):
        rule_id = elem.get("id", "cppcheck")
        raw_sev = elem.get("severity", "information").lower()
        severity = CPPCHECK_SEVERITY_MAP.get(raw_sev, "info")
        message = elem.get("msg", "") or elem.get("verbose", "") or rule_id
        finding: dict = {
            "id": f"cppcheck-{rule_id}-{idx}",
            "title": f"{rule_id}: {message}"[:200],
            "severity": severity,
            "rule_id": rule_id,
            "message": message,
        }
        loc = elem.find("location")
        if loc is not None and loc.get("file"):
            file_str = loc.get("file", "")
            if source_root is not None:
                try:
                    file_str = Path(file_str).resolve().relative_to(source_root.resolve()).as_posix()
                except ValueError:
                    pass
            location: dict = {"file": file_str}
            line_attr = loc.get("line")
            if line_attr and line_attr.isdigit() and int(line_attr) >= 1:
                location["line_start"] = int(line_attr)
            col_attr = loc.get("column")
            if col_attr and col_attr.isdigit() and int(col_attr) >= 0:
                location["col_start"] = int(col_attr)
            finding["location"] = location
        findings.append(finding)
    return findings


def _find_compile_commands(source_root: Path, compile_db_dir: Path | None) -> Path | None:
    candidates: list[Path] = []
    if compile_db_dir is not None:
        candidates.append(compile_db_dir / "compile_commands.json")
    candidates.append(source_root / "compile_commands.json")
    for candidate in candidates:
        if candidate.is_file() and not candidate.is_symlink():
            return candidate.parent
    for found in sorted(source_root.rglob("compile_commands.json")):
        if found.is_file() and not found.is_symlink():
            return found.parent
    return None


def _count_clang_tidy_diagnostics(text: str) -> int:
    pattern = re.compile(r":\d+:\d+:\s+(?:warning|error):")
    return sum(1 for line in text.splitlines() if pattern.search(line))


def run_source_analysis(
    source_root: Path,
    compile_db_dir: Path | None,
    raw_dir: Path,
    log,
    *,
    require_compile_commands: bool = True,
    checks: str = DEFAULT_CLANG_TIDY_CHECKS,
) -> tuple[dict, list[dict]]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    cppcheck_xml = raw_dir / "cppcheck.xml"
    clang_tidy_txt = raw_dir / "clang-tidy.txt"

    cppcheck_cmd = [
        "cppcheck",
        "--enable=warning,style,performance,portability",
        "--xml",
        "--xml-version=2",
        "--suppress=missingIncludeSystem",
        "-ibuild",
        f"--output-file={cppcheck_xml}",
        str(source_root),
    ]
    print("--- cppcheck ---", file=log, flush=True)
    cpp_proc = subprocess.run(
        cppcheck_cmd,
        cwd=source_root,
        stdout=log,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    findings = parse_cppcheck_xml(cppcheck_xml, source_root)

    db_dir = _find_compile_commands(source_root, compile_db_dir)
    clang_tidy_status = "skipped_missing_compile_commands"
    clang_tidy_exit: int | None = None
    clang_tidy_count = 0
    completeness = "complete"

    if db_dir is None:
        completeness = "incomplete" if require_compile_commands else "partial"
        print(
            f"compile_commands.json missing; clang-tidy skipped (completeness={completeness})",
            file=log,
            flush=True,
        )
    else:
        sources = _collect_source_files(source_root, limit=200)
        if not sources:
            clang_tidy_status = "skipped_no_sources"
            completeness = "partial"
        else:
            print(f"--- clang-tidy ({len(sources)} files) ---", file=log, flush=True)
            tidy_proc = subprocess.run(
                [
                    "clang-tidy",
                    "-p",
                    str(db_dir),
                    f"-checks={checks}",
                    *[str(p) for p in sources],
                ],
                cwd=source_root,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                stdin=subprocess.DEVNULL,
                check=False,
            )
            clang_tidy_txt.write_text(tidy_proc.stdout or "", encoding="utf-8")
            clang_tidy_status = "ran"
            clang_tidy_exit = tidy_proc.returncode
            clang_tidy_count = _count_clang_tidy_diagnostics(tidy_proc.stdout or "")
            if tidy_proc.stdout:
                log.write(tidy_proc.stdout)

    summary = {
        "schema_version": "1.0.0",
        "completeness": completeness,
        "cppcheck": "ran" if cpp_proc.returncode == 0 else f"exit_{cpp_proc.returncode}",
        "cppcheck_exit_code": cpp_proc.returncode,
        "cppcheck_findings": len(findings),
        "compile_commands": "present" if db_dir is not None else "missing",
        "clang_tidy": clang_tidy_status,
        "clang_tidy_exit_code": clang_tidy_exit,
        "clang_tidy_diagnostics": clang_tidy_count,
    }
    (raw_dir / "analysis-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if db_dir is None and require_compile_commands:
        raise AnalysisIncompleteError(
            "compile_commands.json not found; pass --allow-missing-compile-commands for cppcheck-only analysis"
        )
    return summary, findings


def parse_gcov_text(text: str) -> tuple[str | None, dict[int, int]]:
    """Parse GCC .gcov text into (source_path, {lineno: hit_count})."""
    source_path: str | None = None
    lines: dict[int, int] = {}
    for raw_line in text.splitlines():
        parts = raw_line.split(":", 2)
        if len(parts) < 3:
            continue
        count_raw, lineno_raw, content = parts[0].strip(), parts[1].strip(), parts[2]
        if lineno_raw == "0":
            if content.startswith("Source:"):
                source_path = content.removeprefix("Source:").strip()
            continue
        if not lineno_raw.isdigit():
            continue
        lineno = int(lineno_raw)
        if lineno < 1:
            continue
        if count_raw in ("-", ""):
            continue
        if count_raw.startswith("#") or count_raw.startswith("="):
            lines[lineno] = 0
            continue
        cleaned = count_raw.rstrip("*")
        if cleaned.isdigit():
            lines[lineno] = int(cleaned)
    return source_path, lines


def _normalize_coverage_path(source_str: str, source_root: Path) -> str | None:
    if not source_str or source_str.startswith("/usr/"):
        return None
    resolved_root = source_root.resolve()
    candidate = Path(source_str)
    if not candidate.is_absolute():
        candidate = (resolved_root / candidate).resolve()
    else:
        candidate = candidate.resolve()
    try:
        return candidate.relative_to(resolved_root).as_posix()
    except ValueError:
        return None


def _write_lcov(path: Path, aggregated: dict[str, dict[int, int]]) -> None:
    out_lines: list[str] = []
    for rel_path in sorted(aggregated):
        line_map = aggregated[rel_path]
        hits = sum(1 for count in line_map.values() if count > 0)
        total = len(line_map)
        out_lines.append("TN:")
        out_lines.append(f"SF:{rel_path}")
        for lineno in sorted(line_map):
            out_lines.append(f"DA:{lineno},{line_map[lineno]}")
        out_lines.append(f"LF:{total}")
        out_lines.append(f"LH:{hits}")
        out_lines.append("end_of_record")
    path.write_text("\n".join(out_lines) + ("\n" if out_lines else ""), encoding="utf-8")


def collect_gcov_coverage(search_root: Path, source_root: Path, raw_dir: Path, log) -> dict:
    raw_dir.mkdir(parents=True, exist_ok=True)
    gcda_files = sorted(
        p for p in search_root.rglob("*.gcda")
        if p.is_file() and not p.is_symlink()
    )
    if not gcda_files:
        raise CoverageMissingError("no .gcda coverage measurements found; enable --coverage instrumentation")

    print(f"--- gcov ({len(gcda_files)} .gcda files) ---", file=log, flush=True)
    aggregated: dict[str, dict[int, int]] = {}
    with tempfile.TemporaryDirectory(prefix="spt-gcov-") as gcov_tmp:
        tmp_path = Path(gcov_tmp)
        for gcda in gcda_files:
            proc = subprocess.run(
                ["gcov", "--preserve-paths", str(gcda)],
                cwd=tmp_path,
                stdout=log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                check=False,
            )
            if proc.returncode != 0:
                print(f"gcov exited {proc.returncode} for {gcda.name}", file=log, flush=True)
        for gcov_file in sorted(tmp_path.glob("*.gcov")):
            source_str, line_map = parse_gcov_text(gcov_file.read_text(encoding="utf-8", errors="replace"))
            if not source_str or not line_map:
                continue
            rel_path = _normalize_coverage_path(source_str, source_root)
            if rel_path is None:
                continue
            bucket = aggregated.setdefault(rel_path, {})
            for lineno, count in line_map.items():
                bucket[lineno] = max(bucket.get(lineno, 0), count)

    file_records: list[dict] = []
    total_hit = 0
    total_missed = 0
    for rel_path in sorted(aggregated):
        line_map = aggregated[rel_path]
        hit_lines = sorted(ln for ln, count in line_map.items() if count > 0)
        missed_lines = sorted(ln for ln, count in line_map.items() if count == 0)
        hit = len(hit_lines)
        missed = len(missed_lines)
        total = hit + missed
        total_hit += hit
        total_missed += missed
        file_records.append({
            "path": rel_path,
            "lines_hit": hit,
            "lines_missed": missed,
            "lines_total": total,
            "line_rate": round(hit / total, 4) if total else 0.0,
            "hit_lines": hit_lines,
            "missed_lines": missed_lines,
        })

    grand_total = total_hit + total_missed
    coverage_doc = {
        "schema_version": "1.0.0",
        "gcda_count": len(gcda_files),
        "summary": {
            "lines_hit": total_hit,
            "lines_missed": total_missed,
            "lines_total": grand_total,
            "line_rate": round(total_hit / grand_total, 4) if grand_total else 0.0,
        },
        "files": file_records,
    }
    (raw_dir / "coverage.json").write_text(json.dumps(coverage_doc, indent=2) + "\n", encoding="utf-8")
    _write_lcov(raw_dir / "coverage.info", aggregated)

    return {
        "gcda_count": len(gcda_files),
        "lines_hit": total_hit,
        "lines_missed": total_missed,
        "lines_total": grand_total,
        "line_rate": coverage_doc["summary"]["line_rate"],
        "files": len(file_records),
    }


def _read_regular_file(path: Path, max_bytes: int, label: str) -> bytes:
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError(f"{label} must be a regular non-symlink file")
            data = handle.read(max_bytes + 1)
    except ValueError:
        raise
    except (OSError, ValueError):
        raise ValueError(f"{label} is not a readable regular file") from None
    if not data or len(data) > max_bytes:
        raise ValueError(f"{label} must be nonempty and at most {max_bytes} bytes")
    return data


def _add_deterministic_tree(tar: tarfile.TarFile, base_dir: Path, arc_prefix: str) -> None:
    for path in sorted(base_dir.rglob("*")):
        if path.is_symlink():
            continue
        rel = path.relative_to(base_dir).as_posix()
        info = tar.gettarinfo(str(path), arcname=f"{arc_prefix}/{rel}")
        info.mtime = 0
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        if path.is_file():
            with path.open("rb") as handle:
                tar.addfile(info, handle)
        elif path.is_dir():
            tar.addfile(info)


def package_fixture(
    template: str,
    harness_name: str,
    raw_dir: Path,
    normalized_dir: Path,
    log,
    *,
    from_workspace: bool = False,
    workspace: Path = Path("/workspace"),
    smoke: bool = False,
    templates_dir: Path = TEMPLATES_DIR,
) -> dict:
    if not TEMPLATE_NAME_RE.fullmatch(template) or template in (".", ".."):
        raise ValueError("invalid --template name")
    if not HARNESS_NAME_RE.fullmatch(harness_name) or harness_name in (".", ".."):
        raise ValueError("invalid --name harness identifier")
    if templates_dir.is_symlink() or not templates_dir.is_dir():
        raise ValueError("templates directory unavailable")
    src_template = templates_dir / template
    if src_template.is_symlink() or not src_template.is_dir():
        raise ValueError(f"harness template not found: {template}")
    build_script = src_template / "build.sh"
    if build_script.is_symlink() or not build_script.is_file():
        raise ValueError(f"harness template has no build.sh: {template}")

    raw_dir.mkdir(parents=True, exist_ok=True)
    normalized_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="spt-fixture-") as scratch:
        root = Path(scratch)
        os.chmod(root, 0o700)
        generated = root / "generated"
        build_dir = root / "build"
        shutil.copytree(src_template, generated, symlinks=False)
        for script_file in generated.glob("*.sh"):
            if script_file.is_file():
                script_file.chmod(0o755)
        build_dir.mkdir(mode=0o700)

        if from_workspace:
            ws_source = _read_regular_file(workspace / "harness.c", MAX_HARNESS_SOURCE_BYTES, "workspace harness.c")
            (generated / "harness.c").write_bytes(ws_source)

        env = {
            "HOME": str(root),
            "TMPDIR": str(root),
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HARNESS_NAME": harness_name,
            "HARNESS_WORK_DIR": str(generated),
            "HARNESS_BUILD_DIR": str(build_dir),
        }
        print(f"--- build fixture ({template} -> {harness_name}) ---", file=log, flush=True)
        build_proc = subprocess.run(
            ["bash", str(generated / "build.sh")],
            cwd=generated,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
        if build_proc.returncode != 0:
            raise ValueError(f"fixture build failed with exit code {build_proc.returncode}")

        binary = build_dir / harness_name
        if binary.is_symlink() or not binary.is_file():
            raise ValueError("fixture build did not produce the expected binary")
        binary_sha = hashlib.sha256(binary.read_bytes()).hexdigest()

        file_info = subprocess.run(
            ["file", str(binary)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
        (build_dir / "file.txt").write_text(file_info.stdout or "", encoding="utf-8")

        status = "built"
        if smoke:
            print(f"--- smoke fixture ({harness_name}) ---", file=log, flush=True)
            smoke_proc = subprocess.run(
                [str(binary)],
                cwd=root,
                env={"HOME": str(root), "TMPDIR": str(root), "PATH": "/usr/bin:/bin"},
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=30,
                check=False,
            )
            (build_dir / "smoke.log").write_text(smoke_proc.stdout or "", encoding="utf-8")
            if smoke_proc.returncode != 0:
                raise ValueError(f"fixture smoke failed with exit code {smoke_proc.returncode}")
            status = "smoked"

        engine = TEMPLATE_ENGINE_MAP.get(template, "unknown")
        manifest = {
            "schema_version": "1.0.0",
            "tool": "native-ci",
            "harness": harness_name,
            "engine": engine,
            "template": template,
            "source_dir": "generated",
            "build_dir": "build",
            "binary": f"build/{harness_name}",
            "binary_sha256": binary_sha,
            "status": status,
            "artifacts": [
                "harness-manifest.json",
                "raw/harness-package.tar.gz",
                f"build/{harness_name}",
            ],
        }
        manifest_path = normalized_dir / "harness-manifest.json"
        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        manifest_path.write_bytes(manifest_bytes)
        (root / "harness-manifest.json").write_bytes(manifest_bytes)

        package_path = raw_dir / "harness-package.tar.gz"
        with tarfile.open(package_path, "w:gz") as tar:
            _add_deterministic_tree(tar, generated, "generated")
            _add_deterministic_tree(tar, build_dir, "build")
            info = tar.gettarinfo(str(root / "harness-manifest.json"), arcname="harness-manifest.json")
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            with (root / "harness-manifest.json").open("rb") as handle:
                tar.addfile(info, handle)

    return {
        "harness": harness_name,
        "engine": engine,
        "template": template,
        "status": status,
        "binary_sha256": binary_sha,
        "package": "raw/harness-package.tar.gz",
        "manifest": "normalized/harness-manifest.json",
    }
