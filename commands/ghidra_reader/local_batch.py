"""Local binary batch analysis and allowlisted post-script execution for Ghidra."""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path

from jsonschema import Draft7Validator

from . import batch, profile, runtime


PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SCRIPT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.(?:java|py)$")
SCHEMAS_DIR = profile.ROOT / "schemas"
EMIT_JOB_REPORT = profile.ROOT / "common/emit-job-report.py"
EMIT_MANIFEST = profile.ROOT / "common/emit-artifact-manifest.py"
ANALYZE_HEADLESS = "/opt/ghidra/support/analyzeHeadless"


def _add_common_args(parser) -> None:
    parser.add_argument("file", type=Path, help="local binary file to analyze")
    parser.add_argument("--output", type=Path, required=True, help="output directory for reports and logs")
    parser.add_argument("--max-file-mib", type=int, default=128, help="maximum binary size in MiB (1-1024)")
    parser.add_argument("--timeout-seconds", type=int, default=300, help="per-file analysis timeout (10-7200)")
    parser.add_argument("--max-cpu", type=int, default=2, help="Ghidra max CPU count (1-16)")
    parser.add_argument("--no-analysis", action="store_true", help="skip automatic analysis")
    parser.add_argument("--project-dir", type=Path, default=None, help="existing local directory for persistent project")
    parser.add_argument("--project-name", default="spt-local", help="Ghidra project name")
    parser.add_argument("--scratch-dir", type=Path, default=Path("/tmp"), help="local scratch directory")
    parser.add_argument("--job-id", default=None, help="optional job identifier for job-report.json")


def arguments(commands) -> None:
    analyze = commands.add_parser("analyze", help="analyze one local binary and emit SPT artifacts")
    _add_common_args(analyze)

    script = commands.add_parser("run-script", help="analyze one local binary and run an allowlisted post-script")
    _add_common_args(script)
    script.add_argument("--script-dir", type=Path, required=True, help="local directory containing the post-script")
    script.add_argument("--post-script", required=True, help="leaf .java or .py script filename inside --script-dir")
    script.add_argument("--script-arg", action="append", default=[], help="argument passed to the post-script")


def _read_binary(path: Path, max_file_mib: int) -> bytes:
    limit = max_file_mib * 1024 * 1024
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise batch.BatchError("expected a regular file")
            data = source.read(limit + 1)
    except batch.BatchError:
        raise
    except (OSError, ValueError):
        raise batch.BatchError("expected a readable regular file") from None
    if not data or len(data) > limit:
        raise batch.BatchError(f"expected a nonempty program of at most {max_file_mib} MiB")
    return data


def _require_dir(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_dir():
        raise batch.BatchError(f"{label} must be an existing non-symlink directory")
    return path.resolve()


def _validate_script(script_dir: Path, post_script: str) -> tuple[Path, str]:
    root = _require_dir(script_dir, "script directory")
    if not SCRIPT_NAME_RE.fullmatch(post_script) or post_script in (".", ".."):
        raise batch.BatchError("post-script must be a leaf .java or .py filename")
    candidate = root / post_script
    if candidate.is_symlink() or not candidate.is_file():
        raise batch.BatchError("post-script must be a regular non-symlink file inside script directory")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        raise batch.BatchError("post-script escapes script directory") from None
    sha256 = hashlib.sha256(resolved.read_bytes()).hexdigest()
    return root, sha256


def _child_env(scratch_root: Path) -> dict[str, str]:
    # Strict allowlist: never forward GHIDRA_SERVER_* or unrelated credentials.
    return {
        "GHIDRA_HOME": str(runtime.GHIDRA),
        "JAVA_HOME": str(runtime.JDK),
        "PATH": "/opt/jdk/bin:/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": str(scratch_root),
        "TMPDIR": str(scratch_root),
        "JAVA_TOOL_OPTIONS": f"-Duser.home={scratch_root} -Djava.io.tmpdir={scratch_root}",
    }


def _profile_identity() -> tuple[str | None, str | None]:
    profile_sha = None
    build_sha = None
    try:
        profile_sha = profile.profile_id(profile.load(profile.DEFAULT))
    except Exception:
        pass
    try:
        build_sha = runtime.build_id()
    except Exception:
        pass
    return profile_sha, build_sha


def _validate_tool_result(payload: dict) -> None:
    schema_path = SCHEMAS_DIR / "tool-result.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft7Validator(schema).validate(payload)


def _write_outputs(
    output_dir: Path,
    *,
    export_mode: str,
    project_state: str,
    project_name: str,
    program: dict,
    post_script: str | None,
    script_sha256: str | None,
    timeout_seconds: int,
    max_cpu: int,
    job_id: str,
) -> dict[str, str]:
    norm_dir = output_dir / "normalized"
    report_dir = output_dir / "reports"
    norm_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)

    profile_sha, build_sha = _profile_identity()

    export_record = {
        "schema_version": "1.0.0",
        "export_mode": export_mode,
        "target_mode": "local_binary",
        "project_state": project_state,
        "program": program,
        "project_name": project_name,
        "post_script": post_script,
        "script_sha256": script_sha256,
        "timeout_seconds": timeout_seconds,
        "max_cpu": max_cpu,
        "profile_sha256": profile_sha,
        "build_sha256": build_sha,
    }
    export_path = norm_dir / "ghidra-export.json"
    export_path.write_text(json.dumps(export_record, indent=2) + "\n", encoding="utf-8")

    summary_lines = [
        "# Ghidra Local Batch Summary",
        "",
        f"- Export mode: {export_mode}",
        "- Target mode: local_binary",
        f"- Project state: {project_state}",
        f"- Program: {program['name']}",
        f"- SHA-256: {program['sha256']}",
        f"- Processor: {program['processor']}",
        f"- Functions: {program['function_count']}",
        f"- Analysis: {program['analysis']}",
        f"- Post-script: {post_script or 'none'}",
    ]
    if script_sha256:
        summary_lines.append(f"- Script SHA-256: {script_sha256}")
    summary_path = report_dir / "ghidra-export-summary.md"
    summary_path.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")

    tool_result = {
        "schema_version": "1.0.0",
        "tool": "ghidra-reader",
        "target": program["name"],
        "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "findings": [],
    }
    _validate_tool_result(tool_result)
    tool_result_path = output_dir / "tool-result.json"
    tool_result_path.write_text(json.dumps(tool_result, indent=2) + "\n", encoding="utf-8")

    job_report_path = output_dir / "job-report.json"
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(EMIT_JOB_REPORT),
            "--schema",
            str(SCHEMAS_DIR / "job-report.schema.json"),
            "--output",
            str(job_report_path),
            "--job-id",
            job_id,
            "--tool",
            "ghidra-reader",
            "--status",
            "success",
            "--results-file",
            str(tool_result_path),
            "--extra-string",
            f"export_mode={export_mode}",
            "--extra-string",
            "target_mode=local_binary",
            "--extra-string",
            f"project_state={project_state}",
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )

    manifest_path = output_dir / "artifact-manifest.json"
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(EMIT_MANIFEST),
            "--artifacts-dir",
            str(output_dir),
            "--output",
            str(manifest_path),
            "--job-id",
            job_id,
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )

    return {
        "log": "raw/analyzeHeadless.log",
        "export": "normalized/ghidra-export.json",
        "summary": "reports/ghidra-export-summary.md",
        "tool_result": "tool-result.json",
        "job_report": "job-report.json",
        "artifact_manifest": "artifact-manifest.json",
    }


def _run_headless(
    *,
    file: Path,
    output_dir: Path,
    max_file_mib: int,
    timeout_seconds: int,
    max_cpu: int,
    no_analysis: bool,
    project_dir: Path | None,
    project_name: str,
    scratch_dir: Path,
    job_id: str | None,
    script_dir: Path | None = None,
    post_script: str | None = None,
    script_args: list[str] | None = None,
) -> dict:
    if not (1 <= max_file_mib <= 1024):
        raise batch.BatchError("--max-file-mib must be between 1 and 1024")
    if not (10 <= timeout_seconds <= 7200):
        raise batch.BatchError("--timeout-seconds must be between 10 and 7200")
    if not (1 <= max_cpu <= 16):
        raise batch.BatchError("--max-cpu must be between 1 and 16")
    if not PROJECT_NAME_RE.fullmatch(project_name):
        raise batch.BatchError("invalid --project-name")
    if output_dir.is_symlink():
        raise batch.BatchError("--output must not be a symlink")

    scratch_base = _require_dir(scratch_dir, "scratch directory")
    persistent_project = project_dir is not None
    resolved_project_dir = _require_dir(project_dir, "project directory") if project_dir is not None else None

    is_run_script = post_script is not None
    resolved_script_dir: Path | None = None
    script_sha256: str | None = None
    if is_run_script:
        if script_dir is None:
            raise batch.BatchError("--script-dir is required for run-script")
        resolved_script_dir, script_sha256 = _validate_script(script_dir, post_script)

    data = _read_binary(file, max_file_mib)
    expected_sha256 = hashlib.sha256(data).hexdigest()
    export_mode = "run-script" if is_run_script else "analyze"
    project_state = "persistent_local_project" if persistent_project else "fresh_headless_analysis"
    effective_job_id = job_id or f"ghidra-{export_mode}-{int(time.time())}"

    raw_dir = output_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    log_path = raw_dir / "analyzeHeadless.log"

    with tempfile.TemporaryDirectory(prefix="spt-local-batch-", dir=scratch_base) as scratch:
        root = Path(scratch)
        os.chmod(root, 0o700)
        target_dir = root / "input"
        target_dir.mkdir()
        target = target_dir / file.name
        target.write_bytes(data)

        scripts_dir = root / "scripts"
        scripts_dir.mkdir()
        (scripts_dir / batch.SCRIPT.name).write_bytes(batch.SCRIPT.read_bytes())

        active_project_dir = resolved_project_dir if persistent_project else (root / "project")
        if not persistent_project:
            active_project_dir.mkdir()

        report_file = root / "import.txt"
        script_paths = str(scripts_dir)
        if resolved_script_dir is not None:
            script_paths = f"{scripts_dir}{os.pathsep}{resolved_script_dir}"

        command = [
            ANALYZE_HEADLESS,
            str(active_project_dir),
            project_name,
            "-import",
            str(target),
        ]
        if no_analysis:
            command.append("-noanalysis")
        command.extend([
            "-analysisTimeoutPerFile",
            str(timeout_seconds),
            "-max-cpu",
            str(max_cpu),
        ])
        if not persistent_project:
            command.append("-deleteProject")
        command.extend([
            "-scriptPath",
            script_paths,
            "-postScript",
            batch.SCRIPT.name,
            str(report_file),
        ])
        if is_run_script:
            command.extend(["-postScript", post_script, *(script_args or [])])

        env = _child_env(root)
        with log_path.open("wb") as log_handle:
            with subprocess.Popen(
                command,
                cwd=root,
                env=env,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
            ) as child:
                try:
                    status = child.wait(timeout=timeout_seconds + 30)
                except subprocess.TimeoutExpired:
                    with suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)
                    raise batch.BatchError("Ghidra analysis timed out") from None

        if status != 0:
            raise batch.BatchError("Ghidra analysis failed")

        program = batch._metadata(report_file, file.name, expected_sha256)
        program["analysis"] = "disabled" if no_analysis else "enabled"

    output_files = _write_outputs(
        output_dir,
        export_mode=export_mode,
        project_state=project_state,
        project_name=project_name,
        program=program,
        post_script=post_script,
        script_sha256=script_sha256,
        timeout_seconds=timeout_seconds,
        max_cpu=max_cpu,
        job_id=effective_job_id,
    )
    return {
        "program": program,
        "export_mode": export_mode,
        "project_state": project_state,
        "post_script": post_script,
        "script_sha256": script_sha256,
        "output_files": output_files,
    }


def execute(args) -> dict:
    try:
        if args.task == "analyze":
            return _run_headless(
                file=args.file,
                output_dir=args.output,
                max_file_mib=args.max_file_mib,
                timeout_seconds=args.timeout_seconds,
                max_cpu=args.max_cpu,
                no_analysis=args.no_analysis,
                project_dir=args.project_dir,
                project_name=args.project_name,
                scratch_dir=args.scratch_dir,
                job_id=args.job_id,
            )
        if args.task == "run-script":
            return _run_headless(
                file=args.file,
                output_dir=args.output,
                max_file_mib=args.max_file_mib,
                timeout_seconds=args.timeout_seconds,
                max_cpu=args.max_cpu,
                no_analysis=args.no_analysis,
                project_dir=args.project_dir,
                project_name=args.project_name,
                scratch_dir=args.scratch_dir,
                job_id=args.job_id,
                script_dir=args.script_dir,
                post_script=args.post_script,
                script_args=list(args.script_arg),
            )
    except batch.BatchError:
        raise
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        raise batch.BatchError(f"local batch failed: {exc}") from None
    raise batch.BatchError("unknown local batch task")
