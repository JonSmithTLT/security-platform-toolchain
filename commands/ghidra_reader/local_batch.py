"""Local binary batch analysis and allowlisted post-script execution for Ghidra."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace

from jsonschema import Draft7Validator, FormatChecker

from commands import spt_settings

from . import batch, cores, job_answers, local_mcp, profile, runtime


PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# Makes functions of code that Ghidra leaves outside every function, such as main() of a stripped program.
FIND_SCRIPT = Path(__file__).with_name("SptFindFunctions.java")
# Gives functions the code of the switches that the analysis did not follow. The script before can have found such ones.
REPAIR_SCRIPT = Path(__file__).with_name("SptRepairSwitches.java")
# Classes that the scripts for the switches and the export use. Ghidra compiles all files of the folder of a script.
HELPERS = tuple(Path(__file__).with_name(f"{name}.java") for name in ("SptSwitchProof", "SptSwitchDecompiler"))
SCRIPT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.(?:java|py)$")
SCHEMAS_DIR = profile.ROOT / "schemas"
EMIT_JOB_REPORT = profile.ROOT / "common/emit-job-report.py"
EMIT_MANIFEST = profile.ROOT / "common/emit-artifact-manifest.py"
UNLISTED: list[str] = []  # What the list of files lacks, in words for a person. It is said when the result is out.
ANALYZE_HEADLESS = "/opt/ghidra/support/analyzeHeadless"
CHUNK_SIZE = 1024 * 1024
# 14 days. Ghidra counts in milliseconds and cannot count further than 24 days.
MAX_SECONDS = 14 * 24 * 3600
MAX_FILE_MIB = 1 << 20
MIN_HEAP_MB, MAX_HEAP_MB = 512, 131072
# Java memory: half of what this container can use, because a large program needs far more than Ghidra's own 2 GiB.
# The decompiler runs outside Java and needs some of the rest. Past 31 GiB Java's pointers double in size.
LOW_HEAP_MB, HIGH_HEAP_MB = 2048, 31 * 1024
# How often analyze and run-script say what they do. On a terminal it is more often.
HEARTBEAT = SimpleNamespace(heartbeat_seconds=30)
# For import, scripts and saving. A large program that was cut at its limit is still saved.
GRACE_SECONDS = 3600


def _add_common_args(parser) -> None:
    parser.add_argument("file", type=Path, help="the program")
    parser.add_argument("--output", type=Path, required=True, help="the folder for the report and the logs")
    parser.add_argument("--max-file-mib", type=int, default=0, help="maximum binary size in MiB, or 0 for no limit (default 0)")
    parser.add_argument("--timeout", "--timeout-seconds", dest="timeout_seconds", metavar="TIME",
                        type=spt_settings.seconds, default=0,
                        help="time limit for the analysis, such as 90m or 12h, 10s to 14d, or 0 for no limit (default 0)")
    parser.add_argument("--heap-mb", type=int, default=None,
                        help=f"JVM max heap in MiB, {MIN_HEAP_MB}-{MAX_HEAP_MB} (default half of the container's memory, "
                             f"{LOW_HEAP_MB}-{HIGH_HEAP_MB})")
    cores.add_option(parser)
    parser.add_argument("--no-analysis", action="store_true", help="skip automatic analysis")
    parser.add_argument("--project-dir", type=Path, default=None, help="keep the Ghidra project in this folder, which exists (default: it is thrown away)")
    parser.add_argument("--project-name", default="spt-local", help="its name")
    parser.add_argument("--scratch-dir", type=Path, default=Path("/tmp"), help="folder for Ghidra's temporary files")
    parser.add_argument("--job-id", default=None, help="a name for the job in job-report.json (default: a new one)")


def arguments(commands) -> None:
    analyze = commands.add_parser("analyze", help="analyze a program, and say what was found")
    _add_common_args(analyze)

    script = commands.add_parser("run-script", help="analyze a program, and run a script of yours on it")
    _add_common_args(script)
    script.add_argument("--script-dir", type=Path, required=True, help="the folder with the script")
    script.add_argument("--post-script", required=True, help="its name there, ending with .java or .py")
    script.add_argument("--script-arg", action="append", default=[], help="an argument for the script. Repeat it for more")


def _stage_binary(source_path: Path, target_path: Path, max_file_mib: int) -> str:
    limit = max_file_mib * 1024 * 1024
    digest = hashlib.sha256()
    total = 0
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(source_path, flags), "rb") as source, target_path.open("wb") as target:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise batch.BatchError("expected a regular file")
            while True:
                chunk = source.read(CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if limit and total > limit:
                    raise batch.BatchError(f"expected a nonempty program of at most {max_file_mib} MiB (--max-file-mib)")
                digest.update(chunk)
                target.write(chunk)
    except batch.BatchError:
        with suppress(OSError):
            target_path.unlink(missing_ok=True)
        raise
    except (OSError, ValueError):
        with suppress(OSError):
            target_path.unlink(missing_ok=True)
        raise batch.BatchError("expected a readable regular file") from None
    if total == 0:
        with suppress(OSError):
            target_path.unlink(missing_ok=True)
        raise batch.BatchError("expected a nonempty program")
    return digest.hexdigest()


def _require_dir(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_dir():
        raise batch.BatchError(f"{label} must be an existing non-symlink directory")
    return path.resolve()


def _read_and_hash_script(script_dir: Path, post_script: str) -> tuple[bytes, str]:
    root = _require_dir(script_dir, "script directory")
    if os.pathsep in str(root):
        raise batch.BatchError("script directory path must not contain path separator")
    if not SCRIPT_NAME_RE.fullmatch(post_script) or post_script in (".", ".."):
        raise batch.BatchError("post-script must be a leaf .java or .py filename")
    if post_script in (batch.SCRIPT.name, FIND_SCRIPT.name, REPAIR_SCRIPT.name, *(file.name for file in HELPERS), "SptVerboseExport.java"):
        raise batch.BatchError("post-script name conflicts with internal metadata script")
    candidate = root / post_script
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(candidate, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise batch.BatchError("post-script must be a regular non-symlink file inside script directory")
            data = handle.read(4 * 1024 * 1024 + 1)
    except batch.BatchError:
        raise
    except (OSError, ValueError):
        raise batch.BatchError("post-script must be a regular non-symlink file inside script directory") from None
    if len(data) > 4 * 1024 * 1024:
        raise batch.BatchError("post-script exceeds 4 MiB limit")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        raise batch.BatchError("post-script escapes script directory") from None
    return data, hashlib.sha256(data).hexdigest()


def _validate_script_args(script_args: list[str]) -> list[str]:
    for item in script_args:
        if item.startswith("-"):
            raise batch.BatchError("script arguments must not start with '-'")
    return script_args


RESULTS = ("job-report.json", "tool-result.json", "artifact-manifest.json", "normalized/ghidra-export.json",
           "reports/ghidra-export-summary.md")
SCRIPT_ERROR = b"ERROR REPORT SCRIPT ERROR:"
CONFLICT = b"Found conflicting program file in project: "
KEPT_PROJECT = "kept-project"  # in the output folder: the analysis of a job whose script failed


MEMORY_LIMITS = (Path("/sys/fs/cgroup/memory.max"), Path("/sys/fs/cgroup/memory/memory.limit_in_bytes"))
MEMINFO = Path("/proc/meminfo")


def memory_mb() -> int:
    """The memory that this container can use, or 0 if nobody knows."""
    sizes = []
    for path in MEMORY_LIMITS:
        # "max", or a number past the machine's memory, means that the container has no limit.
        with suppress(OSError, ValueError):
            sizes.append(int(path.read_text(encoding="ascii")) >> 20)
    with suppress(OSError, ValueError, IndexError):
        sizes.append(int(MEMINFO.read_text(encoding="ascii").split("MemTotal:", 1)[1].split()[0]) >> 10)
    return min(sizes, default=0)


def default_heap_mb() -> int:
    """Return the Java memory that Ghidra gets unless --heap-mb says otherwise."""
    return max(LOW_HEAP_MB, min(HIGH_HEAP_MB, memory_mb() // 2))


def _child_env(scratch_root: Path) -> dict[str, str]:
    # Strict allowlist: never forward GHIDRA_SERVER_* or unrelated credentials.
    return {
        "GHIDRA_HOME": str(runtime.GHIDRA),
        "JAVA_HOME": str(runtime.JDK),
        "PATH": "/opt/jdk/bin:/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": str(scratch_root),
        "TMPDIR": str(scratch_root),
        "GHIDRA_HEADLESS_MAXMEM": f"{default_heap_mb()}M",
        "JAVA_TOOL_OPTIONS": shlex.join([f"-Duser.home={scratch_root}", f"-Djava.io.tmpdir={scratch_root}"]),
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
    Draft7Validator(schema, format_checker=FormatChecker()).validate(payload)


def _check_not_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise batch.BatchError(f"{label} must not be a symlink")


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
    gaps: list[dict],
    began: float,
) -> dict[str, str]:
    norm_dir = output_dir / "normalized"
    report_dir = output_dir / "reports"
    _check_not_symlink(norm_dir, "normalized output directory")
    _check_not_symlink(report_dir, "reports output directory")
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
    _check_not_symlink(export_path, "export file")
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
        "- Analysis timed out: " + (
            "no" if not program["analysis_timed_out"] else
            "yes, partial analysis" if program["analysis_cut_by"] == "time" else "no, but cut for lack of memory: partial analysis"),
        f"- Post-script: {post_script or 'none'}",
    ]
    if script_sha256:
        summary_lines.append(f"- Script SHA-256: {script_sha256}")
    summary_path = report_dir / "ghidra-export-summary.md"
    _check_not_symlink(summary_path, "summary file")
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
    _check_not_symlink(tool_result_path, "tool-result file")
    tool_result_path.write_text(json.dumps(tool_result, indent=2) + "\n", encoding="utf-8")

    job_report_path = output_dir / "job-report.json"
    _check_not_symlink(job_report_path, "job-report file")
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
            "--extra",
            f"analysis_timed_out={'true' if program['analysis_timed_out'] else 'false'}",
            "--extra",
            f"duration_seconds={int(time.monotonic() - began)}",
            *(word for item in gaps for word in ("--gap", item["code"], item["message"], str(item.get("count", "")))),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )

    manifest_path = output_dir / "artifact-manifest.json"
    _check_not_symlink(manifest_path, "artifact-manifest file")
    listed = subprocess.run(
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
            # Of an earlier job that failed, and perhaps many GB.
            *(word for name in (KEPT_PROJECT, f"{KEPT_PROJECT}.partial") for word in ("--leave-out", name)),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    UNLISTED[:] = listed.stderr.decode("utf-8", "replace").splitlines()

    return {
        "log": "raw/analyzeHeadless.log",
        "export": "normalized/ghidra-export.json",
        "summary": "reports/ghidra-export-summary.md",
        "tool_result": "tool-result.json",
        "job_report": "job-report.json",
        "artifact_manifest": "artifact-manifest.json",
    }


def _keep_project(project: Path, output_dir: Path) -> bool:
    """Copy the project to the output folder. An analysis can take days, and a mistake in a script seconds."""
    kept, partial = output_dir / KEPT_PROJECT, output_dir / f"{KEPT_PROJECT}.partial"
    try:
        for old in (partial, kept):
            _check_not_symlink(old, "kept project")
        if partial.exists():
            shutil.rmtree(partial)
        shutil.copytree(project, partial, ignore=shutil.ignore_patterns("*.lock", "*.lock~"))
        if kept.exists():
            shutil.rmtree(kept)
        partial.rename(kept)
        return True
    except (OSError, shutil.Error, batch.BatchError):
        shutil.rmtree(partial, ignore_errors=True)
        return False


def _run_headless(
    *,
    file: Path,
    output_dir: Path,
    max_file_mib: int,
    timeout_seconds: int,
    heap_mb: int | None,
    asked_cores: str,
    no_analysis: bool,
    project_dir: Path | None,
    project_name: str,
    scratch_dir: Path,
    job_id: str | None,
    script_dir: Path | None = None,
    post_script: str | None = None,
    script_args: list[str] | None = None,
) -> dict:
    # It uses this module, so it can only be imported here. The progress and the watch over Ghidra are the same.
    from . import verbose_export

    local_mcp.ensure_no_server_env()
    if not (0 <= max_file_mib <= MAX_FILE_MIB):
        raise batch.BatchError(f"--max-file-mib must be between 1 and {MAX_FILE_MIB}, or 0 for no limit")
    if timeout_seconds != 0 and not (10 <= timeout_seconds <= MAX_SECONDS):
        raise batch.BatchError("--timeout must be 0 for no limit, or between 10s and 14d")
    if heap_mb is not None and not (MIN_HEAP_MB <= heap_mb <= MAX_HEAP_MB):
        raise batch.BatchError(f"--heap-mb must be between {MIN_HEAP_MB} and {MAX_HEAP_MB}")
    if not PROJECT_NAME_RE.fullmatch(project_name):
        raise batch.BatchError("invalid --project-name")
    _check_not_symlink(output_dir, "--output")
    if job_id is not None and not job_id.strip():
        raise batch.BatchError("--job-id must not be empty")

    scratch_base = _require_dir(scratch_dir, "scratch directory")
    persistent_project = project_dir is not None
    resolved_project_dir = _require_dir(project_dir, "project directory") if project_dir is not None else None

    is_run_script = post_script is not None
    script_bytes: bytes | None = None
    script_sha256: str | None = None
    safe_script_args: list[str] = []
    if is_run_script:
        if script_dir is None:
            raise batch.BatchError("--script-dir is required for run-script")
        script_bytes, script_sha256 = _read_and_hash_script(script_dir, post_script)
        safe_script_args = _validate_script_args(list(script_args or []))

    heap_mb = heap_mb or default_heap_mb()
    plan = cores.plan(asked_cores, memory_mb(), heap_mb)
    max_cpu = plan.analysis
    if verbose_export.SCREEN is not None:
        verbose_export.SCREEN.add(plan.says(export=False))
    export_mode = "run-script" if is_run_script else "analyze"
    project_state = "persistent_local_project" if persistent_project else "fresh_headless_analysis"
    effective_job_id = job_id.strip() if job_id is not None else f"ghidra-{export_mode}-{int(time.time())}"

    started = time.monotonic()

    raw_dir = output_dir / "raw"
    _check_not_symlink(raw_dir, "raw output directory")
    raw_dir.mkdir(parents=True, exist_ok=True)
    log_path = raw_dir / "analyzeHeadless.log"
    _check_not_symlink(log_path, "log file")

    with tempfile.TemporaryDirectory(prefix="spt-local-batch-", dir=scratch_base) as scratch:
        root = Path(scratch)
        os.chmod(root, 0o700)
        target_dir = root / "input"
        target_dir.mkdir()
        target = target_dir / batch.staged_name(file.name)
        expected_sha256 = _stage_binary(file, target, max_file_mib)
        # The results of an earlier job in the same output folder. If this one fails, they would look like its results.
        for name in RESULTS:
            _check_not_symlink((output_dir / name).parent, "output directory")
            with suppress(FileNotFoundError):
                (output_dir / name).unlink()

        scripts_dir = root / "scripts"
        scripts_dir.mkdir()
        if os.pathsep in str(scripts_dir):
            raise batch.BatchError("scratch directory path must not contain path separator")
        for script in (batch.SCRIPT, FIND_SCRIPT, REPAIR_SCRIPT, *HELPERS, verbose_export.SCRIPT):
            (scripts_dir / script.name).write_bytes(script.read_bytes())
        if is_run_script and script_bytes is not None and post_script is not None:
            staged_script = scripts_dir / post_script
            staged_script.write_bytes(script_bytes)
            staged_script.chmod(0o644)

        active_project_dir = resolved_project_dir if persistent_project else (root / "project")
        if not persistent_project:
            active_project_dir.mkdir()

        report_file = root / "import.txt"
        command = [
            ANALYZE_HEADLESS,
            str(active_project_dir),
            project_name,
            "-import",
            str(target),
        ]
        progress = verbose_export.SCRIPT.name
        beat = {"heartbeat_ms": verbose_export.beat_seconds(HEARTBEAT) * 1000}
        before: list[str] = []
        analysis: list[str] = []
        after: list[str] = []
        if is_run_script:
            # The user's script may ask Ghidra how its analysis went, so Ghidra's launcher runs it.
            before = ["-preScript", progress, str(verbose_export.analysis_config(root, mode="watch", analyze="false" if no_analysis else "true", **beat))]
            if timeout_seconds:
                command.extend(["-analysisTimeoutPerFile", str(timeout_seconds)])
            if no_analysis:
                command.append("-noanalysis")
        else:
            # SPT's script runs the analysis. Ghidra's launcher would not say how far it is.
            command.append("-noanalysis")
            if not no_analysis:
                analysis = ["-postScript", progress, str(verbose_export.analysis_config(
                    root, mode="analysis", limit_ms=timeout_seconds * 1000, next="script", **beat))]
                after = ["-postScript", progress, str(verbose_export.analysis_config(root, mode="changes", **beat, **({"project": active_project_dir} if persistent_project else {})))]
        command.extend(["-max-cpu", str(max_cpu)])
        # The scratch directory goes away anyway. Ghidra would delete the analysis too when the script fails.
        keep_analysis = is_run_script and not persistent_project and not no_analysis
        if not persistent_project and not keep_analysis:
            command.append("-deleteProject")
        command.extend([
            "-scriptPath",
            str(scripts_dir),
            *before,
            *analysis,
            *([] if no_analysis else ["-postScript", FIND_SCRIPT.name, "-postScript", REPAIR_SCRIPT.name,
                                      # With a user's script, another thread tells the progress.
                                      "-" if is_run_script else str(root / verbose_export.ANALYSIS_STEP),
                                      # Where the job has a limit, this must leave time to save.
                                      str(GRACE_SECONDS // 2 if timeout_seconds else 0), str(root / verbose_export.REPAIRED)]),
            "-postScript",
            batch.SCRIPT.name,
            str(report_file),
            *after,
        ])
        if is_run_script and post_script is not None:
            command.extend(["-postScript", post_script, *safe_script_args])

        # The log of an earlier job in the same output folder.
        log_path.write_bytes(b"")
        env = _child_env(root)
        env["GHIDRA_HEADLESS_MAXMEM"] = f"{heap_mb}M"
        env["GHIDRA_HEADLESS_JAVA_OPTIONS"] = cores.java_options(plan.cores)
        began = time.monotonic()
        watch = verbose_export.Watch(None, run_started=verbose_export.now_text(), started=began, parts=1,
                                     limits={"analysis": None if no_analysis else timeout_seconds})
        watch.launch(root / verbose_export.ANALYSIS_STEP)
        watch.beat("analysis")
        try:
            status = verbose_export._run_ghidra(
                command, env, root, log_path, watch=watch, phase="analysis",
                heartbeat_seconds=verbose_export.beat_seconds(HEARTBEAT),
                hard_deadline=began + timeout_seconds + GRACE_SECONDS if timeout_seconds else None,
                late=verbose_export.ExportError("TIME_LIMIT", "Ghidra analysis timed out"))
        except verbose_export.ExportError as exc:
            if exc.code == "STOPPED":
                raise verbose_export.ExportError("STOPPED", "Ghidra analysis interrupted") from None
            raise batch.BatchError(exc.message) from None
        folders = (active_project_dir, raw_dir, root)
        if status != 0:
            raise batch.BatchError(verbose_export.why_failed(
                "Ghidra analysis failed; see raw/analyzeHeadless.log", status, log_path, 0, heap_mb, again="run it again with",
                folders=folders))
        # Nobody keeps a project in the scratch directory.
        if persistent_project and verbose_export.save_failed(log_path, 0):
            raise batch.BatchError(verbose_export.why_failed(
                "Ghidra could not save the program, most often because the disk is too full: "
                f"{verbose_export.free_room(active_project_dir)}. Make room, then run it again", status, log_path, 0, heap_mb,
                again="run it again with", folders=folders))
        # Ghidra also exits 0 when a script throws, does not compile or cannot be loaded. Only its log says so.
        with log_path.open("rb") as lines:
            if any(line.startswith(SCRIPT_ERROR) for line in lines):
                # Look for the reason first, because the copy can fill the disk.
                message = verbose_export.why_failed(
                    "a Ghidra script failed; see raw/analyzeHeadless.log", status, log_path, 0, heap_mb,
                    again="run it again with", folders=folders)
                if keep_analysis and not verbose_export.save_failed(log_path, 0):
                    if _keep_project(active_project_dir, output_dir):
                        cut = verbose_export._logged(log_path, 0, b"Analysis timed out at ")
                        message += (f". The {'partly analyzed program, cut by --timeout,' if cut else 'analyzed program'} is kept in "
                                    f"{KEPT_PROJECT}, and the guide says how to run a script on it")
                    else:
                        message += f". Its analysis could not be kept in {KEPT_PROJECT}"
                raise batch.BatchError(message)
        if persistent_project and verbose_export._logged(log_path, 0, CONFLICT):
            raise batch.BatchError(
                f"the project {project_name} in --project-dir already has a program {batch.program_name(file.name)}, and Ghidra did not touch it; "
                "use another --project-name, or run a script on the saved program as the guide says")

        program, timed_out = batch._metadata(report_file, file.name, expected_sha256)
        program["analysis"] = "disabled" if no_analysis else "enabled"
        # Ghidra stops an analysis at its limit and still exits 0.
        # Say so, because the program then holds only part of the analysis.
        cut = verbose_export.analysis_cut(root) if analysis else "time" if timed_out else "no"
        if cut is None:
            raise batch.BatchError("Ghidra did not finish its analysis; see raw/analyzeHeadless.log")
        # As in an export, `analysis_timed_out` means cut short, for whatever reason.
        program["analysis_timed_out"] = cut != "no" and not no_analysis
        program["analysis_cut_by"] = cut if program["analysis_timed_out"] else None
        # The script writes its counts at its end. Whatever stopped it before, Ghidra goes on without a word.
        repaired = verbose_export._outcome(root / verbose_export.REPAIRED)
        counts = map(int, repaired) if len(repaired) == 4 else (None,) * 4
        repair = None if no_analysis else {"state": "done" if len(repaired) == 4 else "failed",
                                           **dict(zip(("open_jumps", "repaired", "not_looked_at", "still_open"), counts))}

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
        gaps=job_answers.unanalyzed({"program": program, "repair": repair}),
        began=started,
    )
    return {
        "program": program,
        "export_mode": export_mode,
        "project_state": project_state,
        "post_script": post_script,
        "script_sha256": script_sha256,
        "repair": repair,
        "output_files": output_files,
    }


def execute(args) -> dict:
    from . import verbose_export

    try:
        verbose_export.SCREEN = verbose_export.screen(args)
        if args.task == "analyze":
            return _run_headless(
                file=args.file,
                output_dir=args.output,
                max_file_mib=args.max_file_mib,
                timeout_seconds=args.timeout_seconds,
                heap_mb=args.heap_mb,
                asked_cores=args.cores,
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
                heap_mb=args.heap_mb,
                asked_cores=args.cores,
                no_analysis=args.no_analysis,
                project_dir=args.project_dir,
                project_name=args.project_name,
                scratch_dir=args.scratch_dir,
                job_id=args.job_id,
                script_dir=args.script_dir,
                post_script=args.post_script,
                script_args=list(args.script_arg),
            )
    except local_mcp.LocalMcpError:
        raise
    except batch.BatchError:
        raise
    except (OSError, ValueError, subprocess.CalledProcessError):
        raise batch.BatchError("local batch failed") from None
    raise batch.BatchError("unknown local batch task")
