"""Entrypoint for Rocky Linux 8 qa-protocol (ID 26: Boofuzz protocol QA)."""

from __future__ import annotations

import argparse
import importlib.metadata
import ipaddress
import json
import os
import platform
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_tools  # noqa: E402

BUILTIN_PROTOCOL_EXAMPLES = ROOT / "examples/qa/protocol"
RPM_LIST = ROOT / "qa-protocol-rpms.txt"
PIP_LIST = ROOT / "qa-protocol-pip.txt"


def _os_release() -> str:
    path = Path("/etc/os-release")
    if not path.is_file():
        return f"{platform.system()} {platform.release()}"
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            values[k] = v.strip().strip('"')
    return values.get("PRETTY_NAME") or values.get("NAME") or platform.platform()


def is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _pick_free_port(host: str) -> int:
    family = socket.AF_INET6 if ":" in host and host != "localhost" else socket.AF_INET
    bind_host = "127.0.0.1" if host.strip().lower() == "localhost" else host
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((bind_host, 0))
        return int(sock.getsockname()[1])


def _wait_for_tcp(host: str, port: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return ""


def _inspect_boofuzz_db(db_path: Path) -> tuple[int, int, list[str]]:
    """Read test case and failure counts directly from Boofuzz's SQLite DB."""
    if db_path.is_symlink() or not db_path.is_file():
        return 0, 0, []
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        tables = {row[0] for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "cases" not in tables:
            return 0, 0, []
        case_count = int(cur.execute("SELECT COUNT(*) FROM cases").fetchone()[0])
        failing_ids: list[str] = []
        if "steps" in tables:
            rows = cur.execute(
                "SELECT DISTINCT test_case_index FROM steps WHERE type = 'fail' ORDER BY test_case_index"
            ).fetchall()
            failing_ids = [f"case-{int(row[0]):04d}" for row in rows]
        return case_count, len(failing_ids), failing_ids
    finally:
        conn.close()


def _start_pcap(host: str, port: int, pcap_path: Path, err_log: Path) -> subprocess.Popen[bytes] | None:
    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        err_log.write_text("tcpdump not installed\n", encoding="utf-8")
        return None
    iface = "lo" if is_loopback_host(host) else "any"
    err_fh = err_log.open("wb")
    try:
        proc = subprocess.Popen(
            [tcpdump, "-i", iface, "-U", "-w", str(pcap_path), f"tcp port {port}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=err_fh,
        )
    except OSError as exc:
        err_fh.close()
        err_log.write_text(f"{exc}\n", encoding="utf-8")
        return None
    err_fh.close()
    return proc


def _classify_pcap_error(err_text: str) -> str:
    lowered = err_text.lower()
    if (
        "operation not permitted" in lowered
        or "permission" in lowered
        or "cap_net_raw" in lowered
        or "you don't have permission" in lowered
    ):
        return "unavailable_unprivileged"
    if "not installed" in lowered:
        return "unavailable_missing_tool"
    return "capture_error"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="qa_protocol.py",
        description="SPT Rocky Linux 8 protocol QA runtime (Boofuzz + Scapy).",
        allow_abbrev=False,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("doctor", help="Inspect installed Boofuzz, Scapy, and system tools")

    run = subparsers.add_parser("run", help="Run a bounded Boofuzz protocol QA campaign")
    run.add_argument("--protocol", default="spt-line")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=0, help="Target TCP port (0 picks an ephemeral port)")
    run.add_argument("--allow-non-loopback", action="store_true", help="Explicitly allow non-loopback target hosts")
    run.add_argument("--builtin-benign", action="store_true", help="Run built-in benign TCP target + Boofuzz campaign")
    run.add_argument("--mode", choices=["fault", "clean"], default="fault", help="Campaign mode for built-in fixture")
    run.add_argument("--target-script", type=Path, default=None, help="Optional Python target script to spawn")
    run.add_argument("--campaign", type=Path, default=None, help="Boofuzz campaign script")
    run.add_argument("--max-cases", type=int, default=8, help="Maximum Boofuzz test cases to execute")
    run.add_argument("--timeout", type=int, default=45, help="Campaign timeout in seconds")
    run.add_argument("--pcap", action="store_true", help="Attempt optional loopback pcap capture")
    run.add_argument("--require-pcap", action="store_true", help="Fail if pcap capture is unavailable")
    run.add_argument("--state-dir", type=Path, default=None, help="Writable directory for persistent campaign state")
    run.add_argument("--resume", action="store_true", help="Resume from existing --state-dir checkpoint")
    run.add_argument("--heartbeat-file", type=Path, default=None, help="Optional JSONL progress heartbeat file")
    run.add_argument("--heartbeat-interval", type=float, default=5.0, help="Heartbeat write interval in seconds")
    run.add_argument("--workspace", type=Path, default=None)
    run.add_argument("--artifacts-dir", type=Path, default=None)

    args = parser.parse_args(argv)
    args.job_id = os.environ.get("JOB_ID", "").strip()
    if args.command != "doctor" and not args.job_id:
        parser.error("set JOB_ID to a unique job identifier")
    return args


def _doctor_info() -> dict[str, Any]:
    return {
        "os": _os_release(),
        "python": platform.python_version(),
        "uid": os.geteuid() if hasattr(os, "geteuid") else -1,
        "gid": os.getegid() if hasattr(os, "getegid") else -1,
        "boofuzz_version": _pkg_version("boofuzz"),
        "scapy_version": _pkg_version("scapy"),
        "tcpdump": shutil.which("tcpdump") or "",
        "socat": shutil.which("socat") or "",
        "sqlite3": shutil.which("sqlite3") or "",
        "rpm_count": len(RPM_LIST.read_text(encoding="utf-8", errors="replace").splitlines()) if RPM_LIST.is_file() else 0,
        "pip_count": len(PIP_LIST.read_text(encoding="utf-8", errors="replace").splitlines()) if PIP_LIST.is_file() else 0,
        "builtin_examples": BUILTIN_PROTOCOL_EXAMPLES.is_dir(),
        "lifecycle": {
            "graceful_sigterm": True,
            "state_resume": True,
            "heartbeat_jsonl": True,
        },
    }


def _resolve_script(path: Path | None, workspace: Path, fallback: Path | None) -> Path | None:
    if path is None:
        return fallback
    candidate = path if path.is_absolute() else workspace / path
    if candidate.is_symlink() or not candidate.is_file():
        raise qa_tools.QAToolError("SCRIPT_MISSING", f"Script not found or symlink: {candidate}")
    return candidate


def _run_campaign(args: argparse.Namespace) -> int:
    artifacts_dir = (
        args.artifacts_dir if args.artifacts_dir is not None else Path(os.environ.get("ARTIFACTS_DIR", "/artifacts"))
    ).resolve()
    workspace = (
        args.workspace if args.workspace is not None else Path(os.environ.get("WORKSPACE", "/workspace"))
    ).resolve()
    if not artifacts_dir.is_dir() or any(artifacts_dir.iterdir()):
        raise ValueError("mount a fresh empty output directory at ARTIFACTS_DIR")

    logs_dir = artifacts_dir / "logs"
    logs_dir.mkdir(parents=True)
    results_dir = artifacts_dir / "results/protocol-fuzzing"
    raw_dir = results_dir / "raw"
    boofuzz_out = raw_dir / "boofuzz-results"
    normalized_dir = results_dir / "normalized"
    report_dir = results_dir / "reports"
    boofuzz_out.mkdir(parents=True)
    normalized_dir.mkdir(parents=True)
    report_dir.mkdir(parents=True)

    started = time.monotonic()
    report: dict[str, Any] = {
        "schema_version": qa_tools.SCHEMA_VERSION,
        "tool": "protocol-fuzzing",
        "job_id": args.job_id,
        "timestamp": qa_tools.utc_now(),
        "status": "error",
        "stage": "protocol-fuzzing",
        "exit_code": 1,
        "metadata": {
            "os": _os_release(),
            "uid": str(os.geteuid() if hasattr(os, "geteuid") else -1),
            "gid": str(os.getegid() if hasattr(os, "getegid") else -1),
            "protocol": args.protocol,
            "mode": args.mode,
        },
    }
    tool_result: dict[str, Any] = {
        "schema_version": qa_tools.SCHEMA_VERSION,
        "tool": "protocol-fuzzing",
        "target": args.protocol,
        "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "findings": [],
    }
    log_path = logs_dir / "protocol-fuzzing.log"
    cancel_event = threading.Event()
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    prev_sigint = signal.getsignal(signal.SIGINT)

    def _on_signal(_signum: int, _frame: Any) -> None:
        cancel_event.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    try:
      with log_path.open("x", encoding="utf-8") as log_stream:
        target_proc: subprocess.Popen[bytes] | None = None
        pcap_proc: subprocess.Popen[bytes] | None = None
        try:
            if not args.allow_non_loopback and not is_loopback_host(args.host):
                raise qa_tools.QAToolError(
                    "LOCAL_TARGET_ONLY",
                    f"Refusing non-loopback host {args.host!r} without --allow-non-loopback",
                )
            if args.max_cases < 1 or args.max_cases > 500:
                raise qa_tools.QAToolError("BAD_MAX_CASES", "--max-cases must be between 1 and 500")
            if args.timeout < 1 or args.timeout > 600:
                raise qa_tools.QAToolError("BAD_TIMEOUT", "--timeout must be between 1 and 600")
            if args.heartbeat_interval < 0.5:
                raise qa_tools.QAToolError("BAD_HEARTBEAT_INTERVAL", "--heartbeat-interval must be >= 0.5")
            if args.resume and args.state_dir is None:
                raise qa_tools.QAToolError("RESUME_REQUIRES_STATE_DIR", "--resume requires --state-dir")
            if args.resume and not args.builtin_benign:
                # Only the built-in campaign accepts --index-start; a custom script would
                # restart at case 1 while the record claimed a resumed index.
                raise qa_tools.QAToolError(
                    "RESUME_UNSUPPORTED",
                    "--resume is supported only with --builtin-benign (custom campaigns cannot continue from a case index)",
                )
            if args.state_dir is not None and (args.state_dir.is_symlink() or not args.state_dir.is_dir()):
                raise qa_tools.QAToolError("STATE_DIR_INVALID", f"--state-dir must be an existing directory: {args.state_dir}")
            if args.heartbeat_file is not None and args.heartbeat_file.is_symlink():
                raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink heartbeat file: {args.heartbeat_file}")

            resumed = False
            index_start = 1
            prev_state: dict[str, Any] = {}
            state_file = args.state_dir / "protocol-state.json" if args.state_dir is not None else None
            if state_file is not None and state_file.is_symlink():
                raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink state file: {state_file}")
            if state_file is not None and state_file.is_file():
                try:
                    loaded_state = json.loads(state_file.read_text(encoding="utf-8"))
                except (ValueError, OSError) as exc:
                    raise qa_tools.QAToolError("STATE_CORRUPT", f"Cannot parse {state_file}: {exc}") from exc
                if not isinstance(loaded_state, dict):
                    raise qa_tools.QAToolError("STATE_CORRUPT", f"Expected JSON object in {state_file}")
                prev_state = loaded_state
                if not args.resume:
                    raise qa_tools.QAToolError(
                        "STATE_EXISTS",
                        f"{state_file} already holds a campaign; pass --resume to continue it or use an empty --state-dir",
                    )
                if prev_state.get("protocol") != args.protocol or prev_state.get("mode", args.mode) != args.mode:
                    raise qa_tools.QAToolError(
                        "RESUME_MISMATCH",
                        "Existing protocol-state.json does not match requested --protocol and --mode",
                    )
                index_start = int(prev_state.get("last_case_index", 0)) + 1
                resumed = True

            heartbeat = qa_tools.HeartbeatWriter(
                args.heartbeat_file,
                {"job_id": args.job_id, "tool": "protocol-fuzzing", "protocol": args.protocol},
                log_stream,
            )

            def _emit_hb(state_label: str, elapsed: float, cases: int = 0, failures: int = 0) -> None:
                heartbeat.emit(
                    state=state_label,
                    elapsed_seconds=elapsed,
                    test_case_count=cases,
                    failure_count=failures,
                    resumed=resumed,
                )

            port = args.port
            if port == 0:
                port = _pick_free_port(args.host)
            elif not (1 <= port <= 65535):
                raise qa_tools.QAToolError("BAD_PORT", f"Invalid TCP port: {port}")

            default_target = BUILTIN_PROTOCOL_EXAMPLES / "benign_tcp_target.py" if args.builtin_benign else None
            default_campaign = BUILTIN_PROTOCOL_EXAMPLES / "benign_boofuzz_campaign.py" if args.builtin_benign else None
            target_script = _resolve_script(args.target_script, workspace, default_target)
            campaign_script = _resolve_script(args.campaign, workspace, default_campaign)
            if campaign_script is None:
                raise qa_tools.QAToolError("SCRIPT_MISSING", "Provide --builtin-benign or --campaign")

            pcap_status = "disabled"
            pcap_path_str = ""
            pcap_file = raw_dir / "capture.pcap"
            pcap_err = raw_dir / "tcpdump.stderr.log"

            target_log = raw_dir / "target.log"
            if target_script is not None:
                target_env = qa_tools.clean_env(raw_dir)
                with target_log.open("wb") as target_fh:
                    target_proc = subprocess.Popen(
                        [sys.executable, "-I", "-B", str(target_script), "--host", args.host, "--port", str(port)],
                        stdin=subprocess.DEVNULL,
                        stdout=target_fh,
                        stderr=subprocess.STDOUT,
                        env=target_env,
                    )
                if not _wait_for_tcp(args.host, port, timeout=10.0):
                    raise qa_tools.QAToolError(
                        "TARGET_START_FAILED",
                        f"Protocol target failed to listen on {args.host}:{port}",
                    )

            if args.pcap or args.require_pcap:
                pcap_proc = _start_pcap(args.host, port, pcap_file, pcap_err)
                time.sleep(0.25)
                if pcap_proc is None:
                    pcap_status = _classify_pcap_error(qa_tools.read_bounded_text(pcap_err))
                elif pcap_proc.poll() is not None:
                    pcap_status = _classify_pcap_error(qa_tools.read_bounded_text(pcap_err))
                    pcap_proc = None
                else:
                    pcap_status = "captured"
                    pcap_path_str = pcap_file.as_posix()
                if args.require_pcap and pcap_status != "captured":
                    raise qa_tools.QAToolError(
                        "PCAP_UNAVAILABLE",
                        f"Required pcap capture failed ({pcap_status})",
                    )

            boofuzz_log = raw_dir / "boofuzz.log"
            campaign_cmd = [
                sys.executable,
                "-I",
                "-B",
                str(campaign_script),
                "--host",
                args.host,
                "--port",
                str(port),
                "--out",
                str(boofuzz_out),
                "--max-cases",
                str(args.max_cases),
            ]
            if args.builtin_benign:
                campaign_cmd.extend(["--mode", args.mode, "--index-start", str(index_start)])

            _emit_hb("running", 0.0)

            def _proto_hb(elapsed: float) -> None:
                dbs = sorted(boofuzz_out.glob("*.db"))
                c_count, f_count = 0, 0
                if dbs and not dbs[0].is_symlink() and dbs[0].is_file():
                    try:
                        c_count, f_count, _ = _inspect_boofuzz_db(dbs[0])
                    except sqlite3.Error:
                        pass
                _emit_hb("running", elapsed, cases=c_count, failures=f_count)

            print(f"--- run boofuzz ({args.protocol} {args.host}:{port}, resumed={resumed}, index_start={index_start}) ---", file=log_stream, flush=True)
            rc, timed_out, _sig, cancelled = qa_tools.run_managed(
                campaign_cmd,
                cwd=boofuzz_out,
                env=qa_tools.clean_env(raw_dir),
                timeout=args.timeout,
                stdout_path=boofuzz_log,
                cancel_event=cancel_event,
                heartbeat_cb=heartbeat.guard(_proto_hb) if heartbeat.active else None,
                heartbeat_interval=args.heartbeat_interval,
            )
            qa_tools.echo_bounded(boofuzz_log, log_stream)
            if not cancelled and (timed_out or rc != 0):
                raise qa_tools.QAToolError(
                    "BOOFUZZ_FAILED",
                    f"Boofuzz campaign failed (exit={rc}, timeout={timed_out})",
                )

            db_files = sorted(boofuzz_out.glob("*.db"))
            if not db_files:
                if cancelled:
                    db_cases, db_failures, db_failing_ids = 0, 0, []
                else:
                    raise qa_tools.QAToolError(
                        "BOOFUZZ_DB_MISSING",
                        "Boofuzz campaign did not produce a SQLite results database",
                    )
            else:
                if db_files[0].is_symlink() or not db_files[0].is_file():
                    raise qa_tools.QAToolError("SYMLINK_REJECTED", "Refusing symlink Boofuzz results database")
                db_cases, db_failures, db_failing_ids = _inspect_boofuzz_db(db_files[0])
            summary_path = boofuzz_out / "campaign-summary.json"
            if summary_path.is_symlink():
                raise qa_tools.QAToolError("SYMLINK_REJECTED", "Refusing symlink campaign-summary.json")
            summary_data = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.is_file() else {}
            test_case_count = max(db_cases, int(summary_data.get("test_case_count", 0)))
            failing_ids = sorted(set(db_failing_ids) | set(summary_data.get("failing_case_ids", [])))
            failure_count = max(db_failures, int(summary_data.get("failure_count", 0)), len(failing_ids))
            if not cancelled and test_case_count <= 0:
                raise qa_tools.QAToolError("ZERO_TEST_CASES", "Boofuzz executed zero test cases")

            stop_reason = "cancelled" if cancelled else "completed"
            duration = round(time.monotonic() - started, 3)
            last_case_index = index_start + test_case_count - 1 if test_case_count > 0 else index_start - 1
            _emit_hb(stop_reason, duration, cases=test_case_count, failures=failure_count)
            if state_file is not None:
                qa_tools.write_json_atomic(
                    state_file,
                    {
                        "schema_version": qa_tools.SCHEMA_VERSION,
                        "protocol": args.protocol,
                        "mode": args.mode,
                        "last_case_index": max(int(prev_state.get("last_case_index", 0)), last_case_index),
                        "run_count": int(prev_state.get("run_count", 0)) + 1,
                        "last_job_id": args.job_id,
                        "last_stop_reason": stop_reason,
                        "updated_at": qa_tools.utc_now(),
                    },
                )
            campaign_record: dict[str, Any] = {
                "schema_version": qa_tools.SCHEMA_VERSION,
                "protocol": args.protocol,
                "target_host": args.host,
                "target_port": port,
                "boofuzz_script": campaign_script.name,
                "boofuzz_version": str(summary_data.get("boofuzz_version") or _pkg_version("boofuzz")),
                "target_startup_command": target_script.name if target_script else "",
                "duration_seconds": duration,
                "test_case_count": test_case_count,
                "failure_count": failure_count,
                "failing_case_ids": failing_ids,
                "index_start": index_start,
                "resumed": resumed,
                "cancelled": cancelled,
                "stop_reason": stop_reason,
                "heartbeat_error": heartbeat.error,
                "pcap_status": pcap_status,
                "pcap_path": pcap_path_str,
                "db_file": db_files[0].name if db_files else "",
                "replay_command": f"qa-protocol run --protocol {args.protocol} --host {args.host} --port {port}",
            }
            qa_tools.write_json(normalized_dir / "protocol-campaign.json", campaign_record)
            summary_md = "\n".join(
                [
                    "# Protocol Fuzzing Summary",
                    "",
                    f"- Protocol: {args.protocol}",
                    f"- Target: {args.host}:{port}",
                    f"- Boofuzz: {campaign_record['boofuzz_version']}",
                    f"- Stop reason: {stop_reason}",
                    f"- Resumed: {resumed} (index_start={index_start})",
                    f"- Test cases: {test_case_count}",
                    f"- Failures: {failure_count}",
                    f"- Pcap status: {pcap_status}",
                    f"- Duration: {duration}s",
                    "",
                ]
            )
            (report_dir / "protocol-summary.md").write_text(summary_md, encoding="utf-8")
            report["campaign"] = campaign_record
            report["cancelled"] = cancelled
            report["stop_reason"] = stop_reason
            tool_result["summary"].update(total=failure_count, high=failure_count)
            report.update(
                status="success",
                exit_code=0,
                message=f"protocol campaign {stop_reason} ({test_case_count} cases, {failure_count} failures, pcap={pcap_status})",
            )
        except qa_tools.QAToolError as exc:
            report.update(status="error", exit_code=1, error_code=exc.code, message=str(exc))
        except (ValueError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
            report.update(status="error", exit_code=1, message=str(exc))
        finally:
            if pcap_proc is not None and pcap_proc.poll() is None:
                pcap_proc.terminate()
                try:
                    pcap_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pcap_proc.kill()
                    pcap_proc.wait(timeout=3)
            if target_proc is not None and target_proc.poll() is None:
                target_proc.terminate()
                try:
                    target_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    target_proc.kill()
                    target_proc.wait(timeout=3)
        print(report.get("message", ""), file=log_stream, flush=True)

      # Keep the cancellation handlers installed until the report and manifest
      # are written, so a late SIGTERM cannot interrupt the final flush.
      report["duration_seconds"] = int(time.monotonic() - started)
      tool_result["status"] = report["status"]
      tool_result["stage"] = report["stage"]
      qa_tools.write_json(results_dir / "tool-result.json", tool_result)
      qa_tools.write_json(artifacts_dir / "job-report.json", report)
      qa_tools.emit_manifest(artifacts_dir, args.job_id)
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)

    print(json.dumps(report))
    return int(report["exit_code"])


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    os.umask(0o077)
    if args.command == "doctor":
        print(json.dumps(_doctor_info(), indent=2))
        return 0
    try:
        return _run_campaign(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"qa-protocol: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
