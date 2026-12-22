"""Entrypoint for Rocky Linux 8 qa-protocol (ID 26: Boofuzz protocol QA).

A campaign script only describes the protocol: it defines ``define_campaign(session, ctx)``, which
adds the messages and their order to a boofuzz ``Session`` that SPT builds. SPT owns the session's
connection, results database, loggers, limits and stop handling, and runs it in a child process
(the internal ``session-child`` command), so every script stops the same way on SIGTERM and at the
end of the time budget.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import importlib.util
import ipaddress
import json
import os
import platform
import runpy
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol_findings  # noqa: E402
import qa_tools  # noqa: E402

BUILTIN_PROTOCOL_EXAMPLES = ROOT / "examples/qa/protocol"
# The SARIF writer that the report conversion job uses too.
SARIF_WRITER = ROOT / "images/result-normalizers/result-normalizers.py"
SARIF_NAME = "protocol-fuzzing.sarif"
RPM_LIST = ROOT / "qa-protocol-rpms.txt"
PIP_LIST = ROOT / "qa-protocol-pip.txt"

# The function a campaign script must define. SPT calls it once with the Session it built.
CAMPAIGN_HOOK = "define_campaign"
# Files the session child writes in the boofuzz output directory.
DB_NAME = "run-boofuzz.db"
SUMMARY_NAME = "campaign-summary.json"
PROGRESS_NAME = "progress.json"
# What the run command writes there for the session child on a resume: failures that earlier jobs reported.
KNOWN_FAILURES_NAME = "known-failures.json"

# Limits. A job may run for a weekend; --max-cases 0 means no case limit, only the time budget.
MAX_CASES_LIMIT = 1_000_000_000
TIMEOUT_LIMIT_SECONDS = 72 * 3600
DEFAULT_LOG_MAX_BYTES = 16 * 1024 * 1024
LOG_MAX_BYTES_RANGE = (64 * 1024, 1024 * 1024 * 1024)
MAX_FAILING_IDS = 1000
# protocol-summary.md lists this many findings; tool-result.json has them all.
MAX_SUMMARY_FINDINGS = 20
# At the end of the time budget the session child gets this long to exit after SIGTERM.
SESSION_STOP_GRACE_SECONDS = 10.0
# After a stop request the case in flight may run this long; then the session child interrupts it.
# It stays below the 5-second grace qa_tools.run_managed gives a cancelled child.
STOP_FORCE_SECONDS = 3.0
PROGRESS_INTERVAL_SECONDS = 1.0
# boofuzz's own words, logged as info, each time it cannot connect to the target and retries.
DEFAULT_CONN_RETRY_TEXT = "Cannot connect to target; retrying."
# boofuzz logs this error when a KeyboardInterrupt (a forced stop) ends its main loop.
BOOFUZZ_INTERRUPT_TEXT = "SIGINT received"

# Session settings SPT uses unless the script's SESSION_OPTIONS changes them.
DEFAULT_SESSION_SETTINGS: dict[str, Any] = {
    "receive_data_after_each_request": True,
    "receive_data_after_fuzz": True,
    "check_data_received_each_request": False,
    "sleep_time": 0.0,
    "restart_interval": 0,
    # Without a restart handler boofuzz sleeps this long after every failing case (its default is 5 s).
    "restart_sleep_time": 0.5,
}
DEFAULT_CONNECTION_SETTINGS: dict[str, float] = {"send_timeout": 2.0, "recv_timeout": 2.0}
# What a script may set, and the type each value must have. Everything else stays SPT's.
SESSION_OPTION_TYPES: dict[str, type] = {
    "receive_data_after_each_request": bool,
    "receive_data_after_fuzz": bool,
    "check_data_received_each_request": bool,
    "ignore_connection_reset": bool,
    "ignore_connection_aborted": bool,
    "ignore_connection_issues_when_sending_fuzz_data": bool,
    "reuse_target_connection": bool,
    "sleep_time": float,
    "restart_sleep_time": float,
    "crash_threshold_request": int,
    "crash_threshold_element": int,
}
CONNECTION_OPTION_TYPES: dict[str, type] = {"send_timeout": float, "recv_timeout": float}
MAX_CONNECTION_TIMEOUT = 30.0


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


def _failures_from_db(db_path: Path, groups: qa_protocol_findings.FailureGroups) -> list[dict[str, str]]:
    """Count every failure of Boofuzz's SQLite DB into groups; return the first failing cases by name."""
    cases: list[dict[str, str]] = []
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT s.test_case_index, s.description, c.name FROM steps s LEFT JOIN "
            "(SELECT number, MIN(name) AS name FROM cases WHERE number IN "
            "(SELECT test_case_index FROM steps WHERE type = 'fail') GROUP BY number) c "
            "ON c.number = s.test_case_index WHERE s.type = 'fail' ORDER BY s.test_case_index, s.rowid"
        )
        last = None
        for index, description, name in rows:
            index, name = int(index), str(name or "")
            groups.add(description, index, index, name)
            if index != last and len(cases) < MAX_FAILING_IDS:
                cases.append({"id": f"case-{index:04d}", "name": name[: _CaseTracker.NAME_CHARS]})
            last = index
    finally:
        conn.close()
    return cases


def _summary_counts(data: dict[str, Any], index_start: int) -> dict[str, Any]:
    """The counts and checked failure groups of the session child's summary, or ValueError."""
    cases = int(data.get("test_case_count", 0))
    failing_ids = [str(x) for x in data.get("failing_case_ids", [])]
    failures = int(data.get("failure_count", len(failing_ids)))
    return {
        "test_case_count": cases,
        "failure_count": failures,
        "last_case_index": int(data.get("last_case_index", index_start + cases - 1)),
        "failing_case_ids": failing_ids,
        "failing_cases": [
            {"id": str(item.get("id", "")), "name": str(item.get("name", ""))}
            for item in data.get("failing_cases", [])
            if isinstance(item, dict)
        ],
        "failure_groups": qa_protocol_findings.checked_groups(data.get("failure_groups"), failures),
    }


def _db_counts(db_path: Path, index_start: int, protocol: str, campaign: Path, known: list[str]) -> dict[str, Any]:
    """The same counts from boofuzz's DB, for a session child that ended before it wrote its summary."""
    if db_path.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", "Refusing symlink Boofuzz results database")
    cases, failures, failing_ids = _inspect_boofuzz_db(db_path)
    groups = qa_protocol_findings.FailureGroups(protocol, qa_protocol_findings.check_literals(campaign), known)
    failing_cases = _failures_from_db(db_path, groups) if failures else []
    return {
        "test_case_count": cases,
        "failure_count": failures,
        "last_case_index": index_start + cases - 1,
        "failing_case_ids": failing_ids[:MAX_FAILING_IDS],
        "failing_cases": failing_cases,
        "failure_groups": qa_protocol_findings.checked_groups(groups.export(), failures),
    }


def _campaign_findings(counts: dict[str, Any], summary_data: dict[str, Any], protocol: str,
                       target: str) -> list[dict[str, Any]]:
    findings = qa_protocol_findings.build_findings(counts["failure_groups"], protocol)
    if summary_data.get("target_unreachable"):
        # Not yet a job failure (that needs a liveness check), but a reader of the status, the message or
        # the findings must still see it.
        findings.append(qa_protocol_findings.unreachable_finding(
            protocol, target, int(summary_data.get("connect_retries", 0)), summary_data.get("last_sent_case")
        ))
    return findings


def _findings_after_an_error(
    *, summary_data: dict[str, Any], db_path: Path, index_start: int, protocol: str, campaign: Path,
    known: list[str], target: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """(counts, findings) of a job whose session failed or was killed: from its summary, else from the DB.

    ValueError when neither can be read, so that the caller can say so and keep the job's own error.
    """
    reasons = []
    for source in (SUMMARY_NAME, DB_NAME):
        try:
            if source == SUMMARY_NAME:
                if not summary_data:
                    raise ValueError("not written")
                counts = _summary_counts(summary_data, index_start)
            else:
                if not db_path.is_file():
                    raise ValueError("not written")
                counts = _db_counts(db_path, index_start, protocol, campaign, known)
            return counts, _campaign_findings(counts, summary_data, protocol, target)
        except (AttributeError, TypeError, ValueError, OSError, sqlite3.Error, qa_tools.QAToolError) as exc:
            reasons.append(f"{source}: {exc}")
    raise ValueError("; ".join(reasons))


def _known_failures(state: dict[str, Any], state_file: Path) -> tuple[list[str], int]:
    """(keys of the single-field failures that earlier jobs reported, how many the cap left out)."""
    try:
        known = qa_protocol_findings.checked_known_keys(state.get("known_failures", []))
    except ValueError as exc:
        raise qa_tools.QAToolError("STATE_CORRUPT", f"{state_file}: {exc}") from exc
    dropped = state.get("known_failures_dropped", 0)
    if not isinstance(dropped, int) or isinstance(dropped, bool) or dropped < 0:
        raise qa_tools.QAToolError("STATE_CORRUPT", f"{state_file}: known_failures_dropped is not a count")
    return known, dropped


def _sarif_writer() -> dict[str, Any]:
    """The shared result writer: tool_result_to_sarif and summarize."""
    if not SARIF_WRITER.is_file():
        raise qa_tools.QAToolError("SARIF_WRITER_MISSING", f"The SARIF writer is not installed: {SARIF_WRITER}")
    return runpy.run_path(str(SARIF_WRITER))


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


# --------------------------------------------------------------------------------------------------
# The session child: SPT's own boofuzz Session around a campaign script's messages.
# --------------------------------------------------------------------------------------------------


class CampaignError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class CampaignContext:
    """What define_campaign(session, ctx) learns about the run. Read-only by convention."""

    def __init__(self, *, host: str, port: int, protocol: str, mode: str) -> None:
        self.host = host
        self.port = port
        self.protocol = protocol
        self.mode = mode

    def __repr__(self) -> str:
        return f"CampaignContext(host={self.host!r}, port={self.port}, protocol={self.protocol!r}, mode={self.mode!r})"


class _LogBudget:
    def __init__(self, max_chars: int) -> None:
        self.remaining = max_chars
        self.truncated = False


class _CappedStream:
    """A text stream that stops writing once the shared budget is spent, and says so once."""

    def __init__(self, raw: Any, budget: _LogBudget) -> None:
        self._raw = raw
        self._budget = budget

    def write(self, text: str) -> int:
        size = len(text)
        if self._budget.remaining > 0:
            chunk = text[: self._budget.remaining]
            self._raw.write(chunk)
            self._budget.remaining -= len(chunk)
            if len(chunk) < size:
                self._budget.truncated = True
                self._raw.write("\n... [log capped by qa-protocol --log-max-bytes] ...\n")
                self._raw.flush()
        else:
            self._budget.truncated = True
        return size

    def flush(self) -> None:
        self._raw.flush()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


class _CaseTracker:
    """Counts the cases and failures of this run and logs one short line per failure or error.

    It is SPT's quiet fuzz logger: boofuzz's own text logger prints every byte of every case.
    The counts come from here, not from the results DB, which may keep only some passing cases.
    """

    LINE_CHARS = 300
    NAME_CHARS = 200

    def __init__(
        self, stream: Any, progress_path: Path | None, index_start: int, groups: qa_protocol_findings.FailureGroups
    ) -> None:
        # Every failure by kind and place: these become the job's findings.
        self.groups = groups
        # True while log_fail updates the counts. A forced stop waits for it, so that they stay in step.
        self.counting = False
        self._stream = stream
        self._progress_path = progress_path
        self._next_progress = 0.0
        self.index_start = index_start
        self.cases = 0
        self.failures = 0
        self.errors = 0
        self.failing_ids: list[str] = []
        # The same failures with boofuzz's case name, which names the message and the mutated element.
        # After a crash-threshold skip the index can be off, so the name is the surer handle.
        self.failing_cases: list[dict[str, str]] = []
        self.current_index: int | None = None
        self.current_name = ""
        self.current_sent = False
        self.last_sent: tuple[int, str] | None = None
        self.current_connect_retries = 0
        self.connect_retries = 0
        self.case_open = False
        self.in_sleep_step = False
        # Set when a forced stop interrupted the case in flight; that case then does not count.
        self.interrupted_index: int | None = None
        self.forced_stop = False
        self._current_failed = False

    def _line(self, kind: str, description: str) -> None:
        text = " ".join(str(description).split())[: self.LINE_CHARS]
        print(f"case {self.current_index} {kind}: {text} [{self.current_name}]", file=self._stream, flush=True)

    def write_progress(self, *, force: bool = False) -> None:
        if self._progress_path is None:
            return
        now = time.monotonic()
        if not force and now < self._next_progress:
            return
        self._next_progress = now + PROGRESS_INTERVAL_SECONDS
        qa_tools.write_json_atomic(
            self._progress_path,
            {"test_case_count": self.cases, "failure_count": self.failures, "case_index": self.current_index},
        )

    # IFuzzLoggerBackend
    def open_test_case(self, test_case_id: Any, name: Any, index: Any, *args: Any, **kwargs: Any) -> None:
        self.cases += 1
        self.current_index = int(index)
        self.current_name = str(name)
        self.current_sent = False
        self.current_connect_retries = 0
        self.case_open = True
        self.in_sleep_step = False
        self._current_failed = False

    def open_test_step(self, description: Any) -> None:
        # boofuzz sleeps sleep_time in this step, after the case's messages and checks are done.
        self.in_sleep_step = str(description).startswith("Sleep between tests")

    def log_check(self, description: Any) -> None:
        return

    def log_info(self, description: Any) -> None:
        if str(description).startswith(DEFAULT_CONN_RETRY_TEXT):
            self.connect_retries += 1
            self.current_connect_retries += 1

    def log_pass(self, description: Any = "") -> None:
        return

    def log_recv(self, data: Any) -> None:
        return

    def log_send(self, data: Any) -> None:
        self.current_sent = True
        self.last_sent = (self.current_index or 0, self.current_name)

    def log_fail(self, description: Any = "") -> None:
        self.counting = True
        try:
            if not self._current_failed:
                self._current_failed = True
                self.failures += 1
                if len(self.failing_ids) < MAX_FAILING_IDS and self.current_index is not None:
                    case_id = f"case-{self.current_index:04d}"
                    self.failing_ids.append(case_id)
                    self.failing_cases.append({"id": case_id, "name": self.current_name[: self.NAME_CHARS]})
            self.groups.add(description, self.cases, self.current_index or 0, self.current_name)
        finally:
            self.counting = False
        self._line("FAIL", description)

    def log_error(self, description: Any) -> None:
        if self.forced_stop and str(description).startswith(BOOFUZZ_INTERRUPT_TEXT):
            # SPT's own forced stop, not an error of the campaign.
            print("boofuzz interrupted by the forced stop", file=self._stream, flush=True)
            return
        self.errors += 1
        self._line("ERROR", description)

    def close_test_case(self) -> None:
        self.case_open = False
        self.write_progress()

    def close_test(self) -> None:
        self.write_progress(force=True)

    def force_stop(self) -> None:
        """Record that a forced stop is interrupting boofuzz, and the case it cut short, if any."""
        self.forced_stop = True
        if self.case_open and not self.in_sleep_step and not self._current_failed:
            self.interrupted_index = self.current_index

    @property
    def target_unreachable(self) -> bool:
        """The last case never reached the target: boofuzz was still retrying to connect when the run ended."""
        return self.current_index is not None and not self.current_sent and self.current_connect_retries > 0

    def finished_counts(self, session: Any) -> tuple[int, int]:
        """(cases run, last case index).

        A final case that sent nothing, or that a forced stop cut short before its checks ended, does not
        count: a resume runs it again.
        """
        cases = self.cases
        if self.current_index is None:
            return 0, self.index_start - 1
        if self.current_sent and self.interrupted_index != self.current_index:
            last = max(self.current_index, int(getattr(session, "total_mutant_index", 0) or 0))
        else:
            cases -= 1
            last = self.current_index - 1
        return max(0, cases), max(self.index_start - 1, last)


def _make_case_logger(base: type) -> type:
    class SptCaseLogger(_CaseTracker, base):  # type: ignore[valid-type,misc]
        pass

    return SptCaseLogger


def _checked_options(raw: Any, types: dict[str, type], label: str) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise CampaignError("CAMPAIGN_OPTION_INVALID", f"{label} must be a dict")
    checked: dict[str, Any] = {}
    for key, value in raw.items():
        want = types.get(key)
        if want is None:
            raise CampaignError(
                "CAMPAIGN_OPTION_INVALID", f"{label} key {key!r} is not one a script may set: {sorted(types)}"
            )
        if want is bool:
            ok = isinstance(value, bool)
        elif want is int:
            ok = isinstance(value, int) and not isinstance(value, bool) and value >= 1
        else:
            ok = isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0
        if not ok:
            raise CampaignError("CAMPAIGN_OPTION_INVALID", f"{label}[{key!r}] has a bad value: {value!r}")
        checked[key] = float(value) if want is float else value
    return checked


def _load_campaign(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("spt_protocol_campaign", path)
    if spec is None or spec.loader is None:
        raise CampaignError("CAMPAIGN_SCRIPT_ERROR", f"Cannot load campaign script {path.name}")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 - any error in the operator's script is reported, not raised
        traceback.print_exc()
        raise CampaignError("CAMPAIGN_SCRIPT_ERROR", f"{path.name} failed to load: {type(exc).__name__}: {exc}") from exc
    return module


def _request_session_stop(session: Any, index_start: int) -> None:
    """Make boofuzz stop after the case in flight (boofuzz 0.4.2 has no stop control of its own).

    _main_fuzz_loop breaks once total_mutant_index reaches _index_end. A target that no longer
    accepts connections would keep boofuzz retrying forever: a tiny restart_timeout makes the
    next failed connect end the run instead.
    """
    current = int(getattr(session, "total_mutant_index", 0) or 0)
    session._index_end = max(index_start, current)
    session.restart_timeout = 1e-6
    session.restart_sleep_time = 0


def _watch_connection_failures(session: Any, boofuzz: Any, lost: dict[str, bool]) -> None:
    """Record when a lost connection ends boofuzz's main loop.

    boofuzz 0.4.2 swallows BoofuzzTargetConnectionFailedError there, so fuzz() returns as if the cases
    had run out. That happens with reuse_target_connection, or after a restart threshold or timeout.
    Without this, such a run would be marked exhausted, and a resume would never run its other cases.
    """
    error = getattr(getattr(boofuzz, "exception", None), "BoofuzzTargetConnectionFailedError", None)
    if not (isinstance(error, type) and issubclass(error, BaseException)):
        return

    def _watched(fn: Any) -> Any:
        def _call(*a: Any, **k: Any) -> Any:
            try:
                return fn(*a, **k)
            except error:
                lost["connection"] = True
                raise

        return _call

    if callable(getattr(session, "_fuzz_current_case", None)):
        session._fuzz_current_case = _watched(session._fuzz_current_case)
    # With reuse_target_connection the main loop opens the connection itself, outside any case.
    targets = getattr(session, "targets", None) or []
    if getattr(session, "_reuse_target_connection", False) and targets:
        targets[0].open = _watched(targets[0].open)


def run_session_child(args: argparse.Namespace) -> int:
    """Build SPT's Session, let the campaign script add its messages, fuzz, and write the summary."""
    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_path = out_dir / SUMMARY_NAME
    db_path = out_dir / DB_NAME
    index_start = max(1, int(args.index_start))
    index_end = None if args.max_cases == 0 else index_start + int(args.max_cases) - 1

    budget = _LogBudget(int(args.log_max_bytes))
    raw_stdout, raw_stderr = sys.stdout, sys.stderr
    sys.stdout = _CappedStream(raw_stdout, budget)  # type: ignore[assignment]
    sys.stderr = _CappedStream(raw_stderr, budget)  # type: ignore[assignment]

    summary: dict[str, Any] = {
        "schema_version": qa_tools.SCHEMA_VERSION,
        "status": "error",
        "error_code": "",
        "message": "",
        "boofuzz_version": _pkg_version("boofuzz"),
        "mode": args.mode,
        "db_path": DB_NAME,
        "index_start": index_start,
        "index_end": index_end,
        "test_case_count": 0,
        "failure_count": 0,
        "failing_case_ids": [],
        "failing_cases": [],
        "failure_groups": qa_protocol_findings.FailureGroups(args.protocol).export(),
        "error_count": 0,
        "last_case_index": index_start - 1,
        "stopped_early": False,
        "forced_stop": False,
        "exhausted": False,
        "connect_retries": 0,
        "target_unreachable": False,
        "log_truncated": False,
    }
    stop = {"requested": False, "forced": False}
    lost = {"connection": False}
    holder: dict[str, Any] = {}

    def _force_stop(_signum: int = 0, _frame: Any = None) -> None:
        # The case in flight outlived STOP_FORCE_SECONDS (a long sleep_time, receive timeout or restart
        # sleep): interrupt it. boofuzz closes its DB in its own finally block.
        signal.setitimer(signal.ITIMER_REAL, 0)
        if holder.get("tracker") is not None and holder["tracker"].counting:
            # A failure is being counted: interrupting it would leave the counts and the findings apart.
            signal.signal(signal.SIGALRM, _force_stop)
            signal.setitimer(signal.ITIMER_REAL, 0.02)
            return
        stop["forced"] = True
        if holder.get("tracker") is not None:
            holder["tracker"].force_stop()
        raise KeyboardInterrupt

    def _on_stop(_signum: int, _frame: Any) -> None:
        if stop["requested"]:
            _force_stop()  # a second signal: stop now
            return  # only when a failure is being counted: the retry is already set
        stop["requested"] = True
        if "session" in holder:
            _request_session_stop(holder["session"], index_start)
        signal.signal(signal.SIGALRM, _force_stop)
        signal.setitimer(signal.ITIMER_REAL, STOP_FORCE_SECONDS)

    def _install_stop_handlers() -> None:
        signal.signal(signal.SIGTERM, _on_stop)
        signal.signal(signal.SIGINT, _on_stop)

    prev_term = signal.getsignal(signal.SIGTERM)
    prev_int = signal.getsignal(signal.SIGINT)
    prev_alrm = signal.getsignal(signal.SIGALRM)
    _install_stop_handlers()
    tracker: Any = None
    session: Any = None
    try:
        try:
            # The run command checks this too; session-child can also be started directly.
            if not args.allow_non_loopback and not is_loopback_host(args.host):
                raise CampaignError(
                    "LOCAL_TARGET_ONLY", f"Refusing non-loopback host {args.host!r} without --allow-non-loopback"
                )
            try:
                import boofuzz  # noqa: PLC0415 - only the session child needs boofuzz
            except ImportError as exc:
                raise CampaignError("BOOFUZZ_MISSING", f"boofuzz is not installed: {exc}") from exc
            module = _load_campaign(args.campaign)
            hook = getattr(module, CAMPAIGN_HOOK, None)
            if not callable(hook):
                raise CampaignError(
                    "CAMPAIGN_HOOK_MISSING",
                    f"{args.campaign.name} does not define {CAMPAIGN_HOOK}(session, ctx); "
                    "see examples/qa/protocol/campaign_template.py",
                )
            session_options = _checked_options(getattr(module, "SESSION_OPTIONS", None), SESSION_OPTION_TYPES,
                                               "SESSION_OPTIONS")
            connection_options = _checked_options(getattr(module, "CONNECTION_OPTIONS", None),
                                                  CONNECTION_OPTION_TYPES, "CONNECTION_OPTIONS")
            for key, value in connection_options.items():
                if not 0 < value <= MAX_CONNECTION_TIMEOUT:
                    raise CampaignError("CAMPAIGN_OPTION_INVALID",
                                        f"CONNECTION_OPTIONS[{key!r}] must be above 0 and at most {MAX_CONNECTION_TIMEOUT}")
            known: list[str] = []
            if args.known_failures is not None:
                try:
                    known = qa_protocol_findings.checked_known_keys(
                        json.loads(args.known_failures.read_text(encoding="utf-8"))
                    )
                except (OSError, ValueError) as exc:
                    raise CampaignError("KNOWN_FAILURES_INVALID", f"{args.known_failures.name}: {exc}") from exc
            groups = qa_protocol_findings.FailureGroups(
                args.protocol, qa_protocol_findings.check_literals(args.campaign), known
            )
            tracker = _make_case_logger(boofuzz.IFuzzLoggerBackend)(
                sys.stdout, out_dir / PROGRESS_NAME, index_start, groups
            )
            holder["tracker"] = tracker
            connection = boofuzz.TCPSocketConnection(
                args.host, args.port, **{**DEFAULT_CONNECTION_SETTINGS, **connection_options}
            )
            settings: dict[str, Any] = {**DEFAULT_SESSION_SETTINGS, **session_options}
            settings.update(
                target=boofuzz.Target(connection=connection),
                fuzz_loggers=[tracker],
                db_filename=str(db_path),
                fuzz_db_keep_only_n_pass_cases=int(args.db_pass_cases),
                web_port=None,
                keep_web_open=False,
                console_gui=False,
                session_filename=None,
                index_start=index_start,
                index_end=index_end,
            )
            session = boofuzz.Session(**settings)
            holder["session"] = session
            if stop["requested"]:
                _request_session_stop(session, index_start)

            def _no_fuzz(*_a: Any, **_k: Any) -> None:
                raise CampaignError("CAMPAIGN_SCRIPT_ERROR",
                                    f"{CAMPAIGN_HOOK} must not call session.fuzz(); SPT runs the session")

            session.fuzz = _no_fuzz
            try:
                hook(session, CampaignContext(host=args.host, port=args.port, protocol=args.protocol, mode=args.mode))
            except CampaignError:
                raise
            except Exception as exc:  # noqa: BLE001 - any error in the operator's script is reported
                traceback.print_exc()
                raise CampaignError("CAMPAIGN_SCRIPT_ERROR",
                                    f"{CAMPAIGN_HOOK} failed: {type(exc).__name__}: {exc}") from exc
            finally:
                del session.fuzz
            # The script may have installed its own signal handlers: SPT's stop handling comes first.
            _install_stop_handlers()
            if stop["requested"]:
                signal.signal(signal.SIGALRM, _force_stop)
            if not getattr(session, "edges", None):
                raise CampaignError("CAMPAIGN_EMPTY",
                                    f"{CAMPAIGN_HOOK} added no messages: call session.connect(s_get(...))")
            _watch_connection_failures(session, boofuzz, lost)
            if not stop["requested"]:
                print(f"--- fuzzing from case {index_start} to {index_end or 'the end'} ---", flush=True)
                try:
                    session.fuzz()
                except KeyboardInterrupt:
                    stop["requested"] = True
                except Exception as exc:  # noqa: BLE001 - reported in the summary
                    traceback.print_exc()
                    raise CampaignError("BOOFUZZ_ERROR", f"boofuzz stopped: {type(exc).__name__}: {exc}") from exc
            summary.update(status="ok")
        except CampaignError as exc:
            summary.update(error_code=exc.code, message=str(exc))
        except KeyboardInterrupt:
            stop["requested"] = True
            summary.update(status="ok")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGALRM, prev_alrm)
        if tracker is not None:
            cases, last_index = tracker.finished_counts(session)
            summary.update(
                test_case_count=cases,
                failure_count=tracker.failures,
                failing_case_ids=tracker.failing_ids,
                failing_cases=tracker.failing_cases,
                failing_case_ids_truncated=tracker.failures > len(tracker.failing_ids),
                failure_groups=tracker.groups.export(),
                error_count=tracker.errors,
                last_case_index=last_index,
                connect_retries=tracker.connect_retries,
                target_unreachable=tracker.target_unreachable or lost["connection"],
            )
            if tracker.last_sent is not None:
                index, name = tracker.last_sent
                summary["last_sent_case"] = {"index": index, "name": name[: tracker.NAME_CHARS]}
            tracker.write_progress(force=True)
        summary["stopped_early"] = stop["requested"]
        summary["forced_stop"] = stop["forced"]
        # A later resume of an exhausted campaign runs nothing, so judge by the last case boofuzz opened,
        # not by the last case counted: a final case that sent nothing does not mean the window was short.
        reached = index_start - 1
        if tracker is not None and tracker.current_index is not None:
            reached = tracker.current_index
        if session is not None:
            reached = max(reached, int(getattr(session, "total_mutant_index", 0) or 0))
        summary["exhausted"] = (
            summary["status"] == "ok"
            and not stop["requested"]
            and not lost["connection"]
            and (index_end is None or reached < index_end)
        )
        summary["log_truncated"] = budget.truncated
        qa_tools.write_json_atomic(summary_path, summary)
        print(json.dumps({k: summary[k] for k in ("status", "error_code", "test_case_count", "failure_count",
                                                  "last_case_index", "stopped_early")}), flush=True)
    finally:
        sys.stdout, sys.stderr = raw_stdout, raw_stderr
    return 0 if summary["status"] == "ok" else 1


def _session_child_command(
    *,
    campaign: Path,
    host: str,
    port: int,
    protocol: str,
    mode: str,
    out_dir: Path,
    index_start: int,
    max_cases: int,
    db_pass_cases: int,
    log_max_bytes: int,
    allow_non_loopback: bool,
    known_failures: Path | None = None,
) -> list[str]:
    return [
        sys.executable, "-I", "-B", str(Path(__file__).resolve()), "session-child",
        "--campaign", str(campaign), "--host", host, "--port", str(port), "--protocol", protocol,
        "--mode", mode, "--out", str(out_dir), "--index-start", str(index_start),
        "--max-cases", str(max_cases), "--db-pass-cases", str(db_pass_cases), "--log-max-bytes", str(log_max_bytes),
        *(["--allow-non-loopback"] if allow_non_loopback else []),
        *(["--known-failures", str(known_failures)] if known_failures is not None else []),
    ]


# --------------------------------------------------------------------------------------------------
# The run command.
# --------------------------------------------------------------------------------------------------


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="qa_protocol.py",
        description="SPT Rocky Linux 8 protocol QA runtime (Boofuzz + Scapy).",
        allow_abbrev=False,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("doctor", help="Inspect installed Boofuzz, Scapy, and system tools")

    run = subparsers.add_parser("run", help="Run a Boofuzz protocol QA campaign")
    run.add_argument("--protocol", default="spt-line")
    run.add_argument("--host", default="127.0.0.1")
    run.add_argument("--port", type=int, default=0, help="Target TCP port (0 picks an ephemeral port)")
    run.add_argument("--allow-non-loopback", action="store_true", help="Explicitly allow non-loopback target hosts")
    run.add_argument("--builtin-benign", action="store_true", help="Run built-in benign TCP target + Boofuzz campaign")
    run.add_argument("--mode", choices=["fault", "clean"], default="fault",
                     help="Passed to the campaign script as ctx.mode (the built-in campaign uses it)")
    run.add_argument("--target-script", type=Path, default=None, help="Optional Python target script to spawn")
    run.add_argument("--campaign", type=Path, default=None,
                     help=f"Campaign script that defines {CAMPAIGN_HOOK}(session, ctx)")
    run.add_argument("--max-cases", type=int, default=8,
                     help=f"Maximum test cases to run (0: no case limit, run to the time budget; at most {MAX_CASES_LIMIT})")
    run.add_argument("--timeout", type=int, default=45,
                     help=f"Time budget of the campaign in seconds (at most {TIMEOUT_LIMIT_SECONDS}); "
                     "reaching it ends the campaign normally")
    run.add_argument("--db-pass-cases", type=int, default=0,
                     help="Keep only this many passing cases before each failure in the boofuzz DB (0 keeps all)")
    run.add_argument("--log-max-bytes", type=int, default=DEFAULT_LOG_MAX_BYTES,
                     help="Cap on the campaign's own log (raw/boofuzz.log), in characters")
    run.add_argument("--pcap", action="store_true", help="Attempt optional loopback pcap capture")
    run.add_argument("--require-pcap", action="store_true", help="Fail if pcap capture is unavailable")
    run.add_argument("--state-dir", type=Path, default=None, help="Writable directory for persistent campaign state")
    run.add_argument("--resume", action="store_true", help="Resume from existing --state-dir checkpoint")
    run.add_argument("--heartbeat-file", type=Path, default=None, help="Optional JSONL progress heartbeat file")
    run.add_argument("--heartbeat-interval", type=float, default=5.0, help="Heartbeat write interval in seconds")
    run.add_argument("--workspace", type=Path, default=None)
    run.add_argument("--artifacts-dir", type=Path, default=None)

    # No abbreviations: a flag the run command passes under another name must fail, not match a prefix.
    child = subparsers.add_parser("session-child", help="Internal: run SPT's boofuzz Session (started by run)",
                                  allow_abbrev=False)
    child.add_argument("--campaign", type=Path, required=True)
    child.add_argument("--host", required=True)
    child.add_argument("--port", type=int, required=True)
    child.add_argument("--protocol", default="spt-line")
    child.add_argument("--mode", default="fault")
    child.add_argument("--out", type=Path, required=True)
    child.add_argument("--index-start", type=int, default=1)
    child.add_argument("--max-cases", type=int, default=8)
    child.add_argument("--db-pass-cases", type=int, default=0)
    child.add_argument("--log-max-bytes", type=int, default=DEFAULT_LOG_MAX_BYTES)
    child.add_argument("--allow-non-loopback", action="store_true")
    child.add_argument("--known-failures", type=Path, default=None)

    args = parser.parse_args(argv)
    args.job_id = os.environ.get("JOB_ID", "").strip()
    if args.command == "run" and not args.job_id:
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
        "campaign_hook": CAMPAIGN_HOOK,
        "limits": {"max_cases": MAX_CASES_LIMIT, "timeout_seconds": TIMEOUT_LIMIT_SECONDS},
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


def _read_summary(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink {path.name}")
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise qa_tools.QAToolError("BOOFUZZ_FAILED", f"{path.name} is not a JSON object")
    return data


def _findings_markdown(findings: list[dict[str, Any]]) -> list[str]:
    lines = ["", "## Findings", ""] if findings else []
    lines += [f"- {item['title']} ({item['id']}). {item['message']}" for item in findings[:MAX_SUMMARY_FINDINGS]]
    if len(findings) > MAX_SUMMARY_FINDINGS:
        lines.append(f"- {len(findings) - MAX_SUMMARY_FINDINGS} more findings are in tool-result.json.")
    return lines


def _validate_run_args(args: argparse.Namespace) -> None:
    if not args.allow_non_loopback and not is_loopback_host(args.host):
        raise qa_tools.QAToolError(
            "LOCAL_TARGET_ONLY",
            f"Refusing non-loopback host {args.host!r} without --allow-non-loopback",
        )
    if args.max_cases < 0 or args.max_cases > MAX_CASES_LIMIT:
        raise qa_tools.QAToolError("BAD_MAX_CASES", f"--max-cases must be between 0 (no limit) and {MAX_CASES_LIMIT}")
    if args.timeout < 1 or args.timeout > TIMEOUT_LIMIT_SECONDS:
        raise qa_tools.QAToolError("BAD_TIMEOUT", f"--timeout must be between 1 and {TIMEOUT_LIMIT_SECONDS}")
    if args.db_pass_cases < 0:
        raise qa_tools.QAToolError("BAD_DB_PASS_CASES", "--db-pass-cases must be 0 or more")
    low, high = LOG_MAX_BYTES_RANGE
    if not low <= args.log_max_bytes <= high:
        raise qa_tools.QAToolError("BAD_LOG_MAX_BYTES", f"--log-max-bytes must be between {low} and {high}")
    if args.heartbeat_interval < 0.5:
        raise qa_tools.QAToolError("BAD_HEARTBEAT_INTERVAL", "--heartbeat-interval must be >= 0.5")
    if args.resume and args.state_dir is None:
        raise qa_tools.QAToolError("RESUME_REQUIRES_STATE_DIR", "--resume requires --state-dir")
    if args.state_dir is not None and (args.state_dir.is_symlink() or not args.state_dir.is_dir()):
        raise qa_tools.QAToolError("STATE_DIR_INVALID", f"--state-dir must be an existing directory: {args.state_dir}")
    if args.heartbeat_file is not None and args.heartbeat_file.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink heartbeat file: {args.heartbeat_file}")


class _JobHeartbeat:
    """The job's heartbeat lines, of which exactly one final line ends every exit path."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.writer = qa_tools.HeartbeatWriter(
            args.heartbeat_file,
            {"job_id": args.job_id, "tool": "protocol-fuzzing", "protocol": args.protocol},
        )
        self.started = time.monotonic()
        self.resumed = False
        self.final_sent = False

    def emit(self, state: str, cases: int = 0, failures: int = 0, **extra: Any) -> None:
        self.writer.emit(
            state=state,
            elapsed_seconds=round(time.monotonic() - self.started, 2),
            test_case_count=cases,
            failure_count=failures,
            resumed=self.resumed,
            **extra,
        )

    def final(self, state: str, cases: int = 0, failures: int = 0, **extra: Any) -> None:
        if self.final_sent:
            return
        self.final_sent = True
        self.emit(state, cases, failures, **extra)


def _run_campaign(args: argparse.Namespace) -> int:
    hb = _JobHeartbeat(args)
    try:
        return _run_campaign_body(args, hb)
    except BaseException as exc:
        # An error outside the job's own handling, such as a non-empty ARTIFACTS_DIR, still ends the
        # heartbeat with an error line.
        hb.final("error", error_code=str(getattr(exc, "code", "") or ""),
                 message=f"{type(exc).__name__}: {exc}"[:300])
        raise


def _run_campaign_body(args: argparse.Namespace, hb: _JobHeartbeat) -> int:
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

    started = hb.started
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
        resumed = False
        # Every exit path ends with one final heartbeat line: its state is the stop reason, or "error".
        heartbeat = hb.writer
        heartbeat.log_stream = log_stream
        final_hb: dict[str, Any] = {"state": "error", "test_case_count": 0, "failure_count": 0}
        # Set once the session child is about to run: from then on, an error can leave failures behind.
        session_started = False
        summary_data: dict[str, Any] = {}

        try:
            _validate_run_args(args)
            # Loaded before the campaign starts: a job must not run for hours and then fail to report.
            writer = _sarif_writer()

            index_start = 1
            prev_state: dict[str, Any] = {}
            known_failures: list[str] = []
            known_dropped = 0
            # An earlier job of this campaign ran out of cases: a resume then has nothing left to run.
            already_exhausted = False
            state_file = args.state_dir / "protocol-state.json" if args.state_dir is not None else None
            if state_file is not None and state_file.is_symlink():
                raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink state file: {state_file}")

            default_target = BUILTIN_PROTOCOL_EXAMPLES / "benign_tcp_target.py" if args.builtin_benign else None
            default_campaign = BUILTIN_PROTOCOL_EXAMPLES / "benign_boofuzz_campaign.py" if args.builtin_benign else None
            target_script = _resolve_script(args.target_script, workspace, default_target)
            campaign_script = _resolve_script(args.campaign, workspace, default_campaign)
            if campaign_script is None:
                raise qa_tools.QAToolError("SCRIPT_MISSING", "Provide --builtin-benign or --campaign")
            script_sha256 = qa_tools.hash_regular_file(campaign_script)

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
                if prev_state.get("script_sha256", script_sha256) != script_sha256:
                    raise qa_tools.QAToolError(
                        "RESUME_MISMATCH",
                        f"Campaign script {campaign_script.name} changed since the state was written "
                        "(its case numbers would no longer mean the same messages)",
                    )
                known_failures, known_dropped = _known_failures(prev_state, state_file)
                index_start = int(prev_state.get("last_case_index", 0)) + 1
                resumed = hb.resumed = True
                already_exhausted = prev_state.get("exhausted") is True

            hb.emit("starting")

            port = args.port
            if port == 0:
                port = _pick_free_port(args.host)
            elif not (1 <= port <= 65535):
                raise qa_tools.QAToolError("BAD_PORT", f"Invalid TCP port: {port}")

            pcap_status = "disabled"
            pcap_path_str = ""
            pcap_file = raw_dir / "capture.pcap"
            pcap_err = raw_dir / "tcpdump.stderr.log"

            target_log = raw_dir / "target.log"
            if target_script is not None and not already_exhausted:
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

            if (args.pcap or args.require_pcap) and not already_exhausted:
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
            db_path = boofuzz_out / DB_NAME
            progress_path = boofuzz_out / PROGRESS_NAME
            def _proto_hb(_elapsed: float) -> None:
                c_count, f_count = 0, 0
                if progress_path.is_file() and not progress_path.is_symlink():
                    try:
                        progress = json.loads(progress_path.read_text(encoding="utf-8"))
                        c_count = int(progress.get("test_case_count", 0))
                        f_count = int(progress.get("failure_count", 0))
                    except (ValueError, OSError):
                        pass
                elif db_path.is_file() and not db_path.is_symlink():
                    try:
                        c_count, f_count, _ = _inspect_boofuzz_db(db_path)
                    except sqlite3.Error:
                        pass
                hb.emit("running", cases=c_count, failures=f_count)

            if already_exhausted:
                # No target, no session: the job ends as completed with 0 cases and exhausted: true.
                rc, timed_out, sig, cancelled = 0, False, None, False
                summary_data = {
                    "status": "ok", "test_case_count": 0, "failure_count": 0, "failing_case_ids": [],
                    "failure_groups": qa_protocol_findings.FailureGroups(args.protocol).export(),
                    "last_case_index": index_start - 1, "exhausted": True,
                }
                print(f"--- campaign already exhausted at case {index_start - 1}: nothing left to run ---",
                      file=log_stream, flush=True)
            else:
                known_path = boofuzz_out / KNOWN_FAILURES_NAME if known_failures else None
                if known_path is not None:
                    qa_tools.write_json(known_path, known_failures)
                campaign_cmd = _session_child_command(
                    campaign=campaign_script,
                    host=args.host,
                    port=port,
                    protocol=args.protocol,
                    mode=args.mode,
                    out_dir=boofuzz_out,
                    index_start=index_start,
                    max_cases=args.max_cases,
                    db_pass_cases=args.db_pass_cases,
                    log_max_bytes=args.log_max_bytes,
                    allow_non_loopback=args.allow_non_loopback,
                    known_failures=known_path,
                )
                session_started = True
                hb.emit("running")
                print(
                    f"--- run boofuzz ({args.protocol} {args.host}:{port}, resumed={resumed}, "
                    f"index_start={index_start}, max_cases={args.max_cases or 'none'}, budget={args.timeout}s) ---",
                    file=log_stream,
                    flush=True,
                )
                rc, timed_out, sig, cancelled = qa_tools.run_managed(
                    campaign_cmd,
                    cwd=boofuzz_out,
                    env=qa_tools.clean_env(raw_dir),
                    timeout=args.timeout,
                    stdout_path=boofuzz_log,
                    cancel_event=cancel_event,
                    heartbeat_cb=heartbeat.guard(_proto_hb) if heartbeat.active else None,
                    heartbeat_interval=args.heartbeat_interval,
                    stop_grace_seconds=SESSION_STOP_GRACE_SECONDS,
                )
                qa_tools.echo_bounded(boofuzz_log, log_stream)
                summary_data = _read_summary(boofuzz_out / SUMMARY_NAME)
            if summary_data.get("error_code"):
                raise qa_tools.QAToolError(
                    str(summary_data["error_code"]), str(summary_data.get("message") or "campaign script failed")
                )
            if timed_out and sig == "SIGKILL":
                raise qa_tools.QAToolError(
                    "BOOFUZZ_STOP_TIMEOUT",
                    f"Boofuzz did not stop within {SESSION_STOP_GRACE_SECONDS:g}s of the end of its time budget "
                    "and was killed",
                )
            if not cancelled and not timed_out and rc != 0:
                raise qa_tools.QAToolError("BOOFUZZ_FAILED", f"Boofuzz campaign failed (exit={rc})")
            if not cancelled and not summary_data:
                raise qa_tools.QAToolError(
                    "BOOFUZZ_FAILED", f"Boofuzz campaign wrote no {SUMMARY_NAME} (exit={rc}, timeout={timed_out})"
                )

            if db_path.is_symlink():
                raise qa_tools.QAToolError("SYMLINK_REJECTED", "Refusing symlink Boofuzz results database")
            try:
                if summary_data:
                    counts = _summary_counts(summary_data, index_start)
                else:
                    # Cancelled before the child wrote its summary: count what the DB holds.
                    counts = _db_counts(db_path, index_start, args.protocol, campaign_script, known_failures)
            except (TypeError, ValueError) as exc:
                source = SUMMARY_NAME if summary_data else DB_NAME
                raise qa_tools.QAToolError("BOOFUZZ_FAILED", f"{source} is malformed: {exc}") from exc
            test_case_count, failure_count = counts["test_case_count"], counts["failure_count"]
            failing_ids, failure_groups = counts["failing_case_ids"], counts["failure_groups"]
            if not db_path.is_file() and test_case_count > 0:
                raise qa_tools.QAToolError("BOOFUZZ_DB_MISSING", f"Boofuzz did not write {DB_NAME}")
            exhausted = bool(summary_data.get("exhausted", False))
            # A resume that finds no case left is the end of the campaign, not an error.
            if not cancelled and test_case_count <= 0 and not (resumed and exhausted):
                raise qa_tools.QAToolError("ZERO_TEST_CASES", "Boofuzz executed zero test cases")

            # Reaching the time budget is the planned end of the campaign, as in qa-native.
            budget_reached = bool(timed_out)
            stop_reason = "cancelled" if cancelled else "completed"
            duration = round(time.monotonic() - started, 3)
            last_case_index = max(index_start - 1, counts["last_case_index"])
            # No liveness check yet: a target that stops accepting connections is only reported here.
            target_unreachable = bool(summary_data.get("target_unreachable", False))
            findings = _campaign_findings(counts, summary_data, args.protocol, f"{args.host}:{port}")
            tool_result.update(summary=writer["summarize"](findings), findings=findings)
            final_hb = {
                "state": stop_reason,
                "test_case_count": test_case_count,
                "failure_count": failure_count,
                "budget_reached": budget_reached,
                "last_case_index": last_case_index,
                "exhausted": exhausted,
                "target_unreachable": target_unreachable,
            }
            known_failures, newly_dropped = qa_protocol_findings.merged_known_keys(known_failures, failure_groups)
            known_dropped += newly_dropped
            if state_file is not None:
                qa_tools.write_json_atomic(
                    state_file,
                    {
                        "schema_version": qa_tools.SCHEMA_VERSION,
                        "protocol": args.protocol,
                        "mode": args.mode,
                        "script_sha256": script_sha256,
                        "last_case_index": max(int(prev_state.get("last_case_index", 0)), last_case_index),
                        "run_count": int(prev_state.get("run_count", 0)) + 1,
                        "last_job_id": args.job_id,
                        "last_stop_reason": stop_reason,
                        # A later --resume of an exhausted campaign ends at once, as completed.
                        "exhausted": exhausted,
                        # A later job counts its cases with several changed fields under these.
                        "known_failures": known_failures,
                        "known_failures_dropped": known_dropped,
                        "updated_at": qa_tools.utc_now(),
                    },
                )
            campaign_record: dict[str, Any] = {
                "schema_version": qa_tools.SCHEMA_VERSION,
                "protocol": args.protocol,
                "target_host": args.host,
                "target_port": port,
                "boofuzz_script": campaign_script.name,
                "script_sha256": script_sha256,
                "boofuzz_version": str(summary_data.get("boofuzz_version") or _pkg_version("boofuzz")),
                "target_startup_command": target_script.name if target_script else "",
                "duration_seconds": duration,
                "planned_seconds": args.timeout,
                "max_cases": args.max_cases,
                "test_case_count": test_case_count,
                "failure_count": failure_count,
                "failing_case_ids": failing_ids,
                "failing_cases": counts["failing_cases"],
                "failing_case_ids_truncated": failure_count > len(failing_ids),
                "failed_check_count": failure_groups["failed_checks"],
                "finding_count": len(findings),
                "finding_limit": qa_protocol_findings.MAX_FINDINGS,
                "failed_checks_beyond_finding_limit": failure_groups["beyond_limit"],
                "known_failures_dropped": known_dropped,
                "sarif_file": SARIF_NAME,
                "error_count": int(summary_data.get("error_count", 0)),
                "index_start": index_start,
                "last_case_index": last_case_index,
                "resumed": resumed,
                "cancelled": cancelled,
                "budget_reached": budget_reached,
                "exhausted": exhausted,
                "forced_stop": bool(summary_data.get("forced_stop", False)),
                "connect_retries": int(summary_data.get("connect_retries", 0)),
                "target_unreachable": target_unreachable,
                "stop_reason": stop_reason,
                "heartbeat_error": heartbeat.error,
                "pcap_status": pcap_status,
                "pcap_path": pcap_path_str,
                "db_file": DB_NAME if db_path.is_file() else "",
                "db_pass_cases": args.db_pass_cases,
                "log_truncated": bool(summary_data.get("log_truncated", False)),
                "replay_command": f"qa-protocol run --protocol {args.protocol} --host {args.host} --port {port}",
            }
            qa_tools.write_json(normalized_dir / "protocol-campaign.json", campaign_record)
            summary_md = "\n".join(
                [
                    "# Protocol Fuzzing Summary",
                    "",
                    f"- Protocol: {args.protocol}",
                    f"- Target: {args.host}:{port}",
                    f"- Campaign script: {campaign_script.name} (sha256 {script_sha256})",
                    f"- Boofuzz: {campaign_record['boofuzz_version']}",
                    f"- Stop reason: {stop_reason}" + (" (time budget reached)" if budget_reached else ""),
                    f"- Resumed: {resumed} (index_start={index_start}, last_case_index={last_case_index})",
                    f"- Test cases: {test_case_count}",
                    f"- Case space exhausted: {exhausted}",
                    f"- Failing cases: {failure_count}",
                    f"- Findings: {len(findings)} (each is a lead, not a confirmed bug)",
                    f"- Target unreachable at the end: {target_unreachable}",
                    f"- Pcap status: {pcap_status}",
                    f"- Duration: {duration}s of {args.timeout}s",
                    *_findings_markdown(findings),
                    "",
                ]
            )
            (report_dir / "protocol-summary.md").write_text(summary_md, encoding="utf-8")
            # Last, and whole or not at all: a job that ends in an error leaves no SARIF file.
            qa_tools.write_json_atomic(normalized_dir / SARIF_NAME, writer["tool_result_to_sarif"](tool_result))
            report["campaign"] = campaign_record
            report["cancelled"] = cancelled
            report["stop_reason"] = stop_reason
            report["target_unreachable"] = target_unreachable
            notes: list[str] = []
            if exhausted:
                notes.append("no case left: the campaign is exhausted")
            if target_unreachable:
                notes.append("target unreachable at the end: it stopped accepting connections")
            report.update(
                status="success",
                exit_code=0,
                message=f"protocol campaign {stop_reason} ({test_case_count} cases, {failure_count} failures, "
                f"pcap={pcap_status})" + "".join(f"; {note}" for note in notes),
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
        if report["status"] != "success" and session_started and not tool_result["findings"]:
            # The job ends in an error, but its session may have found failures first: report them too.
            try:
                counts, findings = _findings_after_an_error(
                    summary_data=summary_data, db_path=db_path, index_start=index_start, protocol=args.protocol,
                    campaign=campaign_script, known=known_failures, target=f"{args.host}:{port}",
                )
            except ValueError as exc:
                report["message"] += f"; failures found before this error could not be read ({exc})"
            else:
                tool_result.update(summary=writer["summarize"](findings), findings=findings)
                final_hb.update({key: counts[key] for key in ("test_case_count", "failure_count")})
        if report["status"] != "success":
            final_hb = {
                **final_hb,
                "state": "error",
                "error_code": report.get("error_code", ""),
                "message": str(report.get("message", ""))[:300],
            }
        state_label = final_hb.pop("state")
        cases = final_hb.pop("test_case_count")
        failures = final_hb.pop("failure_count")
        hb.final(state_label, cases=cases, failures=failures, **final_hb)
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
        # The job log is closed: a later heartbeat failure must not try to log to it.
        hb.writer.log_stream = None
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
    if args.command == "session-child":
        return run_session_child(args)
    try:
        return _run_campaign(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"qa-protocol: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
