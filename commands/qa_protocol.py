"""Entrypoint for Rocky Linux 8 qa-protocol (ID 26: Boofuzz protocol QA).

A campaign script only describes the protocol: it defines ``define_campaign(session, ctx)``, which
adds the messages and their order to a boofuzz ``Session`` that SPT builds. SPT owns the session's
connection, results database, loggers, limits and stop handling, and runs it in a child process
(the internal ``session-child`` command), so every script stops the same way on SIGTERM and at the
end of the time budget.
"""

from __future__ import annotations

import argparse
import functools
import importlib.metadata
import importlib.util
import json
import os
import platform
import re
import runpy
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import command_help  # noqa: E402
import job_answers  # noqa: E402
import job_folder  # noqa: E402
import qa_protocol_findings  # noqa: E402
import qa_protocol_hangs  # noqa: E402
import qa_protocol_memory  # noqa: E402
from qa_protocol_handshake import HANG_SKIP  # noqa: E402
import qa_protocol_record  # noqa: E402
import qa_protocol_replay  # noqa: E402
import qa_protocol_state  # noqa: E402
import qa_protocol_transport  # noqa: E402
import qa_protocol_watch  # noqa: E402
from qa_protocol_transport import TCP, TRANSPORTS, Transport, is_loopback_host  # noqa: E402
import qa_tools  # noqa: E402
import spt_settings  # noqa: E402

BUILTIN_PROTOCOL_EXAMPLES = ROOT / "examples/qa/protocol"
# The SARIF writer that the report conversion job uses too.
SARIF_WRITER = ROOT / "commands/file_jobs/workers/result-normalizers.py"
SARIF_NAME = "protocol-fuzzing.sarif"
RPM_LIST = ROOT / "qa-protocol-rpms.txt"
PIP_LIST = ROOT / "qa-protocol-pip.txt"

# The function a campaign script must define. SPT calls it once with the Session it built.
CAMPAIGN_HOOK = "define_campaign"
# Files the session child writes in the boofuzz output directory.
DB_NAME = "run-boofuzz.db"
SUMMARY_NAME = "campaign-summary.json"
PROGRESS_NAME = "progress.json"
NEWEST_PROBLEMS = 10  # that a heartbeat names
# What the run command writes there for the session child on a resume: failures that earlier jobs reported.
KNOWN_FAILURES_NAME = "known-failures.json"
# What the run command tells the session child about the traffic records and the campaign state.
RECORD_PLAN_NAME = "record-plan.json"
# How SPT and boofuzz number the cases. Raise it when a change here gives a case number another message, such as
# the way a campaign's messages are built: a resume with other numbers must be refused.
CASE_NUMBERING = 1

# Limits. --max-cases 0 means no case limit, and --timeout 0 no end.
MAX_CASES_LIMIT = 1_000_000_000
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
# A target that SPT can't start again gets this long to come back. A campaign without an end would wait forever.
TARGET_WAIT_SECONDS = 600
# A stop this close to the end of the time budget is that of the budget: the session starts a little after it.
BUDGET_END_SECONDS = 2.0
# boofuzz's own words, logged as info, each time it cannot connect to the target and retries.
DEFAULT_CONN_RETRY_TEXT = "Cannot connect to target; retrying."
# boofuzz logs this error when a KeyboardInterrupt (a forced stop) ends its main loop.
BOOFUZZ_INTERRUPT_TEXT = "SIGINT received"
# The fixed starts of boofuzz's own error texts. What follows them can quote the target.
BOOFUZZ_ERROR_TEXTS = (
    "SIGINT received", "Restarting the target failed", "Unexpected exception!",
)
BOOFUZZ_CALLBACK_ERROR = re.compile(r"A custom [A-Za-z0-9_.()]{1,100} callback function raised an uncought error\.")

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


def _pick_free_port(host: str, transport: Transport = TCP) -> int:
    family = socket.AF_INET6 if ":" in host and host != "localhost" else socket.AF_INET
    bind_host = "127.0.0.1" if host.strip().lower() == "localhost" else host
    with socket.socket(family, socket.SOCK_DGRAM if transport.name == "udp" else socket.SOCK_STREAM) as sock:
        sock.bind((bind_host, 0))
        return int(sock.getsockname()[1])


def _wait_for_port(host: str, port: int, timeout: float = 10.0, transport: Transport = TCP) -> str:
    """Empty once the target can be reached, else why it cannot."""
    deadline = time.monotonic() + timeout
    problem: OSError | None = None
    while time.monotonic() < deadline:
        try:
            transport.check(host, port, 0.25)
            return ""
        except OSError as exc:
            problem = exc
            time.sleep(0.1)
    return transport.problem(problem, port) or "nothing answered there"


def _port_answers(host: str, port: int, transport: Transport) -> bool:
    try:
        # Whether something else has the port already. Of a TLS server this does not need the handshake.
        (transport if transport.name == "udp" else TCP).check(host, port, 0.25)
        return True
    except OSError:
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


def _failing_case(item: dict[str, Any]) -> dict[str, Any]:
    case: dict[str, Any] = {"id": str(item.get("id", "")), "name": str(item.get("name", ""))}
    if "evidence" in item:
        error = qa_protocol_findings.evidence_error(item["evidence"])
        if error:
            raise ValueError(error)
        case["evidence"] = item["evidence"]
    if "target_end" in item:
        case["target_end"] = str(item["target_end"])
    return case


def _summary_counts(data: dict[str, Any], index_start: int) -> dict[str, Any]:
    """The counts and checked failure groups of the session child's summary, or ValueError."""
    cases = int(data.get("test_case_count", 0))
    failing_ids = [str(x) for x in data.get("failing_case_ids", [])]
    failures = int(data.get("failure_count", len(failing_ids)))
    lost = ({"connect_retries": data.get("connect_retries", 0), "last_case": data.get("last_sent_case")}
            if data.get("target_unreachable") else None)
    return {
        "test_case_count": cases,
        "failure_count": failures,
        "last_case_index": int(data.get("last_case_index", index_start + cases - 1)),
        "failing_case_ids": failing_ids,
        "failing_cases": [_failing_case(item) for item in data.get("failing_cases", []) if isinstance(item, dict)],
        "failure_groups": qa_protocol_findings.checked_groups(data.get("failure_groups"), failures),
        "target_lost": qa_protocol_findings.checked_target_lost(lost),
        **({"ended_start": int(data["ended_start"])} if "ended_start" in data else {}),
    }


def _db_counts(db_path: Path, index_start: int, protocol: str, campaign: Path, known: list[str]) -> dict[str, Any]:
    """The same counts from boofuzz's DB, for a session child that ended before it wrote its summary."""
    if db_path.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", "Refusing symlink Boofuzz results database")
    cases, failures, failing_ids = _inspect_boofuzz_db(db_path)
    groups = qa_protocol_findings.FailureGroups(protocol, qa_protocol_findings.check_literals(campaign), known)
    failing_cases = _failures_from_db(db_path, groups) if failures else []
    last_case_index = index_start + cases - 1
    # With --db-pass-cases the DB lacks most passing cases. The session's progress file counts all, about once a second.
    try:
        progress = json.loads(db_path.with_name(PROGRESS_NAME).read_text(encoding="utf-8"))
        cases, last_case_index = (max(cases, int(progress["test_case_count"])),
                                  max(last_case_index, int(progress["last_case_index"])))
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return {
        "test_case_count": cases,
        "failure_count": failures,
        "last_case_index": last_case_index,
        "failing_case_ids": failing_ids[:MAX_FAILING_IDS],
        "failing_cases": failing_cases,
        "failure_groups": qa_protocol_findings.checked_groups(groups.export(), failures),
        "target_lost": None,
    }


def _campaign_findings(counts: dict[str, Any], protocol: str, target: str) -> list[dict[str, Any]]:
    findings, lost = qa_protocol_findings.build_findings(counts["failure_groups"], protocol), counts["target_lost"]
    if lost is not None:
        # Not yet a job failure (that needs a liveness check), but a reader of the status, the message or
        # the findings must still see it.
        findings.append(qa_protocol_findings.unreachable_finding(
            protocol, target, lost["connect_retries"], lost["last_case"]))
    return findings


def _no_counts(index_start: int, protocol: str) -> dict[str, Any]:
    return {"test_case_count": 0, "failure_count": 0, "last_case_index": index_start - 1, "failing_case_ids": [],
            "failing_cases": [], "failure_groups": qa_protocol_findings.FailureGroups(protocol).export(),
            "target_lost": None}


def _counts_without_summary(
    state: qa_protocol_record.CampaignState, *, db_path: Path, index_start: int, protocol: str, campaign: Path,
    known: list[str],
) -> dict[str, Any]:
    """The counts of a session child that wrote no usable summary: from the traffic records, else from the DB.

    ValueError when neither can be read, so that the caller can say so.
    """
    reasons = []
    # The DB does not say whether the target was still there.
    lost = {"target_lost": state.block["target_lost"]} if state.block is not None else {}
    if state.block is not None:
        try:
            return state.session_counts()
        except ValueError as exc:
            reasons.append(f"records: {exc}")
    if not db_path.is_file():
        if state.block is not None:
            return {**_no_counts(index_start, protocol), **lost}  # the state says that the session never opened a case
        reasons.append(f"{DB_NAME}: not written")
    else:
        try:
            return {**_db_counts(db_path, index_start, protocol, campaign, known), **lost}
        except (TypeError, ValueError, OSError, sqlite3.Error) as exc:
            reasons.append(f"{DB_NAME}: {exc}")
    raise ValueError("; ".join(reasons))


def _evidence_refs(counts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every reference to the records of a failing case: first the first case of each finding, then the others.

    Before them all, the last case that reached a target that is gone: that is the strongest lead.
    """
    groups = [group["example_cases"] for item in counts for group in item["failure_groups"]["groups"]]
    cases = [
        *(item["target_lost"]["last_case"] or {} for item in counts if item["target_lost"] is not None),
        *(cases[0] for cases in groups if cases),
        *(case for cases in groups for case in cases[1:]),
        *(case for item in counts for case in item["failing_cases"]),
    ]
    return [case["evidence"] for case in cases if "evidence" in case]


def _report_reserve(counts: list[dict[str, Any]]) -> int:
    """About what the reports need that are written after the traffic records: each list is in several of them."""
    return (1 << 20) + 8 * len(json.dumps(counts))


def _error_place(text: str) -> str:
    """What may be shown of an error text: boofuzz's fixed words, the exception's class and where it was raised.

    The message of an exception, and any other text, can quote what the target sent.
    """
    shown = next((start for start in BOOFUZZ_ERROR_TEXTS if text.startswith(start)), "")
    callback = BOOFUZZ_CALLBACK_ERROR.match(text)
    if callback is not None:
        shown = callback[0]
    head, marker, trace = text.partition("Traceback (most recent call last):\n")
    place, name = "", ""
    for line in trace.splitlines() if marker else []:
        frame = re.match(r'  File "([^"]{1,1000})", line ([0-9]+)', line)
        if frame is not None:
            place = f"{Path(frame[1]).name}:{frame[2]}"
        elif line and not line.startswith(" "):
            found = re.match(r"[A-Za-z_][A-Za-z0-9_.]{0,199}(?=:|$)", line)
            name = found[0] if found is not None else ""
            break
    where = " at ".join(filter(None, (name, place)))
    return " ".join(filter(None, (shown or "error text withheld", f"({where})" if where else "")))


def _raised_at(exc: BaseException) -> str:
    """The class of an exception and the line that raised it, without its message."""
    frames = traceback.extract_tb(exc.__traceback__)
    return type(exc).__name__ + (f" at {Path(frames[-1].filename).name}:{frames[-1].lineno}" if frames else "")


def _sarif_writer() -> dict[str, Any]:
    """The shared result writer: tool_result_to_sarif and summarize."""
    if not SARIF_WRITER.is_file():
        raise qa_tools.QAToolError("SARIF_WRITER_MISSING", f"The SARIF writer is not installed: {SARIF_WRITER}")
    return runpy.run_path(str(SARIF_WRITER))


def _start_pcap(host: str, port: int, pcap_path: Path, err_log: Path, transport: Transport) -> subprocess.Popen[bytes] | None:
    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        err_log.write_text("tcpdump not installed\n", encoding="utf-8")
        return None
    iface = "lo" if is_loopback_host(host) else "any"
    err_fh = err_log.open("wb")
    try:
        proc = subprocess.Popen(
            [tcpdump, "-i", iface, "-U", "-w", str(pcap_path), f"{'udp' if transport.name == 'udp' else 'tcp'} port {port}"],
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

    def __init__(self, *, host: str, port: int, protocol: str, mode: str, transport: str = "tcp") -> None:
        self.host = host
        self.port = port
        self.protocol = protocol
        self.mode = mode
        # tcp, udp or tls. Over UDP, a message without an answer is normal for many servers.
        self.transport = transport

    def __repr__(self) -> str:
        return (f"CampaignContext(host={self.host!r}, port={self.port}, protocol={self.protocol!r}, mode={self.mode!r}, "
                f"transport={self.transport!r})")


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
        self, stream: Any, progress_path: Path | None, index_start: int, groups: qa_protocol_findings.FailureGroups,
        store: qa_protocol_record.CampaignStore | None = None,
    ) -> None:
        # The traffic records and the campaign state, when the job keeps them.
        self.store = store
        # Set once boofuzz's Session exists.
        self.session: Any = None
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
        self.failing_cases: list[dict[str, Any]] = []
        self.current_index: int | None = None
        self.current_name = ""
        self.current_sent = False
        self.last_sent: tuple[int, str] | None = None
        self.current_connect_retries = 0
        self.connect_retries = 0
        self.refused_since = 0.0
        # Whether the session ended because the target did not come back.
        self.gave_up = False
        self.case_open = False
        self.in_sleep_step = False
        # Set when a forced stop interrupted the case in flight; that case then does not count.
        self.interrupted_index: int | None = None
        self.forced_stop = False
        self._current_failed = False
        # While log_fail counts the end of a target container: what is known of it (qa_protocol_findings.checked_end).
        self._end: dict[str, Any] | None = None
        # The last start of a target container whose end is counted.
        self.ended_start = 0
        # What watches the target container, when there is one (qa_protocol_watch.TargetWatch).
        self.watch: Any = None
        # Set at the end of a session whose target no longer accepted connections.
        self.target_lost: dict[str, Any] | None = None
        # The last case that a resume need not run again, and whether the latest opened case is one of them.
        self._done_index = index_start - 1
        self._counted = True
        self._approximate = False

    def _line(self, kind: str, text: str, record: int) -> None:
        # Never the text of the check or the error: it can quote what the target sent.
        text = " ".join(text.split())[: self.LINE_CHARS]
        where = f" (record {record})" if record else ""
        print(f"case {self.current_index} {kind}: {text}{where} [{self.current_name}]", file=self._stream, flush=True)

    @property
    def busy(self) -> bool:
        """True while a record or a count is half written. A forced stop waits for it."""
        return self.counting or (self.store is not None and self.store.busy > 0)

    def _stop_for_the_store(self) -> None:
        if self.store is not None and self.store.stop and self.session is not None:
            _request_session_stop(self.session, self.index_start)

    def state_facts(self) -> dict[str, Any]:
        """What a checkpoint says about this job's cases (see CampaignStore)."""
        return {
            "last_case_index": max(0, self._done_index),
            "approximate": self._approximate,
            "opened": self.cases,
            "counted": self._counted,
            "test_case_count": max(0, self.cases - (0 if self._counted else 1)),
            "failure_count": self.failures,
            "failure_groups": self.groups.export(),
            "failing_cases": self.failing_cases,
            "case_keys": self.groups.case_keys(self.cases),
            # As it looks now. The records of a killed job say what followed.
            "target_lost": self.target_lost or (self._loss(None) if self.target_unreachable else None),
            **({"ended_start": self.ended_start} if self.ended_start else {}),
            **({"hangs": self.watch.hangs.export()} if self.watch is not None and self.watch.hangs is not None else {}),
        }

    def _loss(self, last_case: dict[str, Any] | None) -> dict[str, Any]:
        if last_case is None and self.last_sent is not None:
            last_case = {"index": self.last_sent[0], "name": self.last_sent[1][: self.NAME_CHARS]}
        return {"connect_retries": self.connect_retries, "last_case": last_case}

    def lose_target(self) -> None:
        """The session ended because its target was gone. The records show the last case that reached it."""
        self.target_lost = self._loss(self.store.target_lost() if self.store is not None else None)

    def end_case(self) -> None:
        """Close the case in the counts and the records. The next job starts after it only if it really ran."""
        index = self.current_index or 0
        interrupted = self.interrupted_index == index
        self._counted = self.current_sent and not interrupted
        # boofuzz moves its index before it closes a case when it skips the rest of an element.
        reached = max(index, int(getattr(self.session, "total_mutant_index", 0) or 0))
        self._approximate = self._approximate or (self._counted and reached > index)
        self._done_index = max(self._done_index, reached if self._counted else index - 1)
        self.case_open = False
        if self.store is not None:
            verdict = ("interrupted" if interrupted else "fail" if self._current_failed
                       else "pass" if self.current_sent else "not_sent")
            self.store.case_end(verdict, reached + 1 if self._counted else index, self._counted)

    def skip_case(self, index: int) -> None:
        """This case is not run, because it has a value that keeps hanging the target. No later job runs it."""
        self._done_index = max(self._done_index, index)
        self.write_progress()
        self._stop_for_the_store()

    def passed_over(self) -> int:
        """How many earlier cases boofuzz has made again, while it is on the way to the first case of a resumed job."""
        made = int(getattr(self.session, "total_mutant_index", 0) or 0)
        return made if self.current_index is None and made < self.index_start else 0

    def write_progress(self, *, force: bool = False) -> None:
        if self._progress_path is None:
            return
        now = time.monotonic()
        if not force and now < self._next_progress:
            return
        self._next_progress = now + PROGRESS_INTERVAL_SECONDS
        qa_tools.write_json_atomic(
            self._progress_path,
            {"test_case_count": self.cases, "failure_count": self.failures, "case_index": self.current_index,
             "last_case_index": max(0, self._done_index),
             "target_unreachable": self.watch is None and self.target_unreachable,
             "problem_count": len(self.groups), "problems": self.groups.newest(NEWEST_PROBLEMS),
             **({"passed_over": self.passed_over(), "resumes_at": self.index_start} if self.passed_over() else {}),
             "changing": [field[: self.NAME_CHARS] for field in qa_protocol_findings.parse_case_name(self.current_name)[1][:20]],
             **(self.store.progress() if self.store is not None else {}),
             **({"cases_skipped": self.watch.cases_skipped} if self.watch is not None else {})},
        )

    # IFuzzLoggerBackend
    def open_test_case(self, test_case_id: Any, name: Any, index: Any, *args: Any, **kwargs: Any) -> None:
        if self.store is not None:
            # First, so that a checkpoint made here still counts only the cases before this one.
            # A script can have replaced the target's connection since the last case.
            qa_protocol_record.wrap_target(self.session, self.store)
            self.store.case_begin(int(index), str(name))
        self.cases += 1
        self.current_index = int(index)
        self.current_name = str(name)
        self.current_sent = False
        self.current_connect_retries = 0
        self.case_open = True
        self.in_sleep_step = False
        self._current_failed = False
        self._counted = False

    def open_test_step(self, description: Any) -> None:
        # boofuzz sleeps sleep_time in this step, after the case's messages and checks are done.
        self.in_sleep_step = str(description).startswith("Sleep between tests")

    def log_check(self, description: Any) -> None:
        return

    def log_info(self, description: Any) -> None:
        if str(description).startswith(DEFAULT_CONN_RETRY_TEXT):
            self.connect_retries += 1
            self.current_connect_retries += 1
            self._stop_for_the_store()
            now = time.monotonic()
            if self.current_connect_retries == 1:
                self.refused_since = now
            elif self.watch is None and now - self.refused_since >= TARGET_WAIT_SECONDS and self.session is not None:
                self.gave_up = True
                _request_session_stop(self.session, self.index_start)
            self.write_progress()

    def log_pass(self, description: Any = "") -> None:
        return

    def log_recv(self, data: Any) -> None:
        if self.watch is not None and data:
            self.watch.answered()

    def log_send(self, data: Any) -> None:
        self.current_sent = True
        self.last_sent = (self.current_index or 0, self.current_name)
        if self.watch is not None:
            self.watch.sent()

    def target_ended(self, end: dict[str, Any]) -> None:
        """Count the end of the target container: as a failed check of the open case if that is the one unanswered
        case, else as one more failing case that names no message or field."""
        text = qa_protocol_findings.end_text(end)
        # It is why the connects before it failed.
        self.current_connect_retries = 0
        if end["basis"] == "in_flight":
            self._end = end
            try:
                # Through boofuzz, which gives up a field after it failed a few times.
                self.session._fuzz_data_logger.log_fail(text)
            finally:
                self._end, self.ended_start = None, end["start"]
            return
        self.counting = True
        try:
            evidence = self.store.target_end(end) if self.store is not None else None
            self.failures += 1
            if len(self.failing_ids) < MAX_FAILING_IDS:
                case = qa_protocol_record.ended_case(end, evidence)
                self.failing_ids.append(case["id"])
                self.failing_cases.append(case)
            self.groups.add(text, None, end["last_case"], end["last_name"], evidence, end)
            if not end["rule_id"].startswith(qa_protocol_findings.LIVE_RULES):  # that target still runs
                self.ended_start = end["start"]
        finally:
            self.counting = False
        if evidence is not None and self.store is not None:
            self.store.settle_end(evidence)
        self._line("TARGET", f"{text}, last case {end['last_case']}, {end['basis']}", 0)

    def log_fail(self, description: Any = "") -> None:
        self.counting = True
        record = 0
        try:
            evidence = self.store.fail(description, self._end) if self.store is not None else None
            record = evidence["records"][1] if evidence is not None else 0
            listed = False
            if not self._current_failed:
                self._current_failed = True
                self.failures += 1
                if len(self.failing_ids) < MAX_FAILING_IDS and self.current_index is not None:
                    case_id = f"case-{self.current_index:04d}"
                    self.failing_ids.append(case_id)
                    self.failing_cases.append({"id": case_id, "name": self.current_name[: self.NAME_CHARS],
                                               **({"evidence": evidence} if evidence is not None else {})})
                    listed = True
            # By position, and without the reference when there is none: it is not part of a failure's identity.
            listed = bool(self.groups.add(description, self.cases, self.current_index or 0, self.current_name,
                                          *([evidence] if evidence is not None else []),
                                          **({"end": self._end} if self._end is not None else {}))) or listed
            if listed and self.store is not None:
                self.store.keep_case()
        finally:
            self.counting = False
        self._line("FAIL", self.groups.classify(description)[1], record)

    def log_error(self, description: Any) -> None:
        if self.forced_stop and str(description).startswith(BOOFUZZ_INTERRUPT_TEXT):
            # SPT's own forced stop, not an error of the campaign.
            print("boofuzz interrupted by the forced stop", file=self._stream, flush=True)
            return
        self.errors += 1
        self._line("ERROR", _error_place(str(description)),
                   self.store.log_error(description) if self.store is not None else 0)

    def close_test_case(self) -> None:
        self.end_case()
        self.write_progress()
        self._stop_for_the_store()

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
            return 0, self._done_index
        if self.current_sent and self.interrupted_index != self.current_index:
            last = max(self.current_index, int(getattr(session, "total_mutant_index", 0) or 0))
            if self.watch is not None and not self.case_open:
                # The session can end while the target is replaced for a case that boofuzz already numbered.
                last = self._done_index
        else:
            cases -= 1
            last = self.current_index - 1
            if self.watch is not None and self.watch.cases_skipped:
                last = max(last, self._done_index)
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


def _target_gone(connection: Any, stopped_after: float | None, budget: float) -> bool:
    """Whether a UDP target ended, for the end of a session: no later connection tells whether the last case did it.

    stopped_after: when the session was told to stop. Before its budget was used up that was a person, whose Ctrl-C can have
    ended a target of their own too. Then only a refused message counts.
    """
    if not isinstance(connection, qa_protocol_transport.UDPConnection):
        return False
    return connection.refused if stopped_after is not None and stopped_after < budget - BUDGET_END_SECONDS else connection.gone()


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


class _NoLog:
    """In the place of boofuzz's loggers while SPT sends the campaign's own messages: they are no case."""

    def __getattr__(self, name: str) -> Any:
        return lambda *_args, **_kwargs: None


def _normal_messages(session: Any, boofuzz: Any) -> Iterator[tuple[str, Callable[[], bool]]]:
    """Each message of the campaign with nothing in it changed: (its path, what sends it and those that lead to it, and says
    whether that worked)."""
    from boofuzz.mutation_context import MutationContext  # noqa: PLC0415 - only the session child needs boofuzz

    def _sender(path: list[Any]) -> Callable[[], bool]:
        def _send() -> bool:
            target, logger = session.targets[0], session._fuzz_data_logger
            quiet = _NoLog()
            session._fuzz_data_logger = quiet
            target.set_fuzz_data_logger(quiet)
            try:
                target.open()
                session._pre_send(target)  # as before each case: it can hold a login
                context = MutationContext(message_path=path, mutations={})
                for edge in path:
                    node = session.nodes[edge.dst]
                    context.protocol_session = boofuzz.ProtocolSession(previous_message=session.nodes[edge.src], current_message=node)
                    data = session._callback_current_node(node=node, edge=edge, test_case_context=context.protocol_session)
                    session.transmit_normal(target, node, edge, callback_data=data, mutation_context=context)
                return True
            except Exception:  # noqa: BLE001 - only what it does to the target counts here, and the state checks ask for that
                return False
            finally:
                target.close()
                session._fuzz_data_logger = logger
                target.set_fuzz_data_logger(logger)

        return _send

    for path in session._iterate_protocol_message_paths():
        yield session._message_path_to_str(path), _sender(list(path))


def _say_the_way_to_the_first_case(session: Any, tracker: _CaseTracker) -> None:
    """boofuzz makes every case before the first one of a resumed campaign too, without sending it. After millions of
    cases that takes minutes, in which it says nothing."""
    run = getattr(session, "_main_fuzz_loop", None)
    if tracker.index_start <= 1 or run is None:
        return

    def _counted(cases: Any) -> Any:
        for number, case in enumerate(cases):
            if number % 1000 == 0 and session.total_mutant_index < tracker.index_start:
                tracker.write_progress()
            yield case

    session._main_fuzz_loop = lambda cases: run(_counted(cases))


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
        "fuzzing_seconds": 0.0,
        "log_truncated": False,
    }
    stop = {"requested": False, "forced": False}
    began, stopped_after = time.monotonic(), None  # type: float, float | None
    lost = {"connection": False}
    holder: dict[str, Any] = {}
    store: qa_protocol_record.CampaignStore | None = None

    def _force_stop(_signum: int = 0, _frame: Any = None) -> None:
        # The case in flight outlived STOP_FORCE_SECONDS (a long sleep_time, receive timeout or restart
        # sleep): interrupt it. boofuzz closes its DB in its own finally block.
        signal.setitimer(signal.ITIMER_REAL, 0)
        if (holder.get("tracker") is not None and holder["tracker"].busy) or (store is not None and store.busy):
            # A failure is being counted or a record is being written: an interruption would leave half of it.
            signal.signal(signal.SIGALRM, _force_stop)
            signal.setitimer(signal.ITIMER_REAL, 0.02)
            return
        stop["forced"] = True
        if holder.get("tracker") is not None:
            holder["tracker"].force_stop()
        raise KeyboardInterrupt

    def _on_stop(_signum: int, _frame: Any) -> None:
        nonlocal stopped_after
        if stop["requested"]:
            _force_stop()  # a second signal: stop now
            return  # only when a failure is being counted: the retry is already set
        stop["requested"], stopped_after = True, time.monotonic() - began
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
    if args.parent_pid:
        qa_protocol_record.stop_with_parent(args.parent_pid)
    tracker: Any = None
    session: Any = None
    connection: Any = None
    try:
        try:
            # The run command checks this too; session-child can also be started directly.
            if not args.allow_non_loopback and not is_loopback_host(args.host):
                raise CampaignError(
                    "LOCAL_TARGET_ONLY", f"Refusing non-loopback host {args.host!r} without --allow-non-loopback"
                )
            try:
                import boofuzz  # noqa: PLC0415 - only the session child needs boofuzz

                # These import boofuzz at module load, so keep them here with it, not at the top of the file,
                # where the offline unit tests import qa_protocol without boofuzz installed.
                import qa_protocol_boundary  # noqa: PLC0415
                import qa_protocol_fields  # noqa: PLC0415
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
            try:
                checks = qa_protocol_state.checked(getattr(module, "STATE_CHECKS", None))
            except ValueError as exc:
                raise CampaignError("CAMPAIGN_OPTION_INVALID", str(exc)) from exc
            if checks and session_options.get("reuse_target_connection"):
                raise CampaignError("CAMPAIGN_OPTION_INVALID", "STATE_CHECKS need connections of their own, so they do not work with "
                                    "SESSION_OPTIONS reuse_target_connection")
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
            if args.record_plan is not None:
                try:
                    store = qa_protocol_record.store_from_plan(args.record_plan)
                except qa_tools.QAToolError as exc:
                    raise CampaignError(exc.code, str(exc)) from exc
            tracker = _make_case_logger(boofuzz.IFuzzLoggerBackend)(
                sys.stdout, out_dir / PROGRESS_NAME, index_start, groups, store
            )
            holder["tracker"] = tracker
            transport = Transport(args.transport, args.tls_server_name)
            connection = qa_protocol_transport.connection(
                boofuzz, transport, args.host, args.port, {**DEFAULT_CONNECTION_SETTINGS, **connection_options}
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
            holder["session"] = tracker.session = session
            if stop["requested"]:
                _request_session_stop(session, index_start)

            def _no_fuzz(*_a: Any, **_k: Any) -> None:
                raise CampaignError("CAMPAIGN_SCRIPT_ERROR",
                                    f"{CAMPAIGN_HOOK} must not call session.fuzz(); SPT runs the session")

            session.fuzz = _no_fuzz
            ctx = CampaignContext(host=args.host, port=args.port, protocol=args.protocol, mode=args.mode,
                                  transport=args.transport)
            qa_protocol_fields.install(ctx)
            try:
                hook(session, ctx)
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
            # A length-prefixed field written as s_size + s_string can never render an empty, oversized or
            # mismatched length, so it misses the cases that break most parsers. Warn, and name it, so the gap
            # is not silent; ctx.text(...) covers it.
            unhelpered = qa_protocol_fields.unhelpered_length_prefixes(session)
            if unhelpered:
                summary.setdefault("warnings", []).extend(
                    f"length-prefixed field {name!r} uses s_size + s_string, so it misses the empty, oversized "
                    f"and length/content-mismatch cases; use ctx.text(...) for boundary coverage" for name in unhelpered)
                for name in unhelpered:
                    print(f"CAMPAIGN WARNING: length-prefixed field {name!r} uses s_size + s_string, so it misses "
                          f"the empty, oversized and length/content-mismatch cases; use ctx.text(...) for boundary "
                          f"coverage", file=sys.stderr, flush=True)
            if checks and args.target_container is None:
                summary["state_checks"] = {"active": False, "messages_untried": 0, "checks": {}}
            elif args.target_container is not None:
                qa_protocol_watch.TargetWatch(
                    qa_protocol_watch.TargetClient(args.target_container, transport), tracker, session, store, args.port,
                    lambda: stop["requested"], qa_protocol_state.Checks(
                        checks, args.port, connection_options.get("recv_timeout", DEFAULT_CONNECTION_SETTINGS["recv_timeout"]),
                        store if store is not None and store.recording else None, out_dir, transport) if checks else None).install()
            _watch_connection_failures(session, boofuzz, lost)
            _say_the_way_to_the_first_case(session, tracker)
            if store is not None and not stop["requested"]:
                store.facts = tracker.state_facts
                qa_protocol_record.label_traffic(session, store)
                qa_protocol_record.wrap_target(session, store)
                try:
                    store.begin()
                except qa_tools.QAToolError as exc:
                    raise CampaignError(exc.code, str(exc)) from exc
            if not stop["requested"]:
                if tracker.watch is not None:
                    tracker.watch.normal = lambda: _normal_messages(session, boofuzz)
                    try:
                        tracker.watch.begin(_normal_messages(session, boofuzz), qa_protocol_state.NORMAL_SHARE * qa_tools.seconds_allowed(args.timeout))
                    except qa_tools.QAToolError as exc:
                        raise CampaignError(exc.code, str(exc)) from exc
                print(f"--- fuzzing from case {index_start} to {index_end or 'the end'} ---", flush=True)
                fuzzing_since = time.monotonic()
                try:
                    qa_protocol_boundary.fuzz(session, boundary_first=args.boundary_first == "on")
                    if tracker.watch is not None and not stop["requested"]:
                        tracker.watch.finish(False)
                except KeyboardInterrupt:
                    stop["requested"] = True
                except qa_protocol_transport.UnusableTargetError as exc:
                    raise CampaignError("TARGET_UNUSABLE", f"No {transport.name} connection to {args.host}:{args.port} is possible: {exc}") from exc
                except qa_tools.QAToolError as exc:
                    # Only SPT's own text: the target container could not be replaced.
                    raise CampaignError(exc.code, str(exc)) from exc
                except Exception as exc:  # noqa: BLE001 - reported in the summary
                    # Where it was raised, not its message: that can quote what the target sent.
                    print("".join(traceback.format_tb(exc.__traceback__)), file=sys.stderr)
                    record = store.log_error(f"{type(exc).__name__}: {exc}") if store is not None else 0
                    raise CampaignError("BOOFUZZ_ERROR", f"boofuzz stopped: {_raised_at(exc)}"
                                        + (f"; record {record} of the traffic records has its message" if record else "")
                                        ) from exc
                finally:
                    summary["fuzzing_seconds"] = round(time.monotonic() - fuzzing_since, 3)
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
        if tracker is not None and tracker.case_open:
            tracker.end_case()
        if summary["status"] == "ok" and stop["requested"] and tracker is not None and tracker.watch is not None:
            tracker.watch.finish(True)
        # A watch knows more.
        if tracker is not None and (tracker.target_unreachable or lost["connection"]
                                    or (tracker.watch is None and _target_gone(connection, stopped_after, qa_tools.seconds_allowed(args.timeout)))):
            tracker.lose_target()
        if store is not None:
            store.finish()
            summary["recording"] = {
                **store.counts, "connection_class": store.connection_class, "stopped": store.stop or store.full,
                "campaign_stopped": bool(store.stop), "error": store.error, **store.progress(),
            }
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
                target_unreachable=tracker.target_lost is not None,
                gave_up_on_target=tracker.gave_up,
            )
            last_case = tracker.target_lost["last_case"] if tracker.target_lost is not None else None
            if last_case is not None:
                summary["last_sent_case"] = last_case
            if tracker.watch is not None:
                summary.update(ended_start=tracker.ended_start, target_seen=tracker.watch.seen(),
                               cases_skipped=tracker.watch.cases_skipped)
                if tracker.watch.checks is not None:
                    summary["state_checks"] = {"active": True, "messages_untried": tracker.watch.checks.messages_untried,
                                               "checks": tracker.watch.checks.facts}
                if tracker.watch.judge.facts["limit_mb"]:
                    summary["target_memory"] = tracker.watch.judge.facts
                if tracker.watch.hangs is not None:
                    summary["hangs"] = tracker.watch.hangs.export()
            tracker.write_progress(force=True)
            summary["passed_over"] = tracker.passed_over()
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
            and not (tracker is not None and tracker.gave_up)
            and not (store is not None and store.stop)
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
    record_plan: Path | None = None,
    parent_pid: int = 0,
    target_container: Path | None = None,
    transport: Transport = TCP,
    timeout: int = 45,
    boundary_first: bool = True,
) -> list[str]:
    return [
        sys.executable, "-I", "-B", str(Path(__file__).resolve()), "session-child",
        "--campaign", str(campaign), "--host", host, "--port", str(port), "--protocol", protocol,
        "--transport", transport.name, "--mode", mode, "--out", str(out_dir), "--index-start", str(index_start),
        "--max-cases", str(max_cases), "--db-pass-cases", str(db_pass_cases), "--log-max-bytes", str(log_max_bytes),
        *([f"--tls-server-name={transport.server_name}"] if transport.server_name else []),
        *(["--allow-non-loopback"] if allow_non_loopback else []),
        *(["--known-failures", str(known_failures)] if known_failures is not None else []),
        *(["--record-plan", str(record_plan)] if record_plan is not None else []),
        *(["--parent-pid", str(parent_pid)] if parent_pid else []),
        *(["--target-container", str(target_container)] if target_container is not None else []),
        "--timeout", str(timeout),
        "--boundary-first", "on" if boundary_first else "off",
    ]


# --------------------------------------------------------------------------------------------------
# The run command.
# --------------------------------------------------------------------------------------------------


IN_IMAGE = functools.partial(command_help.in_image, "qa-protocol")
SAMPLE = "/opt/spt/examples/qa/protocol"
# What the help of each command has beside its options. tests/commands.toml has the files of these calls.
USE: dict[str, dict[str, Any]] = {
    "": {"guide": "docs/images/qa-protocol.md", "image": True,
         "calls": [(IN_IMAGE(f"run --campaign {SAMPLE}/campaign_template.py --target-script {SAMPLE}/stateful_target.py --timeout 20", command_help.IN_OUT),
                    "Try it: fuzz a sample server with a planted bug, both from the image")],
         "epilog": "To fuzz a server of your own in its own container, start commands/qa_protocol_target.py on the machine itself, from SPT's folder. It starts this image, the server, and a new server after each crash.",
         "then": "python3.12 commands/qa_protocol_target.py run --help"},
    "doctor": {"guide": "docs/images/qa-protocol.md", "calls": [(IN_IMAGE("doctor", makes=""), "Which tools are in the image, and whether each answers")],
               "then": "run has a sample campaign and a sample server to try."},
    "run": {"guide": "docs/tasks/qa-rocky8.md",
            "description": "Send a server odd messages, field by field, and keep each one that it answers wrongly or dies of.",
            "calls": [(IN_IMAGE(f"run --campaign {SAMPLE}/campaign_template.py --target-script {SAMPLE}/stateful_target.py --timeout 20", command_help.IN_OUT),
                       "The sample campaign and server of the image"),
                      (IN_IMAGE("run --campaign campaign.py --target-script server.py --timeout 20", command_help.IN_OUT), "Your own campaign, and a server that is a Python script"),
                      (IN_IMAGE("run --builtin-benign --max-cases 20", command_help.IN_OUT), "A small server of SPT's own, to see that the image works. One finding is right")],
            "parts": {"The messages, and the server": ["--campaign", "--target-script", "--builtin-benign", "--mode", "--protocol"],
                      "Where the server is": ["--host", "--port", "--transport", "--tls-server-name", "--allow-non-loopback"],
                      "How long, and in which order": ["--timeout", "--max-cases", "--boundary-first"], "To go on later": ["--state-dir", "--resume"],
                      "What is kept": ["--record", "--record-max-bytes", "--record-artifact-max-bytes", "--db-pass-cases", "--log-max-bytes", "--pcap", "--require-pcap"],
                      "Folders and files": ["--workspace", "--artifacts-dir", "--heartbeat-file", "--heartbeat-interval", "--settings"]},
            "meant": {"--time": "--timeout", "--duration": "--timeout", "--script": "--campaign", "--target": "--target-script", "--output": "--artifacts-dir", "--state": "--state-dir"},
            "then": "results/protocol-fuzzing/reports in the output folder has the summary. The exit code does not say whether something was found."},
    "replay": {"guide": "docs/tasks/qa-rocky8.md", "description": "Send the messages of each finding again. Only commands/qa_protocol_target.py replay starts this, because each try needs a new server.",
               "calls": [("python3.12 commands/qa_protocol_target.py replay -- docker run our-server:latest", "On the machine itself, not in the image")],
               "parts": {"Which findings, and how": ["--finding", "--attempts", "--settle-seconds", "--pace"], "How long": ["--timeout", "--heartbeat-interval"]},
               "then": "python3.12 commands/qa_protocol_target.py replay --help"},
    "records": {"guide": "docs/tasks/qa-rocky8.md",
                "calls": [(IN_IMAGE("records --file /job/results/protocol-fuzzing/raw/segments/cases.spr", '-v "$PWD/results:/job:ro"', makes=""), "Every message of this file, one JSON object each")],
                "parts": {"Which messages": ["--file", "--case"], "What of them": ["--hex"]},
                "then": "python3.12 commands/qa_protocol_target.py replay sends those of a finding again."},
}


def parser_and_settings() -> tuple[argparse.ArgumentParser, dict[str, spt_settings.Section]]:
    """The parser, and the settings of run and of replay, which spt.toml can have too."""
    parser = job_answers.Parser(
        prog="qa_protocol.py",
        description="Fuzz a server over the network with Boofuzz, and watch what it does.",
        allow_abbrev=False,
        **USE[""],
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("doctor", help="Say which tools are here, and whether they work", **USE["doctor"])

    run = subparsers.add_parser("run", help="Send a server odd messages, field by field", **USE["run"])
    run.add_argument("--protocol", default="spt-line", help="A name for the protocol, for the reports")
    run.add_argument("--host", default="127.0.0.1", help="Where the server is")
    run.add_argument("--port", type=int, default=0, help="Its port (default 0: a free one, which the server script gets)")
    run.add_argument("--allow-non-loopback", action="store_true", help="Allow a --host that is another machine")
    run.add_argument("--builtin-benign", action="store_true", help="Fuzz a small server of SPT's own that has no bug")
    run.add_argument("--mode", choices=["fault", "clean"], default="fault",
                     help="Passed to the campaign script as ctx.mode (the built-in campaign uses it)")
    run.add_argument("--target-script", type=Path, default=None, help="A Python script that is the server. It is started, and again after each crash")
    run.add_argument("--campaign", type=Path, default=None,
                     help=f"Campaign script that defines {CAMPAIGN_HOOK}(session, ctx)")
    run.add_argument("--max-cases", type=int, default=0,
                     help=f"End the campaign after this many test cases (default 0: no such limit; at most {MAX_CASES_LIMIT})")
    run.add_argument("--timeout", type=spt_settings.seconds, default=qa_tools.NO_LIMIT, metavar="TIME",
                     help="End the campaign after this time (default 0: it runs until you stop it or no case is left)")
    run.add_argument("--db-pass-cases", type=int, default=100,
                     help="Keep only this many passing cases before each failure in the boofuzz DB "
                     "(default 100; 0 keeps all, which can take 20 GB a day)")
    run.add_argument("--log-max-bytes", type=int, default=DEFAULT_LOG_MAX_BYTES,
                     help="Cap on the campaign's own log (raw/boofuzz.log), in characters (default %(default)s)")
    run.add_argument("--transport", choices=TRANSPORTS, default="tcp",
                     help="How the target is reached. tls: the messages go inside a TLS connection (default tcp)")
    run.add_argument("--tls-server-name", default="", metavar="NAME", help="The server name that TLS asks for (SNI; default: none)")
    run.add_argument("--pcap", action="store_true", help="Try to keep the packets in a pcap file too")
    run.add_argument("--require-pcap", action="store_true", help="Fail if that is not possible")
    run.add_argument("--state-dir", type=Path, default=None, help="Folder that keeps the campaign, so that it can go on later (default: none, and it cannot)")
    run.add_argument("--resume", action="store_true", help="Go on with the campaign in --state-dir")
    run.add_argument("--record", choices=["on", "off"], default="on",
                     help="Record every message that is sent and received (default on)")
    run.add_argument("--boundary-first", choices=["on", "off"], default="on",
                     help="Try every field's extreme values (empty/0/min/max/oversized) first, before the ordinary campaign (default on)")
    run.add_argument("--record-max-bytes", type=int, default=qa_protocol_record.DEFAULT_MAX_BYTES,
                     help="Limit on the traffic records kept in --state-dir (default %(default)s, 8 GiB)")
    run.add_argument("--record-artifact-max-bytes", type=int, default=qa_protocol_record.DEFAULT_ARTIFACT_MAX_BYTES,
                     help="Limit on the traffic records in this job's artifacts, raw/segments (default %(default)s, 256 MiB)")
    run.add_argument("--heartbeat-file", type=Path, default=None, help="Also write the progress as JSON lines into this file (default: only heartbeat.json in the output folder)")
    run.add_argument("--heartbeat-interval", type=spt_settings.exact_seconds, default=5.0, metavar="TIME",
                     help="How often the progress files are written (default 5s)")
    spt_settings.add_option(run)
    run.add_argument("--workspace", type=Path, default=None, help="Where the files named here are, if their names do not begin with / (default: /workspace)")
    run.add_argument("--artifacts-dir", type=Path, default=None, help="Where the results go. Older ones in it move to earlier/ (default: /artifacts)")
    # Set by qa_protocol_target.py, the host command that runs the target's container: where they meet.
    run.add_argument("--target-container", type=Path, default=None, help=argparse.SUPPRESS)

    replay = subparsers.add_parser("replay", help="Send the findings of a job again (qa_protocol_target.py replay starts it)", **USE["replay"],
                                   allow_abbrev=False)
    replay.add_argument("--finding", action="append", default=[], metavar="ID",
                        help="Only the finding with this ID or fingerprint. Can be given more than once (default: all)")
    replay.add_argument("--attempts", type=int, default=3, help="How often a finding is tried, each time with a new target (default 3)")
    replay.add_argument("--settle-seconds", type=spt_settings.exact_seconds, default=5.0, metavar="TIME",
                        help="How long a target gets after the last message to show a late effect (default 5s)")
    replay.add_argument("--pace", choices=["fast", "recorded"], default="fast",
                        help="When to send the next message. fast: as soon as the last answer came. recorded: keep the campaign's pauses")
    replay.add_argument("--timeout", type=spt_settings.seconds, default=qa_tools.NO_LIMIT, metavar="TIME",
                        help="End the replay after this time (default 0: it tries every finding). Findings after it are not_run")
    replay.add_argument("--heartbeat-interval", type=spt_settings.exact_seconds, default=5.0, metavar="TIME",
                        help="How often the progress files are written (default 5s)")
    replay.add_argument("--port", type=int, required=True, help=argparse.SUPPRESS)
    replay.add_argument("--protocol", required=True, help=argparse.SUPPRESS)
    replay.add_argument("--transport", choices=TRANSPORTS, default="tcp", help=argparse.SUPPRESS)
    replay.add_argument("--tls-server-name", default="", help=argparse.SUPPRESS)
    for option in ("--from-job", "--target-container"):
        replay.add_argument(option, type=Path, required=True, help=argparse.SUPPRESS)
    for option in ("--from-state-dir", "--heartbeat-file"):
        replay.add_argument(option, type=Path, default=None, help=argparse.SUPPRESS)
    replay.add_argument("--artifacts-dir", type=Path, default=Path(os.environ.get("ARTIFACTS_DIR", "/artifacts")), help=argparse.SUPPRESS)

    # No abbreviations: a flag the run command passes under another name must fail, not match a prefix.
    child = subparsers.add_parser("session-child", help=argparse.SUPPRESS,
                                  allow_abbrev=False)
    child.add_argument("--campaign", type=Path, required=True)
    child.add_argument("--host", required=True)
    child.add_argument("--port", type=int, required=True)
    child.add_argument("--protocol", default="spt-line")
    child.add_argument("--transport", choices=TRANSPORTS, default="tcp")
    child.add_argument("--tls-server-name", default="")
    child.add_argument("--mode", default="fault")
    child.add_argument("--out", type=Path, required=True)
    child.add_argument("--index-start", type=int, default=1)
    child.add_argument("--max-cases", type=int, default=0)
    child.add_argument("--db-pass-cases", type=int, default=0)
    child.add_argument("--log-max-bytes", type=int, default=DEFAULT_LOG_MAX_BYTES)
    child.add_argument("--allow-non-loopback", action="store_true")
    child.add_argument("--known-failures", type=Path, default=None)
    child.add_argument("--record-plan", type=Path, default=None)
    child.add_argument("--parent-pid", type=int, default=0)
    child.add_argument("--target-container", type=Path, default=None)
    child.add_argument("--timeout", type=int, default=qa_tools.NO_LIMIT, help="The time budget of the campaign. The session does not end itself")
    child.add_argument("--boundary-first", choices=["on", "off"], default="on")

    records = subparsers.add_parser("records", help="List the recorded messages of one .spr file as JSON lines", **USE["records"],
                                    allow_abbrev=False)
    records.add_argument("--file", type=Path, required=True, help="A .spr file, such as of raw/segments")
    records.add_argument("--case", type=int, default=None, help="Only the records of this case number")
    records.add_argument("--hex", action="store_true",
                         help="Also print the bytes and texts. They hold whatever was exchanged, credentials included")

    return parser, {"run": spt_settings.Section("protocol", run, (
        "timeout", "max-cases", "boundary-first", "record", "record-max-bytes", "record-artifact-max-bytes", "db-pass-cases",
        "log-max-bytes", "heartbeat-interval")),
        # Read by qa_protocol_target.py alone, which hands them on as options.
        "replay": spt_settings.Section("protocol-replay", replay, ("timeout", "attempts", "settle-seconds", "pace", "heartbeat-interval"))}


def _workspace(args: argparse.Namespace) -> Path:
    return args.workspace if args.workspace is not None else Path(os.environ.get("WORKSPACE", "/workspace"))


def _parse_args(argv: list[str] | None = None, about: Callable[[argparse.ArgumentParser], None] = lambda parser: None) -> argparse.Namespace:
    parser, sections = parser_and_settings()
    about(parser)
    args = spt_settings.parse(parser, argv, {"run": sections["run"]}, folder=_workspace)
    args.job_id = job_folder.job_id()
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
        "limits": {"max_cases": MAX_CASES_LIMIT, "timeout_seconds": qa_tools.NO_LIMIT},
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
    """A table of the findings, and below it what each of them says. The rows of both have the same numbers."""
    if not findings:
        return []
    shown = findings[:MAX_SUMMARY_FINDINGS]
    lines = ["", f"## Findings: {len(findings)}", "", *qa_tools.markdown_table(
        ("No.", "Times", "Severity", "Problem", "Message", "Changed field"),
        [(str(number), str(item.get("occurrences", 1)), item["severity"], item["title"], item.get("message_path") or "not known",
          ", ".join(item.get("fields") or ()) or "not known") for number, item in enumerate(shown, 1)])]
    if len(findings) > len(shown):
        lines += ["", f"{len(findings) - len(shown)} more findings are in tool-result.json."]
    lines += ["", "Each one is a lead, not a confirmed bug. Replay the job to see which ones come back.", ""]
    return lines + [f"{number}. {item['id']}: {item['message']}" for number, item in enumerate(shown, 1)]


def _validate_run_args(args: argparse.Namespace) -> None:
    if not args.allow_non_loopback and not is_loopback_host(args.host):
        raise qa_tools.QAToolError(
            "LOCAL_TARGET_ONLY",
            f"Refusing non-loopback host {args.host!r} without --allow-non-loopback",
        )
    if args.transport != "tcp" and args.builtin_benign:
        raise qa_tools.QAToolError("TRANSPORT_CONFLICT", "--builtin-benign has a TCP target. Leave out --transport")
    if args.tls_server_name and args.transport != "tls":
        raise qa_tools.QAToolError("TRANSPORT_CONFLICT", "--tls-server-name needs --transport tls")
    if args.target_container is not None:
        refused = [option for option, used in (
            ("--host", args.host != qa_protocol_watch.HOST), ("--port 0", not args.port),
            ("--target-script", args.target_script is not None), ("--builtin-benign", args.builtin_benign),
            ("--allow-non-loopback", args.allow_non_loopback), ("--pcap", args.pcap), ("--require-pcap", args.require_pcap)) if used]
        if refused:
            raise qa_tools.QAToolError("TARGET_OPTION_CONFLICT", f"With a target container, SPT connects to {qa_protocol_watch.HOST} "
                                       f"at the port that --port names, and it cannot capture packets. Leave out: {', '.join(refused)}")
    if args.max_cases < 0 or args.max_cases > MAX_CASES_LIMIT:
        raise qa_tools.QAToolError("BAD_MAX_CASES", f"--max-cases must be between 0 (no limit) and {MAX_CASES_LIMIT}")
    qa_tools.check_timeout(args.timeout)
    if args.db_pass_cases < 0:
        raise qa_tools.QAToolError("BAD_DB_PASS_CASES", "--db-pass-cases must be 0 or more")
    low, high = LOG_MAX_BYTES_RANGE
    if not low <= args.log_max_bytes <= high:
        raise qa_tools.QAToolError("BAD_LOG_MAX_BYTES", f"--log-max-bytes must be between {low} and {high}")
    for option, value, (low, high) in (
        ("--record-max-bytes", args.record_max_bytes, qa_protocol_record.MAX_BYTES_RANGE),
        ("--record-artifact-max-bytes", args.record_artifact_max_bytes, qa_protocol_record.ARTIFACT_MAX_BYTES_RANGE),
    ):
        if not low <= value <= high:
            raise qa_tools.QAToolError("BAD_RECORD_LIMIT", f"{option} must be between {low} and {high}")
    if args.heartbeat_interval < 0.5:
        raise qa_tools.QAToolError("BAD_HEARTBEAT_INTERVAL", "--heartbeat-interval must be >= 0.5")
    if args.resume and args.state_dir is None:
        raise qa_tools.QAToolError("RESUME_REQUIRES_STATE_DIR", "--resume requires --state-dir")
    if args.heartbeat_file is not None and args.heartbeat_file.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink heartbeat file: {args.heartbeat_file}")
    if args.state_dir is not None:
        qa_tools.prepare_state_dir(args.state_dir, resume=args.resume)


def engine_text(version: str, *, boundary_first: bool, own_container: bool) -> str:
    """What the fuzzer is, for the person who starts it: whose work it is, and what SPT adds."""
    lines = [f"The fuzzer is boofuzz {version}, an open source protocol fuzzer. It makes wrong messages from the ones in your script.",
             f"SPT runs it, {'tries extreme values first ' if boundary_first else ''}and sorts what fails into findings."]
    if own_container:
        lines.append("SPT also notices crashes and hangs of your program, starts it again after one, and can replay what it found.")
    return "\n".join(lines)


class _JobHeartbeat:
    """The job's heartbeat lines, of which exactly one final line ends every exit path."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.writer = qa_tools.HeartbeatWriter(
            args.heartbeat_file,
            {"job_id": args.job_id, "tool": "protocol-fuzzing", "protocol": args.protocol, "planned_seconds": args.timeout,
             **({"planned_cases": args.max_cases} if getattr(args, "max_cases", 0) else {})},
            # With a target in a container of its own, qa_protocol_target.py has the dashboard.
            progress=qa_tools.campaign_progress() if args.command == "run" and args.target_container is None else qa_tools.Progress(),
        )
        self.ending = self.writer.ending = qa_tools.Ending()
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

    def start(self, text: str, planned: float) -> None:
        """Tell the person who waits what starts now."""
        if self.writer.progress is not None:
            self.writer.progress.start(text, planned)

    def final(self, state: str, cases: int = 0, failures: int = 0, **extra: Any) -> None:
        if self.final_sent:
            return
        self.final_sent = True
        self.emit(state, cases, failures, **extra)


def _target_start(target_script: Path | None, port: int, *, was_open: bool = False, exited: bool = False,
                  ready_at: str = "", transport: Transport = TCP) -> dict[str, Any]:
    """What a segment says about the start of its target. Clean only when SPT saw a new process take the port."""
    reason = (qa_protocol_record.EXTERNAL if target_script is None else "port_already_open" if was_open
              else "exited_before_ready" if exited else "started_by_spt")
    return {
        "state": "clean" if reason == "started_by_spt" else "unknown",
        "reason": reason,
        "port": port,
        "at": qa_tools.utc_now(),
        "target_sha256": qa_tools.hash_regular_file(target_script) if target_script is not None else "",
        "probes": transport.probes(ready_at) if ready_at else [],
    }


def _recording_record(state: qa_protocol_record.CampaignState, child: dict[str, Any], copied: dict[str, Any]) -> dict[str, Any]:
    """The recording object of the campaign record: what was recorded, kept, dropped and copied."""
    segments = state.doc["segments"]
    latest = segments[-1] if segments else None
    stopped = str(child.get("stopped", ""))
    return {
        "enabled": state.recording,
        "format": qa_protocol_record.FORMAT,
        "scope": "session-target",
        "connection_class": str(child.get("connection_class", "")),
        "segment": latest["id"] if latest is not None else 0,
        "start": {name: latest["start"][name] for name in ("state", "reason")} if latest is not None else None,
        "segments": len(segments),
        **{name: int(child.get(name, 0)) for name in (
            "records", "bytes", "records_lost", "messages_truncated", "sends_partial", "outcomes_unknown")},
        "kept_bytes": qa_protocol_record.stored_bytes(state.doc),
        "limit_bytes": state.max_bytes,
        "artifact_limit_bytes": state.artifact_max_bytes,
        **state.doc["retention"],
        "stopped": stopped,
        "record_limit_reached": stopped == "limit",
        "campaign_stopped": bool(child.get("campaign_stopped", False)),
        **copied,
    }


def _carried_over(blocks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What the campaign record says about earlier jobs whose failures this job reports."""
    return [{
        **{name: block[name] for name in ("job_id", "started_at", "reason", "test_case_count", "failure_count",
                                          "torn_bytes", "damaged_records", "tail_uncertain")},
        "target_unreachable": block["target_lost"] is not None,
        "finding_count": len(qa_protocol_findings.carried_findings([block], "")),
        "failing_cases": block["failing_cases"],
    } for block in blocks]


def _close_state_after_an_error(
    report: dict[str, Any], state: qa_protocol_record.CampaignState, counts: dict[str, Any] | None, known: list[str],
    state_ended: bool,
) -> None:
    """Save the progress of a job that ended in an error. Its failures stay unreported: they have no SARIF file,
    so the next job that ends well reports them again, marked as this job's."""
    if not state.started:
        return
    ran = counts is not None and qa_protocol_record.found_something(counts)
    try:
        if state_ended:
            state.failed_late()
            return
        if state.stateful and state.fresh and not ran:
            # Nothing happened: the campaign can start again, with a repaired script or target. The error can point
            # to a record, so the records go into the artifacts first.
            if state.doc["segments"]:
                state.export_evidence([], reserve=_report_reserve([]), last_part=True)
            state.discard()
            return
        dropped = 0
        if counts is not None:
            known, dropped = qa_protocol_findings.merged_known_keys(known, counts["failure_groups"])
        state.ended("error", counts, last_job_id=state.job_id, exhausted=False, known_failures=known,
                    known_failures_dropped=state.doc["known_failures_dropped"] + dropped)
    except (ValueError, OSError) as exc:
        report["message"] += f"; the campaign state could not be saved ({exc})"


def _report_after_an_error(
    report: dict[str, Any], tool_result: dict[str, Any], final_hb: dict[str, Any],
    state: qa_protocol_record.CampaignState, writer: dict[str, Any], *, args: argparse.Namespace,
    summary_data: dict[str, Any], db_path: Path, index_start: int, campaign: Path, known: list[str], port: int,
    state_ended: bool, last_end: dict[str, Any] | None = None,
) -> None:
    """Report and save what the session of a job found before the error: from its summary, else its records or DB."""
    counts, reasons, fault = None, [], False
    try:
        if not summary_data:
            raise ValueError("not written")
        counts = _summary_counts(summary_data, index_start)
    except Exception as exc:  # noqa: BLE001 - whatever it is, there can be another way to the counts
        fault = not isinstance(exc, (AttributeError, TypeError, ValueError))
        reasons.append(f"{SUMMARY_NAME}: {exc}")
        try:
            counts = _counts_without_summary(state, db_path=db_path, index_start=index_start, protocol=args.protocol,
                                             campaign=campaign, known=known)
            if summary_data and not counts["test_case_count"]:
                # There is a summary, so the session did run: finding no case elsewhere proves nothing.
                counts = None
                raise ValueError(f"no case in the records or {DB_NAME}")
        except Exception as error:  # noqa: BLE001
            fault = fault or not isinstance(error, (ValueError, OSError))
            reasons.append(str(error))
    if counts is not None:
        qa_protocol_watch.count_last_end(counts, state, args.protocol, summary_data.get("target_seen"), last_end)
    # After a fault in this code nobody knows what the session found. The state stays open, so the next job says that and
    # reports it. Closed without counts, a new campaign would be thrown away as one in which nothing happened.
    if counts is not None or not fault or state_ended:
        _close_state_after_an_error(report, state, counts, known, state_ended)
    if counts is None:
        report["message"] += f"; failures found before this error could not be read ({'; '.join(reasons)})"
        return
    if tool_result["findings"]:
        return
    refs = _evidence_refs([counts])
    if refs or (state.recording and state.doc["segments"]):
        try:
            state.export_evidence(refs, reserve=_report_reserve([counts]), last_part=True)
        except (ValueError, OSError) as exc:
            report["message"] += f"; the traffic records could not be copied ({exc})"
    findings = _campaign_findings(counts, args.protocol, f"{args.host}:{port}")
    tool_result.update(summary=writer["summarize"](findings), findings=findings)
    final_hb.update({key: counts[key] for key in ("test_case_count", "failure_count")})


def _run_campaign(args: argparse.Namespace) -> int:
    hb = _JobHeartbeat(args)
    try:
        with hb.ending:
            return _run_campaign_body(args, hb)
    except BaseException as exc:
        # An error outside the job's own handling, such as a non-empty ARTIFACTS_DIR, still ends the
        # heartbeat with an error line. If the job had its last line already, `ending` has told the error.
        hb.writer.ending = None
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
    job_folder.take(artifacts_dir, qa_tools.say, own=(args.heartbeat_file, args.state_dir), reads=job_folder.read_by(args))
    qa_tools.need_writable(artifacts_dir, args.state_dir)
    logs_dir = artifacts_dir / "logs"
    logs_dir.mkdir(parents=True)
    hb.writer.latest = artifacts_dir / qa_tools.HEARTBEAT_NAME
    results_dir = artifacts_dir / "results/protocol-fuzzing"
    raw_dir = results_dir / "raw"
    boofuzz_out = raw_dir / "boofuzz-results"
    normalized_dir = results_dir / "normalized"
    report_dir = results_dir / "reports"
    args.began = True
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
        first = not cancel_event.is_set()
        cancel_event.set()
        if first:
            qa_tools.say_stopping()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    state: qa_protocol_record.CampaignState | None = None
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
        recorded: dict[str, Any] = {}
        state_ended = False
        # The target container, when the host command runs one, and how it ended after the session.
        transport = Transport(args.transport, args.tls_server_name)
        container = qa_protocol_watch.TargetClient(args.target_container, transport) if args.target_container is not None else None
        last_end: dict[str, Any] | None = None

        try:
            _validate_run_args(args)
            # Loaded before the campaign starts: a job must not run for hours and then fail to report.
            writer = _sarif_writer()

            index_start = 1
            known_failures: list[str] = []
            # An earlier job of this campaign ran out of cases: a resume then has nothing left to run.
            already_exhausted = False
            default_target = BUILTIN_PROTOCOL_EXAMPLES / "benign_tcp_target.py" if args.builtin_benign else None
            default_campaign = BUILTIN_PROTOCOL_EXAMPLES / "benign_boofuzz_campaign.py" if args.builtin_benign else None
            target_script = _resolve_script(args.target_script, workspace, default_target)
            campaign_script = _resolve_script(args.campaign, workspace, default_campaign)
            if campaign_script is None:
                raise qa_tools.QAToolError("SCRIPT_MISSING", "Provide --builtin-benign or --campaign")
            script_sha256 = qa_tools.hash_regular_file(campaign_script)

            if not 0 <= args.port <= 65535:
                raise qa_tools.QAToolError("BAD_PORT", f"Invalid port: {args.port}")

            # Everything that gives a case number its meaning, or the target its identity. Python without its patch
            # level: a rebuilt image must be able to go on with a campaign.
            identity = {
                "protocol": args.protocol, "mode": args.mode, "script_sha256": script_sha256,
                "boofuzz_version": _pkg_version("boofuzz"), "python": ".".join(platform.python_version_tuple()[:2]),
                "transport": transport.name, "host": args.host, "port": args.port, "numbering": CASE_NUMBERING,
                "boundary_first": args.boundary_first == "on",
                **({"tls_server_name": transport.server_name} if transport.server_name else {}),
            }
            if container is not None:
                facts = container.state()["container"]
                identity.update(target_image=facts["image_id"], target_options=facts["options_sha256"],
                                target_signals=facts["signals_sha256"])
            state = qa_protocol_record.CampaignState(
                state_dir=args.state_dir.resolve() if args.state_dir is not None else None, work_dir=boofuzz_out,
                artifact_dir=raw_dir / qa_protocol_record.SEGMENTS_NAME, recording=args.record == "on",
                max_bytes=args.record_max_bytes, artifact_max_bytes=args.record_artifact_max_bytes, job_id=args.job_id,
            )
            state.acquire()
            state.load(identity, resume=args.resume)
            literals = qa_protocol_findings.check_literals(campaign_script)
            state.recover(qa_protocol_findings.FailureGroups(args.protocol, literals, state.doc["known_failures"]))
            known_failures = state.doc["known_failures"]
            index_start = state.doc["last_case_index"] + 1
            resumed = hb.resumed = not state.fresh
            already_exhausted = state.doc["exhausted"]
            for block in state.carried:
                print(f"--- job {block['job_id']} ({block['reason']}) has {qa_protocol_record.failures_of([block])} that no "
                      f"job has reported yet: this job reports them when it ends well; torn bytes "
                      f"{block['torn_bytes']}, damaged records {block['damaged_records']} ---", file=log_stream, flush=True)
            if state.upgraded:
                print("--- state of an SPT without traffic records: taken over; its jobs have no records ---",
                      file=log_stream, flush=True)

            hb.emit("starting")

            port = args.port if args.port else _pick_free_port(args.host, transport)
            if not already_exhausted:
                qa_tools.say(engine_text(
                    _pkg_version("boofuzz"), boundary_first=args.boundary_first == "on", own_container=container is not None))
                hb.writer.progress.about(f"{args.host}:{port} ({transport.name})", f"boofuzz {_pkg_version('boofuzz')}", protocol=True)
                hb.start(f"Fuzzing {args.host}:{port} ({transport.name}) with {campaign_script.name} "
                         + qa_tools.campaign_length_text(
                             args.timeout, f"{args.max_cases:,} test cases" if args.max_cases else "no case is left" if not args.timeout else "",
                             state_dir=args.state_dir is not None), args.timeout)
            if not already_exhausted:
                state.check_room(external=target_script is None and container is None)
                if state.active:
                    state.begin(f"{args.host}:{port}")
            target_start = _target_start(None, port)

            pcap_status = "disabled"
            pcap_path_str = ""
            pcap_file = raw_dir / "capture.pcap"
            pcap_err = raw_dir / "tcpdump.stderr.log"

            target_log = raw_dir / "target.log"
            if target_script is not None and not already_exhausted:
                target_env = qa_tools.clean_env(raw_dir)
                was_open = _port_answers(args.host, port, transport)
                with target_log.open("ab") as target_fh:
                    target_proc = subprocess.Popen(
                        [sys.executable, "-I", "-B", str(target_script), "--host", args.host, "--port", str(port)],
                        stdin=subprocess.DEVNULL,
                        stdout=target_fh,
                        stderr=subprocess.STDOUT,
                        env=target_env,
                        # Ctrl+C in a terminal goes to all programs there. The fuzzer ends its test case first, and a
                        # target that is gone by then would look like one that a test case ended. A closed terminal then
                        # does not reach it either, so it watches this process.
                        start_new_session=True,
                        preexec_fn=lambda parent=os.getpid(): qa_protocol_record.stop_with_parent(parent),
                    )
                problem = _wait_for_port(args.host, port, 10.0, transport)
                if problem:
                    raise qa_tools.QAToolError(
                        "TARGET_START_FAILED",
                        f"Protocol target failed to listen on {args.host}:{port} ({transport.name}): {problem}",
                    )
                ready_at = qa_tools.utc_now()
                target_start = _target_start(target_script, port, was_open=was_open,
                                             exited=target_proc.poll() is not None, ready_at=ready_at, transport=transport)

            if container is not None and not already_exhausted:
                next_line = time.monotonic() + args.heartbeat_interval

                def _cancelled() -> bool:
                    nonlocal next_line
                    if time.monotonic() >= next_line:
                        next_line = time.monotonic() + args.heartbeat_interval
                        hb.emit("starting", **container.progress())
                    return cancel_event.is_set()

                # None: the job was cancelled, so the session below does not run either.
                target_start = container.start("first_start", port, tries=1, cancelled=_cancelled) or target_start

            if (args.pcap or args.require_pcap) and not already_exhausted:
                pcap_proc = _start_pcap(args.host, port, pcap_file, pcap_err, transport)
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
            before = [(0.0, 0)]  # the times and the cases of the last lines
            warned = False

            last_beat: dict[str, Any] = {}

            def _proto_hb(elapsed: float) -> None:
                nonlocal warned
                c_count, f_count = 0, 0
                extra: dict[str, Any] = {}
                if progress_path.is_file() and not progress_path.is_symlink():
                    try:
                        progress = json.loads(progress_path.read_text(encoding="utf-8"))
                        c_count = int(progress.get("test_case_count", 0))
                        f_count = int(progress.get("failure_count", 0))
                        extra = {name: int(progress[name]) for name in (
                            "last_case_index", "segment", "record_bytes", "records_dropped", "cases_skipped", "passed_over",
                            "resumes_at") if name in progress}
                        gone = progress.get("target_unreachable") is True
                        if gone and not warned:
                            qa_tools.say("The target accepts no connection any more. If it is not back in "
                                         f"{TARGET_WAIT_SECONDS // 60} minutes, the job ends and keeps its results.")
                        warned = gone
                        heartbeat.progress.target_gone(gone)
                        if isinstance(progress.get("changing"), list):
                            extra["changing"] = [str(field) for field in progress["changing"]]
                        if isinstance(progress.get("problems"), list):
                            extra.update(problem_count=int(progress["problem_count"]), problems=progress["problems"])
                    except (ValueError, OSError):
                        pass
                elif db_path.is_file() and not db_path.is_symlink():
                    try:
                        c_count, f_count, _ = _inspect_boofuzz_db(db_path)
                    except sqlite3.Error:
                        pass
                # Over one interval, also when a dashboard asks more often: the count itself is only from the last second.
                while len(before) > 1 and elapsed - before[1][0] >= args.heartbeat_interval:
                    before.pop(0)
                if elapsed > before[0][0] and c_count >= before[0][1]:
                    extra["cases_per_second"] = round((c_count - before[0][1]) / (elapsed - before[0][0]), 1)
                before.append((elapsed, c_count))
                extra.update(container.progress() if container is not None else {})
                last_beat.update(cases=c_count, failures=f_count, **extra)
                hb.emit("running", cases=c_count, failures=f_count, **extra)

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
                plan_path = boofuzz_out / RECORD_PLAN_NAME if state.active else None
                if plan_path is not None:
                    state.plan(plan_path, target_start)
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
                    record_plan=plan_path,
                    parent_pid=os.getpid(),
                    target_container=args.target_container,
                    transport=transport,
                    timeout=args.timeout,
                    boundary_first=args.boundary_first == "on",
                )
                session_started = True
                hb.emit("running")
                print(
                    f"--- run boofuzz ({args.protocol} {transport.name} {args.host}:{port}, resumed={resumed}, "
                    f"index_start={index_start}, max_cases={args.max_cases or 'none'}, budget={f'{args.timeout}s' if args.timeout else 'none'}) ---",
                    file=log_stream,
                    flush=True,
                )
                rc, timed_out, sig, cancelled = qa_tools.run_managed(
                    campaign_cmd,
                    cwd=boofuzz_out,
                    env=qa_tools.clean_env(raw_dir),
                    timeout=qa_tools.seconds_allowed(args.timeout),
                    stdout_path=boofuzz_log,
                    cancel_event=cancel_event,
                    heartbeat_cb=heartbeat.guard(_proto_hb) if heartbeat.active else None,
                    heartbeat_interval=heartbeat.every(args.heartbeat_interval),
                    stop_grace_seconds=SESSION_STOP_GRACE_SECONDS,
                    trim_logs=(target_log,),
                    pass_fds=(state.lock_fd,) if state.lock_fd is not None else (),
                )
                heartbeat.progress.saving()
                if last_beat:
                    hb.emit("running", **last_beat, saving=True)
                qa_tools.echo_bounded(boofuzz_log, log_stream)
                if container is not None:
                    last_end = container.stop()
                summary_data = _read_summary(boofuzz_out / SUMMARY_NAME)
                recorded = summary_data.get("recording")
                recorded = recorded if isinstance(recorded, dict) else {}
                if plan_path is not None:
                    plan_path.unlink(missing_ok=True)
                    state.after_session(
                        bool(recorded) and not recorded.get("error"),
                        qa_protocol_findings.FailureGroups(args.protocol, literals, known_failures))
            if summary_data.get("error_code"):
                raise qa_tools.QAToolError(
                    str(summary_data["error_code"]), str(summary_data.get("message") or "campaign script failed")
                )
            if recorded.get("error"):
                raise qa_tools.QAToolError("RECORD_WRITE_FAILED", "The campaign stopped because its traffic records or "
                                           f"its state could not be written: {recorded['error']}")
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
                    # Cancelled before the child wrote its summary: count what the records or the DB hold.
                    counts = _no_counts(index_start, args.protocol)
                    if state.block is not None or db_path.is_file():
                        counts = _counts_without_summary(
                            state, db_path=db_path, index_start=index_start, protocol=args.protocol,
                            campaign=campaign_script, known=known_failures)
                qa_protocol_watch.count_last_end(counts, state, args.protocol, summary_data.get("target_seen"), last_end)
            except (TypeError, ValueError) as exc:
                source = SUMMARY_NAME if summary_data else "what the session left"
                raise qa_tools.QAToolError("BOOFUZZ_FAILED", f"{source} is malformed: {exc}") from exc
            test_case_count, failure_count = counts["test_case_count"], counts["failure_count"]
            failing_ids, failure_groups = counts["failing_case_ids"], counts["failure_groups"]
            if not db_path.is_file() and test_case_count > 0:
                raise qa_tools.QAToolError("BOOFUZZ_DB_MISSING", f"Boofuzz did not write {DB_NAME}")
            exhausted = bool(summary_data.get("exhausted", False))
            try:
                hangs = qa_protocol_hangs.checked(summary_data.get("hangs") or state.doc.get("hangs") or {"values": [], "fields": []})
                cases_skipped = int(summary_data.get("cases_skipped", 0))
                state_checks = qa_protocol_state.checked_facts(summary_data.get("state_checks"))
                target_memory = qa_protocol_memory.checked_facts(summary_data.get("target_memory"))
            except (TypeError, ValueError) as exc:
                raise qa_tools.QAToolError("BOOFUZZ_FAILED", f"{SUMMARY_NAME} is malformed: {exc}") from exc
            # With hang-skip off, the job left no value out. The state keeps them for a later job.
            off = container.summary().get("signals", {}).get("off", []) if container is not None else []
            given_up = [] if HANG_SKIP in off else qa_protocol_hangs.given_up(hangs)
            # A resume that finds no case left is the end of the campaign, not an error. Nor is a job in which each case has
            # a value that hangs the target.
            if not cancelled and test_case_count <= 0 and not cases_skipped and not (resumed and exhausted):
                raise qa_tools.QAToolError(
                    "ZERO_TEST_CASES", "Boofuzz executed zero test cases" + (
                        f". It needed all {args.timeout}s to get to case {index_start:,}, where the campaign goes on. Pass a "
                        "longer --timeout, or none" if timed_out and summary_data.get("passed_over") else ""))

            # Reaching the time budget is the planned end of the campaign, as in qa-native.
            budget_reached = bool(timed_out)
            stop_reason = "cancelled" if cancelled else "completed"
            duration = round(time.monotonic() - started, 3)
            last_case_index = max(index_start - 1, counts["last_case_index"])
            # No liveness check yet: a target that stops accepting connections is only reported here.
            target_unreachable = counts["target_lost"] is not None
            known_failures, newly_dropped = qa_protocol_findings.merged_known_keys(known_failures, failure_groups)
            known_dropped = state.doc["known_failures_dropped"] + newly_dropped
            signals = container.read_signals(state.doc.get("log_words", {}), last_case_index) if container is not None else None
            signal_findings = signals.findings(args.protocol) if signals is not None else []
            # Saved before the reports are written: a job that is killed there has not reported its failures.
            state.ended(
                stop_reason, counts, **({"log_words": signals.words, "hangs": hangs} if signals is not None else {}),
                run_count=state.doc["run_count"] + 1, last_job_id=args.job_id,
                # A later --resume of an exhausted campaign ends at once, as completed.
                exhausted=exhausted,
                # A later job counts its cases with several changed fields under these.
                known_failures=known_failures, known_failures_dropped=known_dropped)
            state_ended = True
            refs = _evidence_refs([counts, *state.carried])
            copied: dict[str, Any] = {}
            if refs or (state.recording and state.doc["segments"]):
                copied = state.export_evidence(
                    refs, deadline=time.monotonic() + qa_protocol_record.CANCEL_COPY_SECONDS if cancelled else None,
                    reserve=_report_reserve([counts, *state.carried]))
            findings = [
                *_campaign_findings(counts, args.protocol, f"{args.host}:{port}"),
                *qa_protocol_findings.carried_findings(state.carried, args.protocol),
            ]
            if signals is not None:
                signal_findings = [*signals.explain_ends(args.protocol, findings), *signal_findings]
                qa_protocol_hangs.explain(findings, given_up)
            findings += signal_findings
            tool_result.update(summary=writer["summarize"](findings), findings=findings)
            recording = _recording_record(state, recorded, copied)
            carried_over = _carried_over(state.carried)
            final_hb = {
                "state": stop_reason,
                "test_case_count": test_case_count,
                "failure_count": failure_count,
                "problem_count": len(failure_groups["groups"]),
                "budget_reached": budget_reached,
                "last_case_index": last_case_index,
                "exhausted": exhausted,
                "target_unreachable": target_unreachable,
                "segment": recording["segment"],
                "record_bytes": recording["kept_bytes"],
                "records_dropped": recording["records_dropped"],
                **({**container.progress(), "cases_skipped": cases_skipped} if container is not None else {}),
            }
            campaign_record: dict[str, Any] = {
                "schema_version": qa_tools.SCHEMA_VERSION,
                "protocol": args.protocol,
                "target_host": args.host,
                "target_port": port,
                "transport": transport.name,
                "tls_server_name": transport.server_name,
                "boofuzz_script": campaign_script.name,
                "script_sha256": script_sha256,
                "boofuzz_version": str(summary_data.get("boofuzz_version") or _pkg_version("boofuzz")),
                "target_startup_command": target_script.name if target_script else "",
                "duration_seconds": duration,
                "fuzzing_seconds": float(summary_data.get("fuzzing_seconds", 0.0)),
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
                "carried_over": carried_over,
                "unreported_dropped": state.doc["unreported_dropped"],
                "recording": recording,
                "case_numbers": state.doc["case_numbers"],
                "state_upgraded": state.upgraded,
                "state_lock": state.lock,
                "sarif_file": SARIF_NAME,
                "error_count": int(summary_data.get("error_count", 0)),
                "index_start": index_start,
                "last_case_index": last_case_index,
                "resumed": resumed,
                "cancelled": cancelled,
                "budget_reached": budget_reached,
                "exhausted": exhausted,
                "forced_stop": bool(summary_data.get("forced_stop", False)),
                "connect_retries": int((counts["target_lost"] or summary_data).get("connect_retries", 0)),
                "target_unreachable": target_unreachable,
                "stop_reason": stop_reason,
                "heartbeat_error": heartbeat.error,
                "pcap_status": pcap_status,
                "pcap_path": pcap_path_str,
                "db_file": DB_NAME if db_path.is_file() else "",
                "db_pass_cases": args.db_pass_cases,
                "log_truncated": bool(summary_data.get("log_truncated", False)),
                "replay_command": f"qa-protocol run --protocol {args.protocol} --host {args.host} --port {port}"
                                  + (f" --transport {transport.name}" if transport.name != "tcp" else "")
                                  + (f" --tls-server-name {shlex.quote(transport.server_name)}" if transport.server_name else ""),
                **({"target_container": container.summary(), "cases_skipped": cases_skipped, "given_up": given_up}
                   if container is not None else {}),
                **({"state_checks": state_checks} if state_checks is not None else {}),
                **({"target_memory": target_memory} if target_memory is not None else {}),
            }
            qa_tools.write_json(normalized_dir / "protocol-campaign.json", campaign_record)
            summary_md = "\n".join(
                [
                    "# Protocol Fuzzing Summary",
                    "",
                    f"- Protocol: {args.protocol}",
                    f"- Target: {args.host}:{port} ({transport.name})",
                    f"- Engine: boofuzz {campaign_record['boofuzz_version']}, run by SPT",
                    f"- Campaign script: {campaign_script.name} (sha256 {script_sha256})",
                    f"- Stop reason: {stop_reason}" + (" (time budget reached)" if budget_reached else ""),
                    *([qa_tools.stopped_text(duration, args.timeout)] if cancelled else []),
                    f"- Duration: {duration}s" + (f" of {args.timeout}s" if args.timeout else ""),
                    *([f"- Resumed: at case {index_start:,}, "
                       + (f"up to case {last_case_index:,}" if last_case_index >= index_start else
                          "and no case was left" if exhausted else "but it ended before that case ran")] if resumed else []),
                    f"- Test cases: {test_case_count:,}"
                    + (f" ({qa_tools.rate_text(test_case_count / campaign_record['fuzzing_seconds'])} per second)"
                       if test_case_count and campaign_record["fuzzing_seconds"] >= 1 else "") + (", and no case is left" if exhausted else ""),
                    f"- Failing cases: {failure_count:,}",
                    f"- Findings: {len(findings)}",
                    *(f"- Of these, from job {item['job_id']}, which did not report them ({item['reason']}): "
                      f"{item['finding_count']} findings, {item['failure_count']} failing cases"
                      + (", target unreachable at the end" if item["target_unreachable"] else "") for item in carried_over),
                    *([f"- Target container: {container.sentence()}"] if container is not None else []),
                    *(["- **Target unreachable at the end:** it stopped accepting connections"] if target_unreachable else []),
                    *([f"- Cases skipped, because a value in them kept hanging the target: {cases_skipped}"] if cases_skipped else []),
                    f"- Traffic records: {recording['records']:,} written, {recording['records_dropped']} dropped by the "
                    f"campaign so far, {recording['records_lost']} not written"
                    + (f"; ended early ({recording['stopped']})" if recording["stopped"] else "")
                    if state.recording else "- Traffic records: off",
                    *(f"- {note[0].upper()}{note[1:]}" for note in qa_protocol_state.notes(state_checks) + qa_protocol_memory.notes(target_memory)),
                    *([f"- Packet capture: {pcap_status}"] if args.pcap or args.require_pcap else []),
                    *_findings_markdown(findings),
                    *qa_tools.files_section("results/protocol-fuzzing", [
                        *([("raw/target", "what the target printed, for each start")] if container is not None else []),
                        *([("raw/segments", "the messages of the failing cases (qa_protocol.py records reads them)")]
                          if state.recording and failure_count else []),
                        ("tool-result.json", "all findings"),
                        ("reports/protocol-summary.md", "this summary"),
                    ]),
                    "",
                ]
            )
            (report_dir / "protocol-summary.md").write_text(summary_md, encoding="utf-8")
            # Last, and whole or not at all: a job that ends in an error leaves no SARIF file.
            qa_tools.write_json_atomic(normalized_dir / SARIF_NAME, writer["tool_result_to_sarif"](tool_result))
            report["campaign"] = campaign_record
            report["gaps"] = job_answers.protocol_gaps(campaign_record, pcap_wanted=args.pcap)
            report["cancelled"] = cancelled
            report["stop_reason"] = stop_reason
            report["target_unreachable"] = target_unreachable
            notes: list[str] = []
            if exhausted:
                notes.append("no case left: the campaign is exhausted")
            if cases_skipped:
                notes.append(f"{cases_skipped} cases skipped, because a value in them kept hanging the target (see given_up)")
            if target_unreachable:
                notes.append("target unreachable at the end: it stopped accepting connections")
            if summary_data.get("gave_up_on_target"):
                notes.append(f"the job ended because the target did not come back in {TARGET_WAIT_SECONDS // 60} minutes: "
                             "start it again and go on with --resume")
            if container is not None:
                notes.append(f"target container: {container.sentence()}")
            notes += qa_protocol_state.notes(state_checks) + qa_protocol_memory.notes(target_memory)
            if recording["stopped"]:
                why = "the limit is reached" if recording["stopped"] == "limit" else "the disk is nearly full"
                notes.append(f"no room for more traffic records ({why}): "
                             + ("the campaign stopped early" if recording["campaign_stopped"] else
                                "the campaign went on without them"))
            if recording.get("copy_cut_reason") in ("no_space", "copy_failed"):
                notes.append("some traffic records of failing cases are not in the artifacts: "
                             + ("the disk is nearly full" if recording["copy_cut_reason"] == "no_space" else
                                "they could not be written"))
            if carried_over:
                notes.append(f"{len(carried_over)} earlier job(s) did not report their results: this job also reports "
                             f"their {qa_protocol_record.failures_of(state.carried)}")
            if state.upgraded:
                notes.append("state taken over from an SPT without traffic records")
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
        except Exception as exc:  # noqa: BLE001 - a fault in this code must not cost the job its report
            traceback.print_exc(file=log_stream)
            report.update(status="error", exit_code=1, error_code="INTERNAL_ERROR", message=f"{type(exc).__name__}: {exc}")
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

        def _end_target() -> None:
            nonlocal last_end
            if not container.stopped and container.asked:
                last_end = container.stop()
            problem = container.copy_evidence(raw_dir / "target")
            report["target_container"] = container.summary()
            report["gaps"] = [*report.get("gaps", ()), *job_answers.container_gaps(report["target_container"], problem)]
            if problem:
                report["message"] = f"{report.get('message', '')}; raw/target/ is not complete ({problem})"

        def _found_before() -> None:
            # The job ends in an error, but its session may have found failures first: report them too.
            if session_started:
                _report_after_an_error(
                    report, tool_result, final_hb, state, writer, args=args, summary_data=summary_data,
                    db_path=db_path, index_start=index_start, campaign=campaign_script, known=known_failures,
                    port=port, state_ended=state_ended, last_end=last_end)
            else:
                _close_state_after_an_error(report, state, None, known_failures, state_ended)
            note = state.waiting_note()
            report["message"] += f"; {note}" if note else ""

        if container is not None:
            job_answers.still(report, "the end of the target could not be read", _end_target, log_stream)
        if report["status"] != "success":
            (normalized_dir / SARIF_NAME).unlink(missing_ok=True)  # the next job reports these findings
        if report["status"] != "success" and state is not None:
            job_answers.still(report, "failures found before this error could not be reported", _found_before, log_stream)
        if report["status"] != "success":
            final_hb = {
                **final_hb,
                "state": "error",
                "error_code": report.get("error_code", ""),
                "message": str(report.get("message", ""))[:300],
                **(container.progress() if container is not None else {}),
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
      hb.ending.save(artifacts_dir, job_answers.of(report), args.job_id)
      if state is not None and state_ended and report["status"] == "success":
          try:
              state.reported()
          except (qa_tools.QAToolError, OSError) as exc:
              qa_tools.say(f"The state folder does not know that these findings were reported ({exc}). The next job reports them again.")
    finally:
        hb.writer.progress.close()
        if state is not None:
            state.release()
        # The job log is closed: a later heartbeat failure must not try to log to it.
        hb.writer.log_stream = None
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)

    qa_tools.print_result(report, report_dir / "protocol-summary.md", "logs/protocol-fuzzing.log")
    return int(report["exit_code"])


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    os.umask(0o077)
    if args.command == "doctor":
        print(json.dumps(job_answers.answer.found(job_answers.DOCTOR, _doctor_info()), indent=2))
        return 0
    if args.command == "session-child":
        return run_session_child(args)
    if args.command == "records":
        try:
            return qa_protocol_record.print_records(args.file, args.case, args.hex, sys.stdout)
        except BrokenPipeError:
            # The reader, such as head, has seen enough.
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return 0
        except (ValueError, OSError) as exc:
            print(f"qa-protocol: {exc}", file=sys.stderr)
            return 1
    qa_tools.take_screen()
    if args.settings_note:
        qa_tools.say(args.settings_note)
    try:
        return qa_protocol_replay.run(args, _JobHeartbeat(args), _sarif_writer) if args.command == "replay" else _run_campaign(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        qa_tools.say(f"qa-protocol: {exc}")
        job_answers.say_refused(exc, began=getattr(args, "began", False))
        return 1
    finally:
        qa_tools.give_screen()


if __name__ == "__main__":
    sys.exit(main())
