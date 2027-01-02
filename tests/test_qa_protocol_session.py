"""Offline tests for qa-protocol's own boofuzz Session (session-child) and the run lifecycle around it.

boofuzz is not installed where these run, so the session child is tested in-process against a small
fake boofuzz module, and the run command against a fake child process. tests/containers/qualify_qa.py runs the
real thing in the built image.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import time
import types
from pathlib import Path

import jobs
import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol  # noqa: E402
import qa_tools  # noqa: E402

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX signals and process groups")


# --------------------------------------------------------------------------------------------------
# A fake boofuzz: enough of Session for the session child.
# --------------------------------------------------------------------------------------------------


class FakeSession:
    """Runs `plan` like boofuzz's main loop, one entry per case index.

    "ok" and "fail" are cases; "term" is a case during which SIGTERM arrives; "down" is a target that no
    longer accepts connections; "hang" is a case whose reply wait outlasts the stop request, and
    "hang-sleep" a case whose sleep_time does. A tuple is a case with a name and the failures it logs.
    """

    plan: list[str | tuple[str, list[str]]] = []
    last: FakeSession | None = None

    def __init__(self, **kwargs):
        FakeSession.last = self
        self.kwargs = kwargs
        self.edges: dict[int, tuple] = {}
        self.callbacks: list = []
        self.total_mutant_index = 0
        self._index_start = kwargs["index_start"]
        self._index_end = kwargs["index_end"]
        self.restart_timeout = kwargs.get("restart_timeout")
        self.restart_sleep_time = kwargs["restart_sleep_time"]
        self.logger = kwargs["fuzz_loggers"][0]
        self.connect_attempts = 0
        self.targets = [kwargs["target"]]
        self._reuse_target_connection = kwargs.get("reuse_target_connection", False)

    def _fuzz_current_case(self, index):
        # Like boofuzz with a lost reused connection: the error escapes the case.
        raise FakeConnectionFailed("connection lost")

    def connect(self, src, dst=None):
        self.edges[len(self.edges)] = (src, dst)

    def register_post_test_case_callback(self, method):
        self.callbacks.append(method)

    def fuzz(self):
        log = self.logger
        try:
            if self._reuse_target_connection:
                self.targets[0].open()
            for index, step in enumerate(self.plan, start=1):
                self.total_mutant_index = index
                if index < self._index_start:
                    continue
                name, failures = step if isinstance(step, tuple) else (f"msg:{index}", [])
                log.open_test_case(f"{index}: case", name=name, index=index)
                try:
                    if step == "lost":
                        self._fuzz_current_case(index)
                    if step == "nosend":
                        # boofuzz gave up on the case before it sent anything (for example a reset).
                        log.log_fail("connection reset before sending")
                        if self._index_end is not None and index >= self._index_end:
                            break
                        continue
                    if step == "down":
                        # The target is gone: boofuzz retries the connect until restart_timeout ends it.
                        while True:
                            self.connect_attempts += 1
                            if self.restart_timeout:
                                break
                            log.log_info(qa_protocol.DEFAULT_CONN_RETRY_TEXT + " Note: ...")
                            if self.connect_attempts == 3:
                                os.kill(os.getpid(), signal.SIGTERM)
                            assert self.connect_attempts < 50, "stop did not end the connect retries"
                        break
                    log.log_send(b"data")
                    if step in ("term", "hang", "hang-sleep"):
                        os.kill(os.getpid(), signal.SIGTERM)
                    if step == "hang":
                        time.sleep(30)  # a long receive timeout
                    for callback in self.callbacks:
                        callback(target=None, fuzz_data_logger=log, session=self)
                    for text in failures:
                        log.log_fail(text)
                    if step == "fail":
                        log.log_fail("bad reply")
                    if step == "hang-sleep":
                        log.open_test_step("Sleep between tests.")
                        time.sleep(30)  # a long sleep_time
                finally:
                    log.close_test_case()
                if self._index_end is not None and self.total_mutant_index >= self._index_end:
                    break
        except KeyboardInterrupt:
            log.log_error("SIGINT received ... exiting")
            raise
        except FakeConnectionFailed:
            pass  # boofuzz 0.4.2 swallows it, so fuzz() returns as if the cases had run out
        finally:
            log.close_test()


class FakeConnectionFailed(Exception):
    pass


class FakeBackend:
    pass


class FakeConnection:
    def __init__(self, host, port, **kwargs):
        self.host, self.port, self.kwargs = host, port, kwargs


class FakeTarget:
    down = False

    def __init__(self, connection):
        self.connection = connection

    def open(self):
        if FakeTarget.down:
            raise FakeConnectionFailed("cannot connect")


@pytest.fixture
def fake_boofuzz(monkeypatch):
    module = types.ModuleType("boofuzz")
    module.Session = FakeSession
    module.Target = FakeTarget
    module.TCPSocketConnection = FakeConnection
    module.IFuzzLoggerBackend = FakeBackend
    module.exception = types.SimpleNamespace(BoofuzzTargetConnectionFailedError=FakeConnectionFailed)
    monkeypatch.setitem(sys.modules, "boofuzz", module)
    # qa_protocol_fields guards its boofuzz imports and falls back to placeholders against this bare module;
    # qa_protocol_boundary.fuzz then delegates to FakeSession.fuzz() (no _main_fuzz_loop seam). Re-import both
    # fresh so the fallback happens against this fake rather than a cached real-boofuzz import.
    for name in ("qa_protocol_fields", "qa_protocol_boundary"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    FakeSession.plan = []
    FakeSession.last = None
    FakeTarget.down = False
    return module


HOOK_SCRIPT = """
SESSION_OPTIONS = {"sleep_time": 0.25, "crash_threshold_element": 5}
CONNECTION_OPTIONS = {"recv_timeout": 1.5}

def define_campaign(session, ctx):
    session.connect("first")
    session.connect("first", "second")
"""


def _child(tmp_path, script_text, *, max_cases=0, index_start=1, log_max_bytes=1 << 20, name="campaign.py",
           host="127.0.0.1", extra=()):
    script = tmp_path / name
    script.write_text(script_text, encoding="utf-8")
    out = tmp_path / "out"
    args = qa_protocol._parse_args([
        "session-child", "--campaign", str(script), "--host", host, "--port", "9100",
        "--protocol", "kv", "--mode", "clean", "--out", str(out), "--index-start", str(index_start),
        "--max-cases", str(max_cases), "--log-max-bytes", str(log_max_bytes), *extra,
    ])
    rc = qa_protocol.run_session_child(args)
    summary = json.loads((out / qa_protocol.SUMMARY_NAME).read_text(encoding="utf-8"))
    return rc, summary, out


def test_session_child_builds_the_spt_session(tmp_path, fake_boofuzz):
    FakeSession.plan = ["ok", "fail", "ok", "fail", "ok"]
    rc, summary, out = _child(tmp_path, HOOK_SCRIPT)
    assert rc == 0 and summary["status"] == "ok" and summary["error_code"] == ""
    kw = FakeSession.last.kwargs
    # SPT owns the results DB path, the logger, the web UI and the limits.
    assert kw["db_filename"] == str(out.resolve() / qa_protocol.DB_NAME)
    assert kw["web_port"] is None and kw["keep_web_open"] is False and kw["console_gui"] is False
    assert len(kw["fuzz_loggers"]) == 1 and isinstance(kw["fuzz_loggers"][0], FakeBackend)
    assert kw["index_start"] == 1 and kw["index_end"] is None
    assert kw["fuzz_db_keep_only_n_pass_cases"] == 0
    # The script's options are applied; SPT's defaults fill the rest.
    assert kw["sleep_time"] == 0.25 and kw["crash_threshold_element"] == 5
    assert kw["restart_sleep_time"] == qa_protocol.DEFAULT_SESSION_SETTINGS["restart_sleep_time"]
    assert kw["target"].connection.kwargs == {"send_timeout": 2.0, "recv_timeout": 1.5}
    assert summary["test_case_count"] == 5 and summary["failure_count"] == 2
    assert summary["failing_case_ids"] == ["case-0002", "case-0004"]
    assert summary["failing_cases"] == [{"id": "case-0002", "name": "msg:2"}, {"id": "case-0004", "name": "msg:4"}]
    assert summary["last_case_index"] == 5 and summary["exhausted"] is True and summary["stopped_early"] is False
    progress = json.loads((out / qa_protocol.PROGRESS_NAME).read_text(encoding="utf-8"))
    assert progress["test_case_count"] == 5 and progress["failure_count"] == 2


def test_session_child_passes_the_context_and_case_window(tmp_path, fake_boofuzz):
    FakeSession.plan = ["ok"] * 10
    script = HOOK_SCRIPT + "\nimport json, pathlib\n" + (
        "def define_campaign(session, ctx):\n"
        f"    pathlib.Path({str(tmp_path / 'ctx.json')!r}).write_text(json.dumps([ctx.host, ctx.port, ctx.protocol, ctx.mode]))\n"
        "    session.connect('first')\n"
    )
    rc, summary, _ = _child(tmp_path, script, index_start=4, max_cases=3)
    assert rc == 0
    assert json.loads((tmp_path / "ctx.json").read_text()) == ["127.0.0.1", 9100, "kv", "clean"]
    assert FakeSession.last.kwargs["index_start"] == 4 and FakeSession.last.kwargs["index_end"] == 6
    assert summary["test_case_count"] == 3 and summary["last_case_index"] == 6 and summary["exhausted"] is False


@pytest.mark.parametrize(
    ("plan", "max_cases", "exhausted"),
    [
        # The window ended on a case that sent nothing: the campaign is not exhausted, and a resume
        # repeats that case.
        (["ok", "ok", "nosend", "ok", "ok"], 3, False),
        # boofuzz ran out of cases inside the window.
        (["ok", "ok"], 3, True),
        (["ok", "nosend"], 0, True),
    ],
)
def test_session_child_judges_exhaustion_by_the_last_case_opened(tmp_path, fake_boofuzz, plan, max_cases, exhausted):
    FakeSession.plan = plan
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT, max_cases=max_cases)
    assert rc == 0 and summary["exhausted"] is exhausted and summary["stopped_early"] is False
    if "nosend" in plan:
        # The case that sent nothing is not counted, so a resume starts with it.
        assert summary["last_case_index"] == plan.index("nosend")


def test_a_lost_connection_that_ends_boofuzz_is_not_exhaustion(tmp_path, fake_boofuzz):
    # boofuzz swallows the connection error and returns from fuzz() as if it had run out of cases.
    FakeSession.plan = ["ok", "ok", "lost", "ok"]
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT)
    assert rc == 0 and summary["status"] == "ok" and summary["stopped_early"] is False
    assert summary["exhausted"] is False and summary["target_unreachable"] is True
    assert summary["test_case_count"] == 2 and summary["last_case_index"] == 2


def test_a_reused_connection_that_never_opens_is_not_exhaustion(tmp_path, fake_boofuzz):
    FakeSession.plan = ["ok"] * 3
    FakeTarget.down = True
    script = 'SESSION_OPTIONS = {"reuse_target_connection": True}\n' + HOOK_SCRIPT.split("\n", 2)[2]
    rc, summary, _ = _child(tmp_path, script)
    assert FakeSession.last.kwargs["reuse_target_connection"] is True
    assert rc == 0 and summary["test_case_count"] == 0
    assert summary["exhausted"] is False and summary["target_unreachable"] is True


@pytest.mark.parametrize(
    ("script", "code"),
    [
        ("x = 1\n", "CAMPAIGN_HOOK_MISSING"),
        ("raise RuntimeError('broken import')\n", "CAMPAIGN_SCRIPT_ERROR"),
        ("def define_campaign(session, ctx):\n    raise ValueError('bad message')\n", "CAMPAIGN_SCRIPT_ERROR"),
        ("def define_campaign(session, ctx):\n    session.connect('m')\n    session.fuzz()\n", "CAMPAIGN_SCRIPT_ERROR"),
        ("def define_campaign(session, ctx):\n    pass\n", "CAMPAIGN_EMPTY"),
        ("SESSION_OPTIONS = {'web_port': 26000}\ndef define_campaign(s, c):\n    s.connect('m')\n", "CAMPAIGN_OPTION_INVALID"),
        ("SESSION_OPTIONS = {'sleep_time': 'slow'}\ndef define_campaign(s, c):\n    s.connect('m')\n", "CAMPAIGN_OPTION_INVALID"),
        ("CONNECTION_OPTIONS = {'recv_timeout': 120}\ndef define_campaign(s, c):\n    s.connect('m')\n", "CAMPAIGN_OPTION_INVALID"),
    ],
)
def test_session_child_reports_script_errors(tmp_path, fake_boofuzz, script, code):
    FakeSession.plan = ["ok"]
    rc, summary, _ = _child(tmp_path, script)
    assert rc == 1 and summary["status"] == "error" and summary["error_code"] == code
    assert summary["test_case_count"] == 0


def test_session_child_without_boofuzz(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "boofuzz", None)
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT)
    assert rc == 1 and summary["error_code"] == "BOOFUZZ_MISSING"


def test_session_child_stops_after_the_case_in_flight_on_sigterm(tmp_path, fake_boofuzz):
    before = signal.getsignal(signal.SIGTERM)
    FakeSession.plan = ["ok", "ok", "term"] + ["ok"] * 50
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT)
    assert rc == 0 and summary["status"] == "ok"
    assert summary["stopped_early"] is True and summary["exhausted"] is False
    assert summary["test_case_count"] == 3 and summary["last_case_index"] == 3
    assert FakeSession.last._index_end == 3
    assert signal.getsignal(signal.SIGTERM) is before


def test_session_child_stops_while_the_target_is_down(tmp_path, fake_boofuzz):
    FakeSession.plan = ["ok", "ok", "down", "ok"]
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT)
    session = FakeSession.last
    assert rc == 0 and summary["stopped_early"] is True and summary["forced_stop"] is False
    assert session.restart_timeout and session.restart_sleep_time == 0
    # The case that never reached the target is not counted, and a resume repeats it.
    assert summary["test_case_count"] == 2 and summary["last_case_index"] == 2
    assert summary["target_unreachable"] is True and summary["connect_retries"] == 3


def test_a_resumed_session_says_how_far_it_is_on_the_way_to_its_case(tmp_path, monkeypatch):
    monkeypatch.setattr(qa_protocol, "PROGRESS_INTERVAL_SECONDS", 0)
    seen, ran = [], []

    class Session:
        total_mutant_index = 0

        def _main_fuzz_loop(self, cases):
            for case in cases:
                if case >= 2500:
                    ran.append(case)

    def cases():
        for number in range(1, 2503):
            session.total_mutant_index = number
            yield number

    session = Session()
    tracker = qa_protocol._CaseTracker(sys.stdout, tmp_path / "progress.json", 2500,
                                       qa_protocol.qa_protocol_findings.FailureGroups("kv"))
    tracker.session = session
    monkeypatch.setattr(qa_protocol.qa_tools, "write_json_atomic", lambda _path, data: seen.append(data))
    qa_protocol._say_the_way_to_the_first_case(session, tracker)
    session._main_fuzz_loop(cases())
    assert [(item["passed_over"], item["resumes_at"], item["last_case_index"]) for item in seen] == [
        (1, 2500, 2499), (1001, 2500, 2499), (2001, 2500, 2499)]
    assert ran == [2500, 2501, 2502]
    # Once a case is open, this is over.
    tracker.open_test_case("", "kv:[kv.key:1]", 2500)
    tracker.write_progress(force=True)
    assert "resumes_at" not in seen[-1] and tracker.passed_over() == 0


def test_the_progress_line_names_the_way_to_the_first_case(capsys):
    qa_protocol.qa_tools.Progress().show({"state": "running", "elapsed_seconds": 5.0, "test_case_count": 0,
                                          "passed_over": 1200000, "resumes_at": 3402961})
    assert capsys.readouterr().err == "  0:05  going to case 3,402,961, where the campaign goes on. Now at 1,200,000\n"


def test_a_session_ends_when_its_target_does_not_come_back(tmp_path, fake_boofuzz, monkeypatch):
    monkeypatch.setattr(qa_protocol, "TARGET_WAIT_SECONDS", 0)
    monkeypatch.setattr(qa_protocol.os, "kill", lambda *_: pytest.fail("the retries did not end by themselves"))
    FakeSession.plan = ["ok", "ok", "down", "ok"]
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT)
    assert rc == 0 and summary["gave_up_on_target"] is True and summary["target_unreachable"] is True
    assert summary["stopped_early"] is False
    # Not the end of the campaign: a resume runs the case that never reached the target.
    assert summary["exhausted"] is False and summary["last_case_index"] == 2


@pytest.mark.parametrize(
    ("step", "cases", "last"),
    [
        # Cut short while waiting for the reply: the case does not count, and a resume repeats it.
        ("hang", 2, 2),
        # Cut short in sleep_time, after its checks: the case counts.
        ("hang-sleep", 3, 3),
    ],
)
def test_session_child_forces_a_stop_when_the_case_in_flight_is_slow(tmp_path, fake_boofuzz, monkeypatch,
                                                                       step, cases, last):
    monkeypatch.setattr(qa_protocol, "STOP_FORCE_SECONDS", 0.3)
    before = signal.getsignal(signal.SIGALRM)
    FakeSession.plan = ["ok", "ok", step] + ["ok"] * 5
    started = time.monotonic()
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT)
    assert time.monotonic() - started < 5
    assert rc == 0 and summary["status"] == "ok"
    assert summary["stopped_early"] is True and summary["forced_stop"] is True
    assert summary["test_case_count"] == cases and summary["last_case_index"] == last
    # boofuzz's "SIGINT received" error line is SPT's own stop, not an error of the campaign.
    assert summary["error_count"] == 0 and summary["target_unreachable"] is False
    assert signal.getsignal(signal.SIGALRM) is before and signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)


def test_session_child_keeps_its_stop_handling_when_the_script_replaces_it(tmp_path, fake_boofuzz):
    FakeSession.plan = ["ok", "term"] + ["ok"] * 20
    script = HOOK_SCRIPT + "\nimport signal\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n" + (
        "def define_campaign(session, ctx):\n"
        "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "    session.connect('first')\n"
    )
    rc, summary, _ = _child(tmp_path, script)
    assert rc == 0 and summary["stopped_early"] is True
    assert summary["test_case_count"] == 2 and summary["last_case_index"] == 2


def test_session_child_caps_its_log(tmp_path, fake_boofuzz, capsys):
    FakeSession.plan = ["fail"] * 200
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT, log_max_bytes=600)
    out = capsys.readouterr().out
    assert rc == 0 and summary["failure_count"] == 200 and summary["log_truncated"] is True
    assert len(out) < 600 + 100 and "log capped" in out


def test_session_child_refuses_a_non_loopback_host_unless_allowed(tmp_path, fake_boofuzz):
    FakeSession.plan = ["ok"]
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT, host="192.0.2.10")
    assert rc == 1 and summary["error_code"] == "LOCAL_TARGET_ONLY" and FakeSession.last is None
    rc, summary, _ = _child(tmp_path, HOOK_SCRIPT, host="192.0.2.10", extra=["--allow-non-loopback"])
    assert rc == 0 and summary["status"] == "ok" and FakeSession.last.kwargs["target"].connection.host == "192.0.2.10"


@pytest.mark.parametrize("allow_non_loopback", [False, True])
def test_the_session_child_command_parses_back_to_the_same_values(tmp_path, monkeypatch, allow_non_loopback):
    # The run tests replace _session_child_command with a fake child, so the parent-to-child flags are
    # checked here: every value must reach session-child, and none may fall back to its default.
    monkeypatch.delenv("JOB_ID", raising=False)
    values = {
        "campaign": tmp_path / "campaign.py", "host": "::1", "port": 4242, "protocol": "kv", "mode": "clean",
        "out_dir": tmp_path / "out", "index_start": 77, "max_cases": 0, "db_pass_cases": 50,
        "log_max_bytes": 123_456, "allow_non_loopback": allow_non_loopback,
        "known_failures": tmp_path / "known.json" if allow_non_loopback else None,
        "record_plan": tmp_path / "plan.json" if allow_non_loopback else None,
        "parent_pid": 4711 if allow_non_loopback else 0,
    }
    cmd = qa_protocol._session_child_command(**values)
    assert cmd[:4] == [sys.executable, "-I", "-B", str(Path(qa_protocol.__file__).resolve())]
    args = qa_protocol._parse_args(cmd[4:])
    assert args.command == "session-child"
    parsed = {
        "campaign": args.campaign, "host": args.host, "port": args.port, "protocol": args.protocol,
        "mode": args.mode, "out_dir": args.out, "index_start": args.index_start, "max_cases": args.max_cases,
        "db_pass_cases": args.db_pass_cases, "log_max_bytes": args.log_max_bytes,
        "allow_non_loopback": args.allow_non_loopback, "known_failures": args.known_failures,
        "record_plan": args.record_plan, "parent_pid": args.parent_pid,
    }
    assert parsed == values


def test_no_command_needs_a_job_id(monkeypatch, tmp_path):
    monkeypatch.delenv("JOB_ID", raising=False)
    args = qa_protocol._parse_args(["session-child", "--campaign", "c.py", "--host", "127.0.0.1", "--port", "1",
                                    "--out", str(tmp_path)])
    assert args.command == "session-child"
    assert qa_protocol._parse_args(["run", "--builtin-benign"]).job_id.startswith("job-")


# --------------------------------------------------------------------------------------------------
# The run command around a fake session child.
# --------------------------------------------------------------------------------------------------

FAKE_CHILD = r"""
import json, os, signal, sys, time
out, behavior, index_start = sys.argv[1], sys.argv[2], int(sys.argv[3])
open(os.path.join(out, "run-boofuzz.db"), "wb").close()

NO_FAILURES = {"failed_checks": 0, "beyond_limit": 0, "groups": []}
ONE_FAILURE = {"failed_checks": 1, "beyond_limit": 0, "groups": [{
    "key": "ab" * 32, "rule_id": "check-no-reply", "check": "no reply", "message_path": "kv", "fields": ["kv.key"],
    "occurrences": 1, "cases_with_other_fields": 0,
    "example_cases": [{"id": "case-0001", "index": 1, "name": "kv:[kv.key:1]"}]}]}

def summary(cases, stopped, **extra):
    data = {"status": "ok", "error_code": "", "test_case_count": cases, "failure_count": 1,
            "failing_case_ids": ["case-0001"], "failing_cases": [{"id": "case-0001", "name": "kv:[kv.key:1]"}],
            "failure_groups": ONE_FAILURE,
            "last_case_index": index_start + cases - 1,
            "stopped_early": stopped, "exhausted": False, "boofuzz_version": "fake"}
    data.update(extra)
    with open(os.path.join(out, "campaign-summary.json"), "w") as fh:
        json.dump(data, fh)

if behavior == "error":
    summary(0, False, status="error", error_code="CAMPAIGN_HOOK_MISSING", message="no hook", failure_count=0,
            failing_case_ids=[], failing_cases=[], failure_groups=NO_FAILURES)
    sys.exit(1)
if behavior in ("failures-then-error", "bad-groups-then-error"):
    summary(900, False, status="error", error_code="BOOFUZZ_ERROR", message="boofuzz stopped: IndexError")
    if behavior == "bad-groups-then-error":
        summary(900, False, status="error", error_code="BOOFUZZ_ERROR", message="boofuzz stopped: IndexError",
                failure_groups={"groups": "x"})
        os.unlink(os.path.join(out, "run-boofuzz.db"))
    sys.exit(1)
if behavior == "pairs":
    # Real grouping, like the session child's: only cases with two changed fields are left on a resume.
    sys.path.insert(0, sys.argv[4])
    import qa_protocol_findings as qpf
    known = json.load(open(sys.argv[5])) if sys.argv[5] else []
    groups = qpf.FailureGroups("spt-line", ("no reply",), known)
    name = "kv:[kv.key:1]" if index_start == 1 else "kv:[kv.a:0, kv.key:1]"
    groups.add("no reply", 1, index_start, name)
    summary(3, False, failure_groups=groups.export())
    sys.exit(0)
if behavior == "done":
    summary(3, False)
    sys.exit(0)
if behavior == "done-exhausted":
    summary(3, False, exhausted=True)
    sys.exit(0)
if behavior == "empty-exhausted":
    # boofuzz had no case left after index_start.
    summary(0, False, exhausted=True, failure_count=0, failing_case_ids=[], failing_cases=[],
            failure_groups=NO_FAILURES)
    sys.exit(0)
if behavior == "clean":
    summary(3, False, failure_count=0, failing_case_ids=[], failing_cases=[], failure_groups=NO_FAILURES)
    sys.exit(0)
if behavior == "no-groups":
    summary(3, False, failure_groups=None)
    sys.exit(0)
if behavior == "groups-do-not-add-up":
    summary(3, False, failure_count=2, failing_case_ids=["case-0001", "case-0002"])
    sys.exit(0)
if behavior == "unreachable":
    summary(3, True, target_unreachable=True, connect_retries=12, last_sent_case={"index": 3, "name": "kv:[kv.key:3]"})
    sys.exit(0)
if behavior == "budget":
    def stop(_s, _f):
        summary(7, True)
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
if behavior in ("late", "no-answer"):
    # On a resume, boofuzz was still on the way to the first case when the time was up.
    def stop(_s, _f):
        summary(0, True, failure_count=0, failing_case_ids=[], failing_cases=[], failure_groups=NO_FAILURES,
                passed_over=2 if behavior == "late" else 0)
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
if behavior == "ignore":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
if behavior in ("db-no-summary", "db-then-killed", "db-then-stuck"):
    # A session that died before it wrote its summary: only boofuzz's DB says what failed.
    import sqlite3
    conn = sqlite3.connect(os.path.join(out, "run-boofuzz.db"))
    conn.execute("CREATE TABLE cases (name TEXT, number INTEGER, timestamp TEXT)")
    conn.execute("CREATE TABLE steps (test_case_index INTEGER, type TEXT, description TEXT)")
    conn.executemany("INSERT INTO cases VALUES (?, ?, '')", [(f"kv:[kv.key:{i}]", i) for i in range(1, 1501)])
    conn.executemany("INSERT INTO steps VALUES (?, ?, ?)",
                     [(i, "fail", f"bad answer: secret-{i}") for i in range(1, 1501)] + [(2, "fail", "no reply")])
    conn.commit()
    conn.close()
    if behavior == "db-then-killed":
        os.kill(os.getpid(), signal.SIGKILL)
    if behavior == "db-then-stuck":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        while True:
            time.sleep(0.05)
    signal.signal(signal.SIGTERM, lambda _s, _f: os._exit(1))
    os.kill(os.getppid(), signal.SIGTERM)
    while True:
        time.sleep(0.05)
if behavior == "db-only":
    # A session that wrote no progress.json yet: the heartbeat reads boofuzz's DB instead.
    import sqlite3
    conn = sqlite3.connect(os.path.join(out, "run-boofuzz.db"))
    conn.execute("CREATE TABLE cases (name TEXT, number INTEGER, timestamp TEXT)")
    conn.execute("CREATE TABLE steps (test_case_index INTEGER, type TEXT, description TEXT)")
    conn.executemany("INSERT INTO cases VALUES (?, ?, '')", [(f"m{i}", i) for i in range(1, 5)])
    conn.executemany("INSERT INTO steps VALUES (?, ?, '')", [(1, "send"), (2, "fail"), (4, "fail"), (4, "fail")])
    conn.commit()
    conn.close()
    def stop(_s, _f):
        summary(4, True)
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    while True:
        time.sleep(0.05)
while True:
    with open(os.path.join(out, "progress.json"), "w") as fh:
        json.dump({"test_case_count": 2, "failure_count": 0}, fh)
    time.sleep(0.05)
"""


@pytest.fixture
def fake_child(monkeypatch):
    calls: list[dict] = []

    def _command(**kwargs):
        calls.append(kwargs)
        return [sys.executable, "-c", FAKE_CHILD, str(kwargs["out_dir"]), _command.behavior, str(kwargs["index_start"]),
                str(ROOT / "commands"), str(kwargs["known_failures"] or "")]

    _command.behavior = "done"
    monkeypatch.setattr(qa_protocol, "_session_child_command", _command)
    monkeypatch.setattr(qa_protocol, "SESSION_STOP_GRACE_SECONDS", 1.0)
    _command.calls = calls
    return _command


def _run(tmp_path, monkeypatch, extra: list[str], *, script_text: str = "def define_campaign(s, c): pass\n"):
    n = len(list(tmp_path.glob("art-*")))
    monkeypatch.setenv("JOB_ID", f"unit-proto-{n}")
    art = tmp_path / f"art-{n}"
    art.mkdir()
    script = tmp_path / "campaign.py"
    if not script.exists() or script.read_text(encoding="utf-8") != script_text:
        script.write_text(script_text, encoding="utf-8")
    hb = tmp_path / f"hb-{n}.jsonl"
    rc = qa_protocol.main(["run", "--artifacts-dir", str(art), "--workspace", str(tmp_path), "--campaign", "campaign.py",
                           "--heartbeat-file", str(hb), "--heartbeat-interval", "0.5", *extra])
    report = jobs.report(art / "job-report.json")
    camp_path = art / "results/protocol-fuzzing/normalized/protocol-campaign.json"
    camp = json.loads(camp_path.read_text(encoding="utf-8")) if camp_path.is_file() else {}
    beats = jobs.beats(hb) if hb.is_file() else []
    return rc, report, camp, beats


def test_budget_end_is_the_planned_end(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "budget"
    rc, report, camp, beats = _run(tmp_path, monkeypatch, ["--max-cases", "0", "--timeout", "2"])
    assert rc == 0 and report["status"] == "success" and report["stop_reason"] == "completed"
    assert camp["budget_reached"] is True and camp["cancelled"] is False and camp["test_case_count"] == 7
    assert camp["planned_seconds"] == 2 and camp["max_cases"] == 0 and camp["db_file"] == qa_protocol.DB_NAME
    assert camp["failing_cases"] == [{"id": "case-0001", "name": "kv:[kv.key:1]"}]
    assert [b["state"] for b in beats][:2] == ["starting", "running"]
    assert beats[-1]["state"] == "completed" and beats[-1]["budget_reached"] is True
    assert beats[-1]["test_case_count"] == 7
    assert any(b["state"] == "running" and b["test_case_count"] == 2 for b in beats), "progress.json not read"
    assert fake_child.calls[0]["max_cases"] == 0


def test_a_child_that_ignores_the_budget_stop_is_an_error(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "ignore"
    rc, report, camp, beats = _run(tmp_path, monkeypatch, ["--timeout", "1"])
    assert rc == 1 and report["error_code"] == "BOOFUZZ_STOP_TIMEOUT" and camp == {}
    assert beats[-1]["state"] == "error" and beats[-1]["error_code"] == "BOOFUZZ_STOP_TIMEOUT"


def test_a_target_that_stopped_answering_is_reported(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "unreachable"
    rc, report, camp, beats = _run(tmp_path, monkeypatch, [])
    assert rc == 0 and report["stop_reason"] == "completed"
    assert camp["target_unreachable"] is True and camp["connect_retries"] == 12
    assert beats[-1]["state"] == "completed" and beats[-1]["target_unreachable"] is True
    # The job does not fail yet, but its report and findings say so.
    assert report["target_unreachable"] is True and "target unreachable" in report["message"]
    result = json.loads((tmp_path / "art-0/results/protocol-fuzzing/tool-result.json").read_text(encoding="utf-8"))
    assert [f["rule_id"] for f in result["findings"]] == ["check-no-reply", "target-unreachable"]
    assert "12 failed connects" in result["findings"][1]["message"]
    assert result["findings"][1]["last_case"] == {"id": "case-0003", "index": 3, "name": "kv:[kv.key:3]"}
    assert result["summary"]["high"] == result["summary"]["total"] == camp["finding_count"] == 2


def test_a_reachable_target_adds_no_unreachable_finding(tmp_path, monkeypatch, fake_child):
    rc, report, _camp, _beats = _run(tmp_path, monkeypatch, [])
    assert rc == 0 and report["target_unreachable"] is False and "unreachable" not in report["message"]
    result = json.loads((tmp_path / "art-0/results/protocol-fuzzing/tool-result.json").read_text(encoding="utf-8"))
    assert [f["rule_id"] for f in result["findings"]] == ["check-no-reply"]


def _results(tmp_path, run=0):
    """(tool-result.json, the SARIF file or None) of a run."""
    base = tmp_path / f"art-{run}/results/protocol-fuzzing"
    sarif = base / "normalized" / qa_protocol.SARIF_NAME
    return (json.loads((base / "tool-result.json").read_text(encoding="utf-8")),
            json.loads(sarif.read_text(encoding="utf-8")) if sarif.is_file() else None)


def test_a_failure_becomes_a_finding_and_a_sarif_result(tmp_path, monkeypatch, fake_child):
    rc, report, camp, _beats = _run(tmp_path, monkeypatch, [])
    result, sarif = _results(tmp_path)
    assert rc == 0 and report["status"] == "success" and report["campaign"]["finding_count"] == 1
    finding, = result["findings"]
    assert result["summary"] == {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}
    assert finding["occurrences"] == 1 and finding["first_case"]["id"] == "case-0001"
    assert "lead, not a confirmed bug" in finding["message"]
    sarif_result, = sarif["runs"][0]["results"]
    assert sarif_result["ruleId"] == finding["rule_id"] == "check-no-reply"
    assert [p["fullyQualifiedName"] for p in sarif_result["locations"][0]["logicalLocations"]] == ["kv", "kv:kv.key"]
    assert sarif_result["partialFingerprints"] == finding["partial_fingerprints"]
    assert camp["sarif_file"] == qa_protocol.SARIF_NAME and camp["finding_count"] == camp["failed_check_count"] == 1
    assert camp["failed_checks_beyond_finding_limit"] == 0
    for name, data in (("protocol-campaign", camp), ("tool-result", result)):
        schema = json.loads((ROOT / f"schemas/{name}.schema.json").read_text(encoding="utf-8"))
        assert list(Draft7Validator(schema).iter_errors(data)) == []
    summary_md = (tmp_path / "art-0/results/protocol-fuzzing/reports/protocol-summary.md").read_text(encoding="utf-8")
    assert "- Findings: 1\n" in summary_md and "Each one is a lead, not a confirmed bug." in summary_md and finding["id"] in summary_md
    manifest = json.loads((tmp_path / "art-0/manifest.json").read_text(encoding="utf-8"))
    assert f"results/protocol-fuzzing/normalized/{qa_protocol.SARIF_NAME}" in {a["path"] for a in manifest["artifacts"]}


def test_a_job_says_what_it_does_and_ends_with_its_summary(tmp_path, monkeypatch, fake_child, capsys):
    _run(tmp_path, monkeypatch, [])
    said = capsys.readouterr()
    summary = (tmp_path / "art-0/results/protocol-fuzzing/reports/protocol-summary.md").read_text(encoding="utf-8")
    # It says first why there is no dashboard, then what the fuzzer is.
    assert said.err.startswith("No dashboard: this job has no terminal. Start it in a terminal window.\nThe fuzzer is boofuzz ") and said.err.count("No dashboard") == 1 and "\nFuzzing 127.0.0.1:" in said.err
    assert "starts it again" not in said.err and "- Engine: boofuzz " in summary
    assert " Ctrl+C or docker stop -t 60 ends it and keeps the results." in said.err
    assert said.err.endswith("\n" + summary + "\n") and "| Protocol check failed: no reply | kv      | kv.key        |" in summary
    assert "Stopped early" not in summary and "raw/target" not in summary
    # A program that reads stdout gets the report, as always.
    assert jobs.told(said.out) == jobs.told(tmp_path / "art-0/job-report.json")


def test_a_clean_run_has_an_empty_sarif_file(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "clean"
    rc, _report, camp, _beats = _run(tmp_path, monkeypatch, [])
    result, sarif = _results(tmp_path)
    assert rc == 0 and result["findings"] == [] and result["summary"]["total"] == camp["finding_count"] == 0
    assert sarif["runs"][0]["results"] == []


@pytest.mark.parametrize("behavior", ["no-groups", "groups-do-not-add-up"])
def test_failures_without_matching_groups_are_an_error(tmp_path, monkeypatch, fake_child, behavior):
    fake_child.behavior = behavior
    rc, report, camp, beats = _run(tmp_path, monkeypatch, [])
    result, sarif = _results(tmp_path)
    assert rc == 1 and report["error_code"] == "BOOFUZZ_FAILED" and "malformed" in report["message"]
    # A failed job has no SARIF file: an empty one would read as a clean run.
    assert sarif is None and result["status"] == "error" and camp == {} and beats[-1]["state"] == "error"


DB_SCRIPT = ("def check(log, reply):\n    log.log_fail(f'bad answer: {reply}')\n    log.log_fail('no reply')\n"
             "def define_campaign(s, c): pass\n")


@pytest.mark.parametrize(
    ("behavior", "code", "rules", "cases", "failures"),
    [
        ("failures-then-error", "BOOFUZZ_ERROR", [("check-no-reply", 1)], 900, 1),
        # Killed or stuck before it wrote a summary: boofuzz's DB has the failures.
        ("db-then-killed", "BOOFUZZ_FAILED", [("check-bad-answer", 1500), ("check-no-reply", 1)], 1500, 1500),
        ("db-then-stuck", "BOOFUZZ_STOP_TIMEOUT", [("check-bad-answer", 1500), ("check-no-reply", 1)], 1500, 1500),
    ],
)
def test_a_job_that_ends_in_an_error_still_reports_its_failures(tmp_path, monkeypatch, fake_child, behavior, code,
                                                                rules, cases, failures):
    fake_child.behavior = behavior
    state = tmp_path / "state"
    state.mkdir()
    rc, report, camp, beats = _run(tmp_path, monkeypatch, ["--timeout", "2", "--state-dir", str(state)],
                                   script_text=DB_SCRIPT)
    result, sarif = _results(tmp_path)
    assert rc == 1 and report["error_code"] == code and result["status"] == "error"
    assert [(f["rule_id"], f["occurrences"]) for f in result["findings"]] == rules
    assert result["summary"]["high"] == result["summary"]["total"] == len(rules)
    assert "secret-" not in json.dumps([result, report, beats])
    assert (beats[-1]["state"], beats[-1]["test_case_count"], beats[-1]["failure_count"]) == ("error", cases, failures)
    # No SARIF and no record: the job is not a completed one. Its progress is kept, and the next job that ends
    # well reports its failures again, because no SARIF file has them.
    assert sarif is None and camp == {}
    saved = json.loads((state / "protocol-state.json").read_text(encoding="utf-8"))
    assert (saved["last_stop_reason"], saved["last_case_index"], saved["run_count"]) == ("error", cases, 0)
    fake_child.behavior = "clean"
    rc, report, camp, _beats = _run(tmp_path, monkeypatch, ["--state-dir", str(state), "--resume"], script_text=DB_SCRIPT)
    later, sarif = _results(tmp_path, 1)
    assert rc == 0 and fake_child.calls[1]["index_start"] == cases + 1 and "earlier job(s)" in report["message"]
    assert [f["id"] for f in later["findings"]] == [f"{f['id']}-from-failed-job" for f in result["findings"]]
    assert [f["partial_fingerprints"] for f in later["findings"]] == [f["partial_fingerprints"] for f in result["findings"]]
    assert [r["properties"]["carried_from"] for r in sarif["runs"][0]["results"]] == [
        {"job_id": "unit-proto-0", "reason": "error"}] * len(rules)
    assert camp["failure_count"] == 0 and camp["finding_count"] == len(rules)
    assert [(c["job_id"], c["failure_count"], c["finding_count"]) for c in camp["carried_over"]] == [
        ("unit-proto-0", failures, len(rules))]
    assert "secret-" not in json.dumps([later, sarif, camp, report, saved])


def test_failures_that_cannot_be_read_do_not_hide_the_error(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "bad-groups-then-error"
    rc, report, _camp, beats = _run(tmp_path, monkeypatch, [])
    result, _sarif = _results(tmp_path)
    assert rc == 1 and report["error_code"] == beats[-1]["error_code"] == "BOOFUZZ_ERROR" and result["findings"] == []
    assert report["message"].startswith("boofuzz stopped: IndexError; failures found before this error could not be read")
    assert "campaign-summary.json: no failure groups; no case in the records or run-boofuzz.db" in report["message"]


def test_a_script_error_before_any_case_has_no_finding_and_a_plain_message(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "error"
    _rc, report, _camp, _beats = _run(tmp_path, monkeypatch, [])
    assert report["message"] == "no hook" and _results(tmp_path)[0]["findings"] == []


def test_a_resumed_job_keeps_the_finding_of_the_first_one(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "pairs"
    state = tmp_path / "state"
    state.mkdir()
    flags = ["--state-dir", str(state), "--resume"]
    for _ in range(2):
        rc, _report, camp, _beats = _run(tmp_path, monkeypatch, flags)
        assert rc == 0 and camp["known_failures_dropped"] == 0
    (first,), (later,) = _results(tmp_path, 0)[0]["findings"], _results(tmp_path, 1)[0]["findings"]
    assert first["partial_fingerprints"] == later["partial_fingerprints"] and later["fields"] == ["kv.key"]
    assert (first["cases_with_other_fields"], later["cases_with_other_fields"]) == (0, 1)
    assert fake_child.calls[0]["known_failures"] is None and fake_child.calls[1]["known_failures"].is_file()
    # A job without failures of its own keeps what is known, and so does a job past the end.
    saved = json.loads((state / "protocol-state.json").read_text(encoding="utf-8"))["known_failures"]
    assert saved == list(first["partial_fingerprints"].values())
    fake_child.behavior = "empty-exhausted"
    for _ in range(2):
        assert _run(tmp_path, monkeypatch, flags)[0] == 0
        assert json.loads((state / "protocol-state.json").read_text(encoding="utf-8"))["known_failures"] == saved


@pytest.mark.parametrize("change", [{"known_failures": "x"}, {"known_failures": ["short"]}, {"known_failures_dropped": -1}])
def test_a_state_with_malformed_known_failures_is_refused(tmp_path, monkeypatch, fake_child, change):
    state = tmp_path / "state"
    state.mkdir()
    flags = ["--state-dir", str(state), "--resume"]
    assert _run(tmp_path, monkeypatch, flags)[0] == 0
    path = state / "protocol-state.json"
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), **change}), encoding="utf-8")
    rc, report, _camp, _beats = _run(tmp_path, monkeypatch, flags)
    assert rc == 1 and report["error_code"] == "STATE_CORRUPT" and len(fake_child.calls) == 1


def test_a_state_from_before_known_failures_is_accepted(tmp_path, monkeypatch, fake_child):
    state = tmp_path / "state"
    state.mkdir()
    flags = ["--state-dir", str(state), "--resume"]
    assert _run(tmp_path, monkeypatch, flags)[0] == 0
    path = state / "protocol-state.json"
    saved = json.loads(path.read_text(encoding="utf-8"))
    old = {name: saved[name] for name in ("schema_version", "protocol", "mode", "script_sha256", "last_case_index",
                                          "run_count", "last_job_id", "last_stop_reason", "exhausted", "updated_at")}
    path.write_text(json.dumps(old), encoding="utf-8")
    assert _run(tmp_path, monkeypatch, flags)[0] == 0 and fake_child.calls[1]["known_failures"] is None


def test_an_error_after_the_campaign_keeps_the_findings_but_leaves_no_sarif(tmp_path, monkeypatch, fake_child):
    def _full_disk(_findings):
        raise OSError("no space left")

    state = tmp_path / "state"
    state.mkdir()
    flags = ["--state-dir", str(state), "--resume"]
    with monkeypatch.context() as patch:
        patch.setattr(qa_protocol, "_findings_markdown", _full_disk)
        rc, report, _camp, _beats = _run(tmp_path, monkeypatch, flags)
    result, sarif = _results(tmp_path)
    assert rc == 1 and report["status"] == result["status"] == "error" and sarif is None
    assert result["summary"]["total"] == len(result["findings"]) == 1
    # The next job reports it in its SARIF file, as found by a job that failed, not by one that was killed.
    fake_child.behavior = "clean"
    assert _run(tmp_path, monkeypatch, flags)[0] == 0
    finding, = _results(tmp_path, 1)[0]["findings"]
    assert finding["carried_from"] == {"job_id": "unit-proto-0", "reason": "error"}


def test_a_missing_sarif_writer_stops_the_job_before_the_campaign(tmp_path, monkeypatch, fake_child):
    monkeypatch.setattr(qa_protocol, "SARIF_WRITER", tmp_path / "gone.py")
    rc, report, _camp, _beats = _run(tmp_path, monkeypatch, [])
    assert rc == 1 and report["error_code"] == "SARIF_WRITER_MISSING" and fake_child.calls == []


def test_a_cancelled_run_without_a_summary_takes_its_findings_from_the_db(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "db-no-summary"
    rc, _report, camp, _beats = _run(tmp_path, monkeypatch, [], script_text=DB_SCRIPT)
    result, sarif = _results(tmp_path)
    assert rc == 0 and camp["stop_reason"] == "cancelled" and camp["failure_count"] == 1500
    assert [(f["rule_id"], f["occurrences"]) for f in result["findings"]] == [
        ("check-bad-answer", 1500), ("check-no-reply", 1)]
    assert camp["failed_check_count"] == 1501 and result["summary"]["high"] == 2
    # The lists are capped, and the record says so.
    assert len(camp["failing_case_ids"]) == len(camp["failing_cases"]) == qa_protocol.MAX_FAILING_IDS
    assert camp["failing_case_ids_truncated"] is True and camp["failing_cases"][0]["name"] == "kv:[kv.key:1]"
    assert "secret-" not in json.dumps([result, sarif])


@pytest.mark.parametrize("progress, cases, last", [
    (None, 1500, 1500), ("{", 1500, 1500), ('{"test_case_count": 9000, "last_case_index": 9001}', 9000, 9001),
    ('{"test_case_count": 7, "last_case_index": 7}', 1500, 1500)])
def test_the_db_alone_does_not_undercount_the_cases(tmp_path, monkeypatch, fake_child, progress, cases, last):
    # The DB keeps every failing case but only the last passing ones.
    real = qa_protocol._db_counts

    def counted(db_path, *args):
        if progress is not None:
            db_path.with_name(qa_protocol.PROGRESS_NAME).write_text(progress)
        return real(db_path, *args)

    monkeypatch.setattr(qa_protocol, "_db_counts", counted)
    fake_child.behavior = "db-no-summary"
    _rc, _report, camp, _beats = _run(tmp_path, monkeypatch, [], script_text=DB_SCRIPT)
    assert (camp["test_case_count"], camp["last_case_index"]) == (cases, last)


CHECKING_SCRIPT = """
def check(log, reply):
    log.log_fail(f"internal error reply: {reply!r}")
    log.log_fail("no reply")

def define_campaign(session, ctx):
    session.connect("first")
"""


def test_session_child_groups_failures_past_every_list_cap(tmp_path, fake_boofuzz, monkeypatch):
    monkeypatch.setattr(qa_protocol, "MAX_FAILING_IDS", 3)
    payload = "hunter2"
    FakeSession.plan = [(f"set:[set.value:{i}]", [f"internal error reply: b'{payload}{i}'"]) for i in range(20)]
    FakeSession.plan += [("set:[set.key:0]", ["no reply", "no reply"]), "ok"]
    rc, summary, _ = _child(tmp_path, CHECKING_SCRIPT)
    groups = summary["failure_groups"]
    assert rc == 0 and summary["failure_count"] == 21 and len(summary["failing_case_ids"]) == 3
    assert [(g["rule_id"], g["fields"], g["occurrences"]) for g in groups["groups"]] == [
        ("check-internal-error-reply", ["set.value"], 20), ("check-no-reply", ["set.key"], 1)]
    assert groups["failed_checks"] == 21 and payload not in json.dumps(groups)


def test_a_forced_stop_waits_for_a_failure_being_counted(tmp_path, fake_boofuzz, monkeypatch):
    # Two stop signals while a failure is being counted: the case count and the groups must still agree.
    real_add = qa_protocol.qa_protocol_findings.FailureGroups.add

    def _add(self, *args):
        os.kill(os.getpid(), signal.SIGTERM)
        os.kill(os.getpid(), signal.SIGTERM)
        real_add(self, *args)

    monkeypatch.setattr(qa_protocol.qa_protocol_findings.FailureGroups, "add", _add)
    FakeSession.plan = ["ok", ("set:[set.key:0]", ["no reply"]), "hang"] + ["ok"] * 5
    rc, summary, _ = _child(tmp_path, CHECKING_SCRIPT)
    assert rc == 0 and summary["stopped_early"] is True
    assert summary["failure_count"] == summary["failure_groups"]["failed_checks"] == 1


def test_a_second_stop_during_the_count_interrupts_a_slow_case_soon(tmp_path, fake_boofuzz, monkeypatch):
    # The deferred forced stop must come right after the count, not STOP_FORCE_SECONDS later.
    real_add = qa_protocol.qa_protocol_findings.FailureGroups.add

    def _add(self, *args):
        os.kill(os.getpid(), signal.SIGTERM)
        os.kill(os.getpid(), signal.SIGTERM)
        real_add(self, *args)

    monkeypatch.setattr(qa_protocol.qa_protocol_findings.FailureGroups, "add", _add)
    monkeypatch.setattr(qa_protocol._CaseTracker, "_line", lambda *_args: time.sleep(30))
    monkeypatch.setattr(qa_protocol, "STOP_FORCE_SECONDS", 10.0)
    FakeSession.plan = [("set:[set.key:0]", ["no reply"]), "ok"]
    started = time.monotonic()
    rc, summary, _ = _child(tmp_path, CHECKING_SCRIPT)
    assert time.monotonic() - started < 5 and rc == 0 and summary["forced_stop"] is True
    assert summary["failure_count"] == summary["failure_groups"]["failed_checks"] == 1


def test_session_child_uses_the_known_failures_and_refuses_malformed_ones(tmp_path, fake_boofuzz):
    key = qa_protocol.qa_protocol_findings.fingerprint("kv", "check-no-reply", "set", ("set.value",))
    known = tmp_path / "known.json"
    known.write_text(json.dumps([key]), encoding="utf-8")
    FakeSession.plan = [("set:[set.key:0, set.value:0]", ["no reply"])]
    rc, summary, _ = _child(tmp_path, CHECKING_SCRIPT, extra=["--known-failures", str(known)])
    group, = summary["failure_groups"]["groups"]
    assert rc == 0 and group["key"] == key and group["fields"] == ["set.value"]
    known.write_text('["short"]', encoding="utf-8")
    rc, summary, _ = _child(tmp_path, CHECKING_SCRIPT, extra=["--known-failures", str(known)])
    assert rc == 1 and summary["error_code"] == "KNOWN_FAILURES_INVALID" and summary["test_case_count"] == 0


def test_session_child_records_the_last_case_that_sent_data(tmp_path, fake_boofuzz):
    FakeSession.plan = ["ok", "ok", "down", "ok"]
    _rc, summary, _ = _child(tmp_path, HOOK_SCRIPT)
    assert summary["target_unreachable"] is True and summary["last_sent_case"] == {"index": 2, "name": "msg:2"}


def test_a_used_artifacts_dir_still_ends_with_an_error_heartbeat(tmp_path, monkeypatch, fake_child):
    monkeypatch.setenv("JOB_ID", "unit-proto-used")
    art = tmp_path / "art"
    art.mkdir()
    (art / "old.txt").write_text("x", encoding="utf-8")
    hb = tmp_path / "hb.jsonl"
    rc = qa_protocol.main(["run", "--artifacts-dir", str(art), "--builtin-benign", "--heartbeat-file", str(hb)])
    beats = jobs.beats(hb)
    assert rc == 1 and len(beats) == 1
    assert beats[0]["state"] == "error" and "old.txt" in beats[0]["message"]


def test_an_error_before_the_job_log_opens_is_the_one_that_is_shown(tmp_path, monkeypatch, fake_child, capsys):
    real = Path.open

    def _open(self, *args, **kwargs):
        if self.name == "protocol-fuzzing.log":
            raise OSError(28, "No space left on device")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _open)
    monkeypatch.setenv("JOB_ID", "unit-proto-full")
    art = tmp_path / "art"
    art.mkdir()
    assert qa_protocol.main(["run", "--artifacts-dir", str(art), "--builtin-benign"]) == 1
    assert "No space left on device" in capsys.readouterr().err


def test_only_a_python_that_can_make_other_cases_refuses_a_resume(tmp_path, monkeypatch, fake_child):
    state = tmp_path / "state"
    state.mkdir()
    flags = ["--state-dir", str(state), "--resume"]
    for version, rc in ((("3", "11", "4"), 0), (("3", "11", "9"), 0), (("3", "12", "0"), 0), (("3", "13", "0"), 1),
                        (("3", "11", "4"), 0)):
        monkeypatch.setattr(qa_protocol.platform, "python_version_tuple", lambda version=version: version)
        assert _run(tmp_path, monkeypatch, flags)[0] == rc


def test_an_unexpected_error_still_ends_with_an_error_heartbeat(tmp_path, monkeypatch, fake_child):
    def _broken(_path):
        raise RuntimeError("summary reader broke")

    monkeypatch.setattr(qa_protocol, "_read_summary", _broken)
    monkeypatch.setenv("JOB_ID", "unit-proto-broken")
    art = tmp_path / "art"
    art.mkdir()
    (tmp_path / "campaign.py").write_text("def define_campaign(s, c): pass\n", encoding="utf-8")
    hb = tmp_path / "hb.jsonl"
    assert qa_protocol.main(["run", "--artifacts-dir", str(art), "--workspace", str(tmp_path), "--campaign", "campaign.py",
                             "--heartbeat-file", str(hb)]) == 1
    report = jobs.report(art / "job-report.json")
    assert report["error_code"] == "INTERNAL_ERROR" and "summary reader broke" in report["message"]
    beats = jobs.beats(hb)
    states = [b["state"] for b in beats]
    assert states[0] == "starting" and states[-1] == "error" and states.count("error") == 1
    assert "summary reader broke" in beats[-1]["message"]


@pytest.mark.parametrize("name", ["_campaign_findings", "_summary_counts"])
def test_a_fault_in_what_comes_after_the_error_costs_no_report(tmp_path, monkeypatch, fake_child, capfd, name):
    def _broken(*_words, **_more):
        raise KeyError("a second fault")

    monkeypatch.setattr(qa_protocol, name, _broken)
    monkeypatch.setenv("JOB_ID", "unit-proto-again")
    art = tmp_path / "art"
    art.mkdir()
    (tmp_path / "campaign.py").write_text("def define_campaign(s, c): pass\n", encoding="utf-8")
    assert qa_protocol.main(["run", "--artifacts-dir", str(art), "--workspace", str(tmp_path), "--campaign", "campaign.py"]) == 1
    told = jobs.told(capfd.readouterr().out)
    assert told == jobs.told(art / "job-report.json") and told["error"]["code"] == "INTERNAL_ERROR" and "a second fault" in told["error"]["message"]
    assert jobs.told(art / "heartbeat.json")["error"]["code"] == "INTERNAL_ERROR"


def test_a_job_that_fails_after_its_sarif_file_leaves_none(tmp_path, monkeypatch, fake_child):
    def _broken(*_words, **_more):
        raise KeyError("a fault")

    fake_child.behavior = "budget"
    monkeypatch.setattr(qa_protocol.job_answers, "protocol_gaps", _broken)
    assert _run(tmp_path, monkeypatch, ["--max-cases", "0", "--timeout", "2"])[0] == 1
    normalized = tmp_path / "art-0/results/protocol-fuzzing/normalized"
    assert (normalized / "protocol-campaign.json").exists() and not list(normalized.glob("*.sarif"))


def test_a_campaign_that_could_not_be_read_is_not_thrown_away(tmp_path, monkeypatch, fake_child):
    def _broken(*_words, **_more):
        raise KeyError("a fault")

    fake_child.behavior = "budget"
    flags = ["--state-dir", str(tmp_path / "state"), "--resume", "--max-cases", "0", "--timeout", "2"]
    (tmp_path / "state").mkdir()
    with monkeypatch.context() as broken:
        broken.setattr(qa_protocol, "_summary_counts", _broken)
        assert _run(tmp_path, monkeypatch, flags)[0] == 1
    rc, report, camp, _beats = _run(tmp_path, monkeypatch, flags)
    assert rc == 0 and report["campaign"]["resumed"] is True
    assert [item["job_id"] for item in camp["carried_over"]] == ["unit-proto-0"]


def test_a_heartbeat_failure_after_an_unexpected_error_does_not_hide_it(tmp_path, monkeypatch, fake_child):
    # After an unexpected error the final heartbeat cannot be written either. That must not hide the real error.
    def _broken(_path):
        raise RuntimeError("summary reader broke")

    real_append, failed = qa_tools.append_heartbeat, []

    def _append(path, payload):
        if payload["status"] == "error":
            failed.append(payload)
            raise OSError("heartbeat disk full")
        real_append(path, payload)

    monkeypatch.setattr(qa_protocol, "_read_summary", _broken)
    monkeypatch.setattr(qa_tools, "append_heartbeat", _append)
    monkeypatch.setenv("JOB_ID", "unit-proto-late-hb")
    art = tmp_path / "art"
    art.mkdir()
    (tmp_path / "campaign.py").write_text("def define_campaign(s, c): pass\n", encoding="utf-8")
    hb = tmp_path / "hb.jsonl"
    assert qa_protocol.main(["run", "--artifacts-dir", str(art), "--workspace", str(tmp_path), "--campaign", "campaign.py",
                             "--heartbeat-file", str(hb)]) == 1
    assert failed and "summary reader broke" in jobs.report(art / "job-report.json")["message"]
    assert jobs.beats(hb)[0]["state"] == "starting"


def test_the_heartbeat_reads_the_db_when_there_is_no_progress_file(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "db-only"
    rc, _report, camp, beats = _run(tmp_path, monkeypatch, ["--max-cases", "0", "--timeout", "2"])
    assert rc == 0 and camp["test_case_count"] == 4
    running = [b for b in beats if b["state"] == "running" and b["test_case_count"]]
    assert running and running[-1]["test_case_count"] == 4 and running[-1]["failure_count"] == 2


def test_script_errors_reach_the_report_and_the_final_heartbeat(tmp_path, monkeypatch, fake_child):
    fake_child.behavior = "error"
    rc, report, _camp, beats = _run(tmp_path, monkeypatch, [])
    assert rc == 1 and report["error_code"] == "CAMPAIGN_HOOK_MISSING"
    assert beats[-1]["state"] == "error" and beats[-1]["error_code"] == "CAMPAIGN_HOOK_MISSING"


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (["--max-cases", "-1"], "BAD_MAX_CASES"),
        (["--max-cases", str(qa_protocol.MAX_CASES_LIMIT + 1)], "BAD_MAX_CASES"),
        (["--timeout", "-1"], "BAD_TIMEOUT"),
        (["--log-max-bytes", "10"], "BAD_LOG_MAX_BYTES"),
        (["--db-pass-cases", "-1"], "BAD_DB_PASS_CASES"),
    ],
)
def test_limits_and_a_final_heartbeat_on_early_errors(tmp_path, monkeypatch, fake_child, args, code):
    rc, report, _camp, beats = _run(tmp_path, monkeypatch, args)
    assert rc == 1 and report["error_code"] == code
    assert len(beats) == 1 and beats[0]["state"] == "error" and beats[0]["error_code"] == code
    assert fake_child.calls == []


def test_without_options_a_campaign_has_no_end(tmp_path, monkeypatch, fake_child, capsys):
    monkeypatch.setenv("JOB_ID", "endless")
    args = qa_protocol._parse_args(["run", "--builtin-benign"])
    assert (args.timeout, args.max_cases, args.db_pass_cases) == (0, 0, 100)
    rc, _report, camp, beats = _run(tmp_path, monkeypatch, ["--max-cases", "0", "--timeout", "0"])
    said = capsys.readouterr().err
    assert rc == 0 and (camp["planned_seconds"], camp["max_cases"], beats[-1]["planned_seconds"]) == (0, 0, 0)
    assert "until you stop it or no case is left. Ctrl+C or docker stop -t 60 ends it and keeps the results. --timeout 12h, or timeout in spt.toml, sets an end.\n" in said
    assert "It cannot go on after it ends, because it has no --state-dir.\n" in said and "s of 0s" not in said


def test_long_runs_are_accepted(tmp_path, monkeypatch, fake_child):
    rc, report, camp, beats = _run(
        tmp_path, monkeypatch, ["--max-cases", "0", "--timeout", str(60 * 24 * 3600),
                                "--db-pass-cases", "100"]
    )
    assert rc == 0 and report["stop_reason"] == "completed"
    assert camp["budget_reached"] is False and camp["test_case_count"] == 3 and camp["db_pass_cases"] == 100
    assert fake_child.calls[0]["db_pass_cases"] == 100
    assert beats[-1]["state"] == "completed"


def test_any_campaign_script_resumes_and_a_changed_script_is_refused(tmp_path, monkeypatch, fake_child):
    state = tmp_path / "state"
    state.mkdir()
    flags = ["--state-dir", str(state), "--resume"]
    rc, _report, camp, _beats = _run(tmp_path, monkeypatch, flags)
    assert rc == 0 and camp["index_start"] == 1 and camp["last_case_index"] == 3
    saved = json.loads((state / "protocol-state.json").read_text(encoding="utf-8"))
    assert saved["script_sha256"] == camp["script_sha256"] and saved["last_case_index"] == 3
    rc, _report, camp, _beats = _run(tmp_path, monkeypatch, flags)
    assert rc == 0 and camp["resumed"] is True and camp["index_start"] == 4 and fake_child.calls[-1]["index_start"] == 4
    rc, report, _camp, beats = _run(tmp_path, monkeypatch, flags, script_text="def define_campaign(s, c): s.connect(1)\n")
    assert rc == 1 and report["error_code"] == "RESUME_MISMATCH" and beats[-1]["error_code"] == "RESUME_MISMATCH"


def test_a_resume_of_an_exhausted_campaign_ends_as_completed(tmp_path, monkeypatch, fake_child):
    state = tmp_path / "state"
    state.mkdir()
    flags = ["--state-dir", str(state), "--resume"]
    fake_child.behavior = "done-exhausted"
    rc, _report, camp, _beats = _run(tmp_path, monkeypatch, flags)
    assert rc == 0 and camp["exhausted"] is True and camp["last_case_index"] == 3
    saved = json.loads((state / "protocol-state.json").read_text(encoding="utf-8"))
    assert saved["exhausted"] is True and saved["last_stop_reason"] == "completed"
    # The next jobs of the chain start no target and no session, and end as completed with 0 cases.
    for run in (2, 3):
        rc, report, camp, beats = _run(tmp_path, monkeypatch, flags)
        assert rc == 0 and report["status"] == "success" and report["stop_reason"] == "completed", report
        assert "exhausted" in report["message"]
        assert camp["test_case_count"] == 0 and camp["exhausted"] is True and camp["resumed"] is True
        assert camp["index_start"] == 4 and camp["last_case_index"] == 3
        # No session child ran: it would have written the results DB.
        assert len(fake_child.calls) == 1 and camp["db_file"] == ""
        assert [b["state"] for b in beats] == ["starting", "completed"]
        assert beats[-1]["exhausted"] is True and beats[-1]["test_case_count"] == 0
        saved = json.loads((state / "protocol-state.json").read_text(encoding="utf-8"))
        assert saved["exhausted"] is True and saved["run_count"] == run and saved["last_case_index"] == 3


def test_a_session_that_finds_no_case_left_on_a_resume_is_not_an_error(tmp_path, monkeypatch, fake_child, capsys):
    # A window that ended on the campaign's last case leaves a state that does not say exhausted yet.
    state = tmp_path / "state"
    state.mkdir()
    flags = ["--state-dir", str(state), "--resume"]
    rc, _report, camp, _beats = _run(tmp_path, monkeypatch, flags)
    assert rc == 0 and camp["exhausted"] is False
    fake_child.behavior = "empty-exhausted"
    capsys.readouterr()
    rc, report, camp, beats = _run(tmp_path, monkeypatch, flags)
    assert "\n- Resumed: at case 4, and no case was left\n" in capsys.readouterr().err
    assert rc == 0 and report["stop_reason"] == "completed" and len(fake_child.calls) == 2
    assert camp["test_case_count"] == 0 and camp["exhausted"] is True and camp["last_case_index"] == 3
    assert beats[-1]["state"] == "completed" and beats[-1]["exhausted"] is True
    assert json.loads((state / "protocol-state.json").read_text(encoding="utf-8"))["exhausted"] is True
    # A fresh campaign with no case at all is still an error.
    rc, report, _camp, _beats = _run(tmp_path, monkeypatch, [])
    assert rc == 1 and report["error_code"] == "ZERO_TEST_CASES"


def test_a_resume_whose_time_ends_before_its_first_case_says_what_to_do(tmp_path, monkeypatch, fake_child):
    state = tmp_path / "state"
    state.mkdir()
    flags = ["--state-dir", str(state), "--resume"]
    rc, _report, _camp, _beats = _run(tmp_path, monkeypatch, flags)
    assert rc == 0
    before = json.loads((state / "protocol-state.json").read_text(encoding="utf-8"))["last_case_index"]
    fake_child.behavior = "late"
    rc, report, _camp, _beats = _run(tmp_path, monkeypatch, [*flags, "--timeout", "1"])
    assert rc == 1 and report["error_code"] == "ZERO_TEST_CASES"
    assert report["message"] == ("Boofuzz executed zero test cases. It needed all 1s to get to case 4, where the campaign "
                                 "goes on. Pass a longer --timeout, or none")
    assert json.loads((state / "protocol-state.json").read_text(encoding="utf-8"))["last_case_index"] == before == 3
    # The first case was reached, and the target took no connection. More time does not help then.
    fake_child.behavior = "no-answer"
    rc, report, _camp, _beats = _run(tmp_path, monkeypatch, [*flags, "--timeout", "1"])
    assert rc == 1 and report["message"] == "Boofuzz executed zero test cases"


def test_builtin_and_template_scripts_define_the_hook():
    for name in ("benign_boofuzz_campaign.py", "campaign_template.py"):
        text = (ROOT / "examples/qa/protocol" / name).read_text(encoding="utf-8")
        assert f"def {qa_protocol.CAMPAIGN_HOOK}(session, ctx)" in text
        assert "Session(" not in text and "TCPSocketConnection" not in text
