"""The fuzzer's side of a target container, for commands/qa_protocol.py.

TargetClient asks the host command for a new target and waits for it. TargetWatch sits in the session child: it sees
that the target ended or no longer answers, says which cases can be the cause, and has it replaced before the next case.
"""

from __future__ import annotations

import itertools
import os
import shutil
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import qa_protocol_findings
import qa_protocol_handshake as handshake
import qa_protocol_hangs
import qa_protocol_memory
import qa_protocol_record
import qa_protocol_state
import qa_tools
from qa_protocol_transport import TCP, Transport, UdpReads

HOST = "127.0.0.1"
# A reset takes about a second. This is for an engine that hangs: the session ends then.
RESET_LIMIT_SECONDS = 300
# The last read of the log and its file can take 15 of these.
STOP_MARGIN_SECONDS = 30
# A first start fails at once, so that a wrong command line is not tried again and again.
LATER_START_TRIES = 3
# A new target that ends before it got a case, this often in a row, is a target that does not start.
IDLE_ENDS = 3
# How long the first target, and each one of a replay, must live after its port answered: a server that an empty connection
# kills ends here.
SETTLE_SECONDS = 0.5
# How long after the listener is gone, and after a refused connect, the engine may take to say that the target ended.
END_AFTER_LISTENER_SECONDS = 5.0
END_AFTER_REFUSAL_SECONDS = 1.0
# The listener of a crashed server can outlive its connection by some ms, while a thread of it still waits in accept().
# How long to look for that after a case without an answer, and how much of this may be spent on one target that lives.
LISTENER_GONE_SECONDS, LISTENER_GONE_BUDGET = 0.02, 2.0
NO_CONNECT_SECONDS = 10.0
SILENT_CASES = 10
# Hangs that follow each other closely are noticed 0, 1, 2, ... cases later than the first, and then from 0 again. Else bad
# values that are as far apart as a silence is long would meet each new target first, like in a field with only bad ones.
LATER_STEPS = 6
DEFAULT_RESET_SECONDS = 600
RESET_PER_START_SECOND = 20
POLL_SECONDS = 0.01
MAX_PATHS = 10_000  # messages of a campaign that are looked through for one
CASE_TIME_SECONDS = 1.0
# Of the cases since the last answer. The first ones are those that can be blamed.
MAX_SILENT_PORTS = 10_000
PROC_NET = Path("/proc/net")


def listens(port: int) -> bool:
    """Whether something listens on the port in this network namespace. Sends nothing. True when it cannot tell."""
    want = f":{port:04X}"
    for name in ("tcp", "tcp6"):
        try:
            with open(PROC_NET / name, encoding="ascii") as lines:
                next(lines, None)
                for line in lines:
                    fields = line.split(None, 4)
                    if fields[3] != "0A":
                        break  # listeners come first
                    if fields[1].endswith(want):
                        return True
        except FileNotFoundError:
            if name == "tcp":
                return True
            # A kernel without IPv6 has no tcp6, so nothing listens there.
        except (OSError, IndexError):
            return True
    return False


class TargetClient:
    """Speaks with the host command through its private directory."""

    def __init__(self, directory: Path, transport: Transport = TCP) -> None:
        self.transport = transport
        self._runner = directory / handshake.RUNNER_DIR
        self._request = directory / handshake.FUZZER_DIR / handshake.REQUEST_NAME
        self._times = directory / handshake.FUZZER_DIR / handshake.TIMES_NAME
        # What the job says of the target's log and threads, once read_signals was called.
        self.signals: qa_protocol_findings.SignalReport | None = None
        # How the target before the last requested one ended.
        self.previous: dict[str, Any] | None = None
        self.asked = False
        # "confirmed" or "not_confirmed" once stop was called.
        self.stopped = ""

    def state(self) -> dict[str, Any]:
        return handshake.read_state(self._runner / handshake.STATE_NAME)

    def check_runner(self) -> None:
        """QAToolError when the host command is gone or can start no more targets."""
        state = self.state()
        if state["state"] == "failed":
            raise qa_tools.QAToolError(state["error_code"] or "TARGET_RESET_FAILED", state["error"])
        if not handshake.lock_is_held(self._runner / handshake.LOCK_NAME):
            raise qa_tools.QAToolError("TARGET_RUNNER_GONE", "The host command that runs the target container is gone")

    def _ask(self, want: str, why: str, limit: float, cancelled: Callable[[], bool]) -> dict[str, Any] | None:
        """Make a request and return the state that answers it, None when cancelled, or QAToolError."""
        asked = handshake.read_request(self._request)
        n = max(self.state()["answered"], asked["n"] if asked is not None else 0) + 1
        handshake.write_request(self._request, n, want, why)
        self.asked = True
        deadline, look = time.monotonic() + limit, 0.0
        while True:
            state, now = self.state(), time.monotonic()
            if state["answered"] >= n and state["state"] != "failed":
                return state
            if now >= look or state["state"] == "failed":
                self.check_runner()
                look = now + 1
            if now >= deadline:
                raise qa_tools.QAToolError("TARGET_RESET_FAILED", f"The host command did not answer within {limit:g} s")
            if cancelled():
                return None
            time.sleep(POLL_SECONDS)

    def start(self, why: str, port: int, *, tries: int = LATER_START_TRIES,
              cancelled: Callable[[], bool] = lambda: False) -> dict[str, Any] | None:
        """Replace the target and wait until its port answers. Returns what the new segment says of its start.

        None when cancelled. QAToolError when no try gives a target that accepts connections.
        """
        problem, self.stopped = "", ""  # a stop that was confirmed was that of an earlier target
        for attempt in range(tries):
            state = self._ask("reset", why if attempt == 0 else "start_failed", RESET_LIMIT_SECONDS, cancelled)
            if state is None:
                return None
            if attempt == 0:
                self.previous = state["end"]
            problem = self._wait_for_port(state, port, SETTLE_SECONDS if why in ("first_start", "replay") else 0, cancelled)
            if not problem:
                container = state["container"]
                if container["signals"].get("file") and self._ask("look", why, RESET_LIMIT_SECONDS, cancelled) is None:
                    return None
                clean, at = container["start_state"] == "clean", qa_tools.utc_now()
                return {
                    "state": container["start_state"],
                    "reason": "container_started_by_spt" if clean else "container_with_kept_data",
                    "port": port, "at": at, "target_sha256": "", "probes": self.transport.probes(at),
                    "container_start": state["start"],
                }
            if cancelled():
                return None
        kept = self.state()["container"].get("kept_data") or []
        raise qa_tools.QAToolError(
            "TARGET_START_FAILED", f"The target container did not start{f' in {tries} tries' if tries > 1 else ''}: {problem}. "
            "See raw/target/ for its output" + (f". It keeps data that a reset does not touch: {', '.join(map(str, kept))}" if kept else ""))

    def memory(self, limit_mb: int, window: float = qa_protocol_memory.WINDOW_SECONDS) -> qa_protocol_memory.Watch:
        """What the host command reads of the target's memory."""
        return qa_protocol_memory.Watch(self._runner / handshake.MEMORY_NAME, limit_mb, window)

    def check_end(self, cancelled: Callable[[], bool]) -> None:
        """Have the host command ask the engine whether the target still runs. The next state says it."""
        self._ask("check", "not_answering", RESET_LIMIT_SECONDS, cancelled)

    def _wait_for_port(self, state: dict[str, Any], port: int, settle: float, cancelled: Callable[[], bool]) -> str:
        """Empty once this start of the target can be reached, else why it cannot."""
        what = f"{'UDP ' if self.transport.name == 'udp' else ''}port {port}"
        start, limit = state["start"], state["container"]["settings"]["ready_seconds"]
        deadline, answered = time.monotonic() + limit, 0.0
        while not cancelled():
            now, state = time.monotonic(), self.state()
            if state["start"] != start or state["state"] != "running":
                self.check_runner()  # it can be the host command that failed
                end = state["end"] or {}
                return (f"it ended with exit code {end.get('exit_code', 'unknown')} "
                        + (("after its port was open" if self.transport.name == "udp" else "after a connection without data") if answered
                           else f"before {what} {'was open' if self.transport.name == 'udp' else 'answered'}")
                        + (f" ({end['note']})" if end.get("note") else ""))
            if answered and now >= answered + settle:
                return ""
            if not answered:
                try:
                    self.transport.check(HOST, port, 0.25)
                    answered = time.monotonic()
                    continue
                except OSError as exc:
                    if now >= deadline:
                        hint = self.transport.problem(exc, port)
                        return (f"it runs, but {what} {'was not open' if self.transport.name == 'udp' else 'did not answer'} within {limit} s "
                                "(--target-ready-seconds)" + (f": {hint}" if hint else ""))
            time.sleep(0.1 if not answered else POLL_SECONDS)
        return "cancelled"

    def stop(self) -> dict[str, Any] | None:
        """Have the target stopped at the end of the session. Returns how it ended, None when that is not known."""
        try:
            limit = self.state()["container"]["settings"]["stop_seconds"] + STOP_MARGIN_SECONDS
            state = self._ask("stop", "session_ended", limit, lambda: False)
        except (ValueError, OSError):
            self.stopped = "not_confirmed"
            return None
        assert state is not None
        self.stopped = "confirmed"
        return state["end"] if state["end"] is not None and state["end"]["start"] == state["start"] else None

    def summary(self) -> dict[str, Any]:
        """What the job's report says of the target container."""
        try:
            facts = {**self.state()["container"], "stop": self.stopped or "not_asked"}
            if self.signals is not None:
                facts["signals"] = {**facts["signals"], "lines": self.signals.lines}
            return facts
        except (ValueError, OSError) as exc:
            return {"stop": self.stopped or "not_asked", "error": f"{type(exc).__name__}: {exc}"}

    def progress(self) -> dict[str, Any]:
        """What each heartbeat line says of the target container."""
        try:
            state = self.state()
        except (ValueError, OSError):
            return {"target_state": "unknown"}
        return {"target_state": state["state"], "target_starts": state["start"],
                "target_deaths": sum(state["container"].get("ends", {}).values()),
                "target_log_lines": state["container"]["signals"]["log_lines"]}

    def note_time(self, kind: str, start: int, index: int, ago: float = 0.0) -> None:
        """Say which case runs now ("case"), or when this start of the target answered last ("answer")."""
        with self._times.open("a", encoding="ascii") as times:
            times.write(f"{kind} {time.time() - ago:.6f} {start} {index}\n")

    def read_signals(self, words: dict[str, int], last_case: int) -> qa_protocol_findings.SignalReport:
        """What the target's log and its threads say, after the session. QAToolError when a file is malformed."""
        try:
            ends = {item["start"]: item for item in handshake.read_lines(self._runner / handshake.STARTS_NAME) if item["event"] == "end"}
            self.signals = qa_protocol_findings.SignalReport(
                [qa_protocol_findings.checked_signals(item) for item in handshake.read_lines(self._runner / handshake.SIGNALS_NAME)],
                qa_protocol_findings.case_times(handshake.read_text(self._times)), ends, words, last_case)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            raise qa_tools.QAToolError("TARGET_SIGNALS_INVALID", "What the host command says of the target's log and threads "
                                       f"cannot be read: {type(exc).__name__}: {exc}") from exc
        return self.signals

    def sentence(self) -> str:
        """The same for a person, after the session."""
        facts = self.summary()
        memory = facts.get("memory", {})
        ends = ", ".join(f"{count} times {rule.removeprefix('target-')}" for rule, count in facts.get("ends", {}).items())
        return (f"{facts.get('starts', 0)} starts, ended by itself: {ends or 'never'}"
                + (f"; its memory could not be read in {memory['starts_unread']} of them ({memory['unread']})" if memory.get("starts_unread") else "")
                + ("; its stop was not confirmed" if self.stopped == "not_confirmed" else ""))

    def copy_evidence(self, directory: Path) -> str:
        """Copy what the host command knows of each start into the artifacts. Returns what went wrong."""
        names = (handshake.STATE_NAME, handshake.STARTS_NAME, handshake.SIGNALS_NAME)
        try:
            directory.mkdir(mode=0o700)
            for path in sorted(self._runner.iterdir()):
                if path.name in names or path.name.startswith("log-"):
                    with os.fdopen(handshake.open_regular(path), "rb") as source, (directory / path.name).open("xb") as copy:
                        shutil.copyfileobj(source, copy)
            if self._times.exists():
                with os.fdopen(handshake.open_regular(self._times), "rb") as source, (directory / self._times.name).open("xb") as copy:
                    shutil.copyfileobj(source, copy)
        except (ValueError, OSError) as exc:
            return f"{type(exc).__name__}: {exc}"
        return ""


def end_of(end: dict[str, Any]) -> tuple[str, int]:
    """(rule ID, exit code) of an end that the host command reported."""
    return qa_protocol_findings.end_rule(end["exit_code"], end["oom"]), end["exit_code"]


def count_last_end(counts: dict[str, Any], state: qa_protocol_record.CampaignState, protocol: str,
                   seen: dict[str, Any] | None, end: dict[str, Any] | None) -> None:
    """Count how the target ended at the end of the session, unless the session did already or it was SPT's own stop.

    seen: what TargetWatch.seen said last, None when the session was killed.
    """
    if end is None or not end["by_itself"] or not counts["test_case_count"] or end["start"] == counts.get("ended_start"):
        return
    segment = state.doc["segments"][-1] if state.recording and state.doc["segments"] else None
    if segment is not None and (segment["start"].get("container_start") != end["start"] or segment["last_sent"] is None):
        segment = None
    if seen is None and segment is not None:
        first, last = segment["parts"][0]["first_case"], segment["last_sent"]["index"]
        seen = {"start": end["start"], "first_case": min(first, last), "last_case": last, "last_name": segment["last_sent"]["name"],
                "cases_since_start": abs(last - first) + 1, "clean_start": segment["start"]["state"], "answered": True}
    if seen is None:
        return  # the report still counts it: target_container.ends
    if seen.get("start") != end["start"]:
        # The session was stopped while the target was replaced, so the new one got no case.
        seen = {**seen, "start": end["start"], "first_case": seen.get("last_case"), "cases_since_start": 0}
    evidence = qa_protocol_record.last_sent_evidence(segment)
    if evidence is not None:
        assert segment is not None
        qa_protocol_record.settle_evidence(segment, [evidence], segment["last_record"])
    groups = qa_protocol_findings.FailureGroups(protocol)
    groups.restore(counts["failure_groups"])
    rule_id, exit_code = end_of(end)
    qa_protocol_record.count_end(counts, groups, qa_protocol_findings.checked_end(
        {**seen, "rule_id": rule_id, "exit_code": exit_code, "basis": "later"}), evidence)
    counts.update(
        failing_case_ids=[case["id"] for case in counts["failing_cases"]], failure_groups=groups.export(),
        target_lost=None)  # which says less


class TargetWatch:
    """Watches one target after the other during a session.

    Which cases can be the cause of an end follows from the campaign's own traffic: those whose changed message was
    sent after the last byte that came back. When that is one case and it is still open, the end is its failure.
    """

    def __init__(self, client: TargetClient, tracker: Any, session: Any, store: Any, port: int,
                 stopping: Callable[[], bool], checks: qa_protocol_state.Checks | None = None) -> None:
        self._client = client
        self._tracker = tracker
        self._session = session
        self._store = store
        self._port = port
        self._stopping = stopping
        self.checks = checks
        self._idle_ends = 0
        self._look = 0.0
        self._sending, self._sent_at = False, 0.0
        # What a UDP target reads. Its silence says nothing, because many servers drop a wrong message without a word.
        self._reads = UdpReads(port) if client.transport.name == "udp" else None
        # Whether any target of this session answered. After a hang, the next value often hangs the new target at once.
        # Whether a target of this job ever answered: anything, and a case.
        self._answers = self._cases_answered = False
        state = client.state()
        self._settings = state["container"]["settings"]
        # The values that hang the target, over all jobs of the campaign. None: --target-signal-off hang-skip.
        doc = store.doc.get("hangs") if store is not None else None
        self.hangs = None if handshake.HANG_SKIP in state["container"]["signals"].get("off", []) else qa_protocol_hangs.HangRule(doc)
        limit = self._settings.get("memory_mb", 0)
        self.memory = client.memory(limit) if limit else None
        self.judge = qa_protocol_memory.Judge(limit)
        # Linux keeps the highest values of a process, so after a jump of this target a smaller one would not be seen.
        self._masked = self._jumped = False
        # Gives the campaign's own messages with nothing in them fuzzed (qa_protocol._normal_messages).
        self.normal: Callable[[], Iterable[tuple[str, Callable[[], bool | None]]]] | None = None
        self.cases_skipped = 0
        self._hangs_in_row = self._answered_since = 0
        self._new_target(state["start"], state["container"]["start_state"], 0.0)

    def _new_target(self, start: int, clean: str, seconds: float) -> None:
        self._start = start
        self._masked = self._jumped = False
        if self.memory is not None:
            self.memory.new_target(start)
        self._clean = clean
        every = self._settings["reset_seconds"]
        self._every = max(DEFAULT_RESET_SECONDS, RESET_PER_START_SECOND * seconds) if every is None else every
        self._since = self._last_byte = time.monotonic()
        self._asking = 0.0  # seconds since then that went into state checks, which are no silence of the cases
        # Why this target must go: set once its end is counted.
        self._ended = ""
        self._answered_ever = False
        # Cases as (index, name): the first that this target got, the last, and the first and last unanswered ones.
        self._first: tuple[int, str] | None = None
        self._last: tuple[int, str] | None = None
        self._unanswered: tuple[tuple[int, str], tuple[int, str]] | None = None
        # The same, but only since a case or a state check last had an answer: what can have ended the target.
        self._unproved: tuple[tuple[int, str], tuple[int, str]] | None = None
        self._cases = 0
        self._silent_cases = self._late = 0
        self._no_connect_since = 0.0
        self._next_time = 0.0
        self._gone_budget = LISTENER_GONE_BUDGET
        # The last answered case, and each case since then with the port of its connection.
        self._answered_case: tuple[int, str] | None = None
        self._silent: list[tuple[int, str, int]] = []
        self._handshakes = 0  # TLS connections since then that did not come about
        if self._reads is not None:
            self._reads.new_target()
        # A case failed, so its state is worth a look. Or: it answers nothing at all, which the silence rule decides.
        self._suspect = self._mute = False
        # Of a UDP target: it is only _mute because it did not read a state check. The last read case that hangs knows of.
        self._unread_check = False
        self._followed: tuple[int, str] | None = None
        # The client's ports of SPT's own connections from before the last answer.
        self._old_ports: set[int] = set()
        # It is damaged and counted, and only waits for its replacement.
        self._leaving = False
        # The last answered case, once a state check was right after it.
        self._proved_case: tuple[int, str] | None = None

    def begin(self, normal: Iterable[tuple[str, Callable[[], None]]], seconds: float) -> None:
        """Get to know the first target before its first case. QAToolError when a state check cannot be used.

        normal: the campaign's own messages, unchanged (qa_protocol_state.Checks.first)."""
        if self.checks is None:
            self._memory_ready()
            return
        try:
            self.checks.first(normal, seconds, self._stopping)
        except qa_protocol_state.NoAnswerError as exc:
            # No case has run, so there is no case to report this end with. The error has to say it.
            self._client.check_end(self._stopping)
            state = self._client.state()
            if state["state"] != "exited":
                raise
            raise qa_tools.QAToolError("TARGET_ENDED_EARLY", f"{qa_protocol_findings.end_words(end_of(state['end'])[0])}, before the first case. "
                                       f"SPT noticed it when it asked the state checks: {exc}") from exc
        self._proved_alive()
        self._memory_ready()

    def install(self) -> None:
        """Take the places in boofuzz's Session where a case starts, was sent, and where it restarts its target."""
        session = self._session
        session._fuzz_current_case = self._around_case(session._fuzz_current_case)
        session.transmit_fuzz = self._around_send(session.transmit_fuzz)
        if self._reads is not None:
            session.transmit_normal = self._around_lead(session.transmit_normal)
        session._check_for_passively_detected_failures = self._around_check(session._check_for_passively_detected_failures)
        session._restart_target = self._around_restart(session._restart_target)
        self._tracker.watch = self

    # ---- what the case logger tells ----

    def sent(self) -> None:
        if self._reads is not None:
            self._reads.sent((self._tracker.current_index or 0, self._tracker.current_name))
        if not self._sending:
            return  # a message that only leads to the changed one
        case = (self._tracker.current_index or 0, self._tracker.current_name)
        if self._last is None or self._last[0] != case[0]:
            self._cases += 1
            self._silent_cases += 1
            if self.checks is not None:
                self.checks.sent(case)
            if self.memory is not None:
                self.memory.sent(case, self._sent_at)
            port = self._client_port()
            for own in (qa_protocol_state.OWN_PORTS, self._old_ports):
                own.discard(port)  # the kernel gives a port again
            if self.hangs is not None and self._reads is None and len(self._silent) < MAX_SILENT_PORTS:
                self._silent.append((*case, port))
        self._idle_ends = 0
        self._first, self._last = self._first or case, case
        now = time.monotonic()
        if now >= self._next_time:
            # The target can have written about it before the send came back.
            self._client.note_time("case", self._start, case[0], now - self._sent_at)
            self._next_time = now + CASE_TIME_SECONDS
        self._unanswered = (self._unanswered[0] if self._unanswered is not None else case, case)
        self._unproved = (self._unproved[0] if self._unproved is not None else case, case)

    def _client_port(self) -> int:
        try:
            return int(self._session.targets[0]._target_connection._sock.getsockname()[1])
        except (AttributeError, IndexError, TypeError, ValueError, OSError):
            return 0  # another kind of connection: no hang is blamed on a case then

    def answered(self) -> None:
        case = (self._tracker.current_index or 0, self._tracker.current_name)
        if self.hangs is not None and self._reads is None and self._answered_case != case:
            if self._answered_case is not None and (self._unanswered is None or self._unanswered[0][0] == case[0]):
                self.hangs.clear(qa_protocol_findings.changed_values(self._answered_case[1]))
            self.hangs.answered(qa_protocol_findings.changed_values(case[1]))
            self._answered_case = case
            self._answered_since += 1
        self._cases_answered = True
        if self.memory is not None and self._last is not None and self._last[0] == case[0]:  # else its own message comes later
            self.memory.answered()
        self._heard()

    def _proved_alive(self) -> None:
        """A state check had an answer, so the target runs.

        That says nothing of a silence of cases that used to be answered: a part of the target can hang."""
        self._answers = self._answered_ever = True
        self._mute, self._unproved = False, None
        self._old_ports |= qa_protocol_state.OWN_PORTS
        qa_protocol_state.OWN_PORTS.clear()
        if self._unanswered is None:
            self._proved_case = self._answered_case
        if not self._cases_answered:
            self._heard()

    def _heard(self) -> None:
        """The target answered, so no case until now hung it."""
        self._handshakes = 0
        self._answers = self._answered_ever = True
        self._mute = False
        self._old_ports |= qa_protocol_state.OWN_PORTS
        qa_protocol_state.OWN_PORTS.clear()
        self._silent.clear()
        self._late = 0
        self._unanswered = self._unproved = None
        self._silent_cases, self._last_byte, self._asking = 0, time.monotonic(), 0.0

    # ---- around boofuzz's own steps ----

    def _around_case(self, run: Callable[..., Any]) -> Callable[..., Any]:
        def _case(*args: Any, **kwargs: Any) -> Any:
            now = time.monotonic()
            if not self._stopping():
                if now >= self._look:
                    self._client.check_runner()
                    self._look = now + 1
                self._follow()  # before a state check is sent, which would hide what was read
                self._watch_memory()
                now = time.monotonic()
                if self.checks is not None and not self._ended and not self._mute and not self._leaving:
                    self._ask(self.checks.due(self._suspect))
                    now, before = time.monotonic(), now
                    self._asking = min(self._asking + now - before, now - self._last_byte)
                # Of a UDP target that does not read, a state check knows more than that its cases had answers once.
                if (not self._ended and self._silence(now) and ((self._cases_answered and self._reads is None) or not self._lives())
                        and not self._stopping()):
                    self._late += 1
                    if self._answered_since >= qa_protocol_hangs.FIELD_ANSWERS:
                        self._hangs_in_row = 0
                    if self.hangs is None or self._late > self._hangs_in_row % LATER_STEPS:
                        self._count_silence()
                        self._hangs_in_row, self._answered_since = self._hangs_in_row + 1, 0
            # Before a target is replaced: it is not worth a new one.
            if self.hangs is not None and self.hangs.skips(
                    [(name, mutation.index) for name, mutation in getattr(args[0] if args else None, "mutations", {}).items()]):
                self.cases_skipped += 1
                self._tracker.skip_case(int(self._session.total_mutant_index))
                return None
            if not self._stopping():
                if self._ended:
                    self._replace(self._ended)
                elif self._cases and not self._late and (self._masked and self.judge.worth_a_target()
                                                         or self._every and now - self._since >= self._every):
                    since, masked = self._start, self._masked
                    self._ask_before_it_goes()
                    if self._start == since:  # else a wrong answer had it replaced already
                        self._replace(self._ended or ("memory_jump" if masked else "schedule"))
                    if masked:
                        self.judge.spent(time.monotonic() - now)
            self._no_connect_since = 0.0
            return run(*args, **kwargs)

        return _case

    def _silence(self, now: float) -> bool:
        """Whether the target has been silent for so long that it hangs."""
        silence = self._settings["silence_seconds"]
        if self._reads is None:
            return bool(silence and self._answers and self._silent_cases >= SILENT_CASES
                        and now - self._last_byte - self._asking >= silence)
        if self._last is None:
            return False
        self._follow()
        return bool(silence) and self._reads.hangs(silence, SILENT_CASES)

    def _follow(self) -> None:
        """Give a UDP target the time to read its last message, and note what it has read."""
        reads = self._reads
        if reads is None or self._last is None or self._ended:
            return
        reads.wait(self._stopping)
        self._last_byte = max(self._last_byte, reads.at)
        if not reads.stuck:
            self._late = 0
            if self._unread_check:
                self._mute = self._unread_check = False
        read, before = reads.read, self._followed
        if self.hangs is not None and read is not None and read != before:
            # It went on to read the next case, so the one before did not hang it. For TCP, answers say this.
            if before is not None:
                self.hangs.clear(qa_protocol_findings.changed_values(before[1]))
            self.hangs.answered(qa_protocol_findings.changed_values(read[1]))
            self._answered_since += 1
            self._followed = read

    def _closed(self) -> bool:
        """Whether nothing has the target's port open. Sends nothing."""
        return not (listens(self._port) if self._reads is None else self._reads.look())

    def _around_send(self, send: Callable[..., Any]) -> Callable[..., Any]:
        def _send(*args: Any, **kwargs: Any) -> Any:
            if self._reads is not None:
                self._reads.look()  # the next message would hide that the one before was read
            self._sending, self._sent_at = True, time.monotonic()
            try:
                return send(*args, **kwargs)
            finally:
                self._sending = False

        return _send

    def _around_lead(self, send: Callable[..., Any]) -> Callable[..., Any]:
        """Of the messages that only lead to the changed one, note what a UDP target read before each."""
        def _send(*args: Any, **kwargs: Any) -> Any:
            assert self._reads is not None
            self._reads.look()
            return send(*args, **kwargs)

        return _send

    def _around_check(self, check: Callable[..., Any]) -> Callable[..., Any]:
        def _check(target: Any, failure_already_detected: bool = False) -> Any:
            # After a case without an answer: is the target's port still open? Nothing is sent for this.
            if not self._ended and (failure_already_detected or self._unanswered is not None) and self._listener_gone():
                self._count_exit(END_AFTER_LISTENER_SECONDS)
            self._follow()  # before the script's own callbacks send something
            return check(target=target, failure_already_detected=failure_already_detected)

        return _check

    def _listener_gone(self) -> bool:
        if self._closed():
            return True
        began = now = time.monotonic()
        while self._unanswered is not None and now - began < min(LISTENER_GONE_SECONDS, self._gone_budget):
            time.sleep(LISTENER_GONE_SECONDS / 20)
            if self._closed():
                return True
            now = time.monotonic()
        self._gone_budget -= now - began
        return False

    def _around_restart(self, restart: Callable[..., Any]) -> Callable[..., Any]:
        """boofuzz wants a restart after each failing case and each failed connect. A failed check alone is no reason."""

        def _restart(target: Any) -> None:
            connecting, stopping = self._tracker.case_open and self._tracker.current_connect_retries > 0, self._stopping()
            self._suspect = True
            if not self._ended:
                self._count_exit(END_AFTER_REFUSAL_SECONDS if connecting and not stopping else 0.0)
            if not self._ended and connecting and not stopping:
                self._handshakes += self._client.transport.name == "tls"
                self._client.check_runner()
                now = time.monotonic()
                self._no_connect_since = self._no_connect_since or now
                # Of a TLS target that hangs, the connections that stay open tell which case did it, so enough are needed.
                if now - self._no_connect_since >= NO_CONNECT_SECONDS and (
                        self._client.transport.name != "tls" or self._handshakes >= qa_protocol_hangs.LEAST_OPEN - 1):
                    self._count_silence()
            if not self._ended:
                restart(target)  # which only pauses, as without a target container
            elif connecting and not stopping:
                self._replace(self._ended)
            # Else the target is replaced before the next case, if there is one.

        return _restart

    # ---- the end of a target, and the next one ----

    def _count_exit(self, wait: float) -> None:
        """Count the end of the target if the host command knows of it within this time."""
        deadline = time.monotonic() + wait
        while True:
            state = self._client.state()
            if state["start"] == self._start and state["state"] == "exited":
                self._count(*end_of(state["end"]))
                return
            if time.monotonic() >= deadline:
                return
            time.sleep(POLL_SECONDS)

    def _count_silence(self) -> None:
        """Count a target that no longer answers. One that has ended is silent too, and the engine can say so late."""
        if self._mute:
            self._clear_answered_case()
        try:
            self._client.check_end(self._stopping)
            self._count_exit(0.0)
            if not self._ended:
                self._clear_answered_case()
        finally:
            if not self._ended:  # also when the engine cannot say it, which ends the campaign
                self._count(qa_protocol_findings.NOT_ANSWERING_RULE, None)

    def _clear_answered_case(self) -> None:
        """The answered case before a silence is no suspect when a state check was right after it and the checks are silent now.

        If they are not, only a part of the target hangs, and they may not see that part."""
        if self.checks is not None and self._answered_case is not None and self._proved_case == self._answered_case and (
                self._mute or not (self.checks.alive(self._stopping) or self._stopping())):
            self._answered_case = None

    def seen(self) -> dict[str, Any]:
        """The cases that the target of now got."""
        tracker = self._tracker
        last = self._last or tracker.last_sent or (tracker.current_index or 0, tracker.current_name)
        return {"start": self._start, "first_case": (self._first or last)[0], "last_case": last[0],
                "last_name": last[1][: tracker.NAME_CHARS], "cases_since_start": self._cases, "clean_start": self._clean,
                "answered": self._answered_ever}

    def _count(self, rule_id: str, exit_code: int | None) -> None:
        tracker, end, basis = self._tracker, self.seen(), "later"
        open_case = tracker.current_index if tracker.case_open else None
        silent, reads = self._unanswered if rule_id == qa_protocol_findings.NOT_ANSWERING_RULE else self._unproved, self._reads
        if reads is not None and reads.read is not None and reads.unread:
            # What the target did not read cannot be the cause.
            basis, end["first_case"], end["unread_after"] = "silent", reads.read[0], True
        elif reads is not None and reads.read is not None and silent is not None:
            last = silent[1]
            if (reads.caught_up and not reads.waited) or reads.read == last:  # it read all that came before this one, answered or not
                basis, end["first_case"] = "in_flight" if last[0] == open_case else "silent", last[0]
            else:
                # The finding also names the case before the first one, in which it can have been stuck after its answer.
                basis, end["first_case"] = "silent", max(reads.read[0], silent[0][0])
        elif silent is not None:
            first, last = silent[0][0], silent[1][0]
            if not self._answered_ever:
                first = last  # without a single answer, a silence says nothing: only the open case can be meant
            if first == last == open_case:
                basis = "in_flight"
            elif self._answered_ever:
                basis = "silent"
            if basis != "later":
                end["first_case"] = first
        if reads is not None and reads.read is not None and reads.read[0] > end["last_case"]:
            # It read a message that only leads to the changed one of a later case, so that case can have ended it too.
            basis, end["first_case"] = "silent", min(end["first_case"], end["last_case"]) if silent is not None else reads.read[0]
            end["last_case"], end["last_name"] = reads.read[0], reads.read[1][: tracker.NAME_CHARS]
        self._ended = "not_answering" if rule_id == qa_protocol_findings.NOT_ANSWERING_RULE else "target_died"
        self._idle_ends += not self._cases
        if self._ended == "not_answering" and self.hangs is not None:
            self._blame()
        if self._last is not None:
            self._client.note_time("case", self._start, self._last[0])
        if self._ended == "not_answering":
            self._client.note_time("answer", self._start, self._last[0] if self._last else 0,
                                   time.monotonic() - self._last_byte)
        tracker.target_ended({**end, "rule_id": rule_id, "exit_code": exit_code, "basis": basis})

    def _blame(self) -> None:
        """Find the case where the target got stuck, and count it against the values that this case changed."""
        assert self.hangs is not None
        if self._reads is not None:
            # A server that closed its port gives no such sign.
            if self._reads.stuck and self._reads.exact and self._reads.read is not None:
                index, name = self._reads.read
                self.hangs.blame(index, qa_protocol_findings.changed_values(name), None)
            return
        # A case whose handshake failed sent nothing, so it is not blamed, but its connection stays open like the others.
        cases = [*((index, port) for index, _, port in self._silent), *[(0, 0)] * self._handshakes]
        still_open = qa_protocol_hangs.open_connections(self._port, PROC_NET)
        new = qa_protocol_state.OWN_PORTS.intersection(still_open)
        old = self._old_ports.intersection(still_open) - new  # the kernel gives a port again
        if self.checks is not None and self._mute and old:
            # At most the last round of checks may be closed late, and only by a target that is known to close them.
            if len(old) > len(self.checks.active()) or not self._old_ports.difference(still_open):
                return  # it leaves connections open also when it does not hang
        of_cases = [port for port in still_open if port not in new and port not in old]
        # Only when the checks have no answer either. Else these are connections that the target closes late, or never.
        own = len(new) if self._mute else 0
        stuck = qa_protocol_hangs.stuck_case(cases, of_cases, own)
        if stuck is not None:
            name = next(name for index, name, _ in self._silent if index == stuck)
            before = None
            if self._answered_case is not None and stuck == self._silent[0][0]:
                before = (self._answered_case[0], qa_protocol_findings.changed_values(self._answered_case[1]))
            self.hangs.blame(stuck, qa_protocol_findings.changed_values(name), before)

    def _replace(self, why: str) -> None:
        if self._idle_ends >= IDLE_ENDS:
            raise qa_tools.QAToolError("TARGET_START_FAILED", f"The target container ended {self._idle_ends} times in a row "
                                       "after its port had answered and before it got a case. See raw/target/ for its output")
        if self._tracker.case_open:
            self._watch_memory(last=True)
        began = time.monotonic()
        start = self._client.start(why, self._port)
        assert start is not None
        self._count_previous()
        self._adopt(why, start, time.monotonic() - began)
        if self.checks is not None:
            qa_protocol_state.OWN_PORTS.clear()
            self.checks.fresh()
            self._asking = time.monotonic() - self._last_byte
            if self.checks.active():
                self._proved_alive()
        self._memory_ready()

    def _count_previous(self) -> None:
        """Count the end of the last target if it ended just before SPT could replace it."""
        end = self._client.previous
        if not self._ended and end is not None and end["by_itself"] and end["start"] == self._start:
            self._count(*end_of(end))

    def _adopt(self, why: str, start: dict[str, Any], seconds: float, since: float | None = None) -> None:
        """Go on with a new target. since: when it started, if that was not just now."""
        if self._store is not None:
            self._store.next_segment(why, start)
        self._new_target(start["container_start"], start["state"], seconds)
        self._since = self._since if since is None else since
        if getattr(self._session, "_reuse_target_connection", False):
            self._session.targets[0].close()
            self._session.targets[0].open()

    # ---- the state of a target that lives ----

    def _lives(self) -> bool:
        """Whether the target still answers a known-good request."""
        if self.checks is None or not self.checks.alive(self._stopping):
            return False
        self._proved_alive()
        return True

    def _ask(self, names: list[str], last: bool = False) -> None:
        """Ask the state checks. A wrong answer that stays, and that an untouched target does not give, is damage.

        last: the session is being stopped, so there is no time for a new target.
        """
        assert self.checks is not None
        if not names:
            return
        self._suspect = False
        quiet, suspects = self._unanswered is not None, self._unproved
        heard, wrong = self.checks.ask(names, self._stopping, last=last)
        if quiet and not heard and not last and wrong and len(wrong) < len(self.checks.active()):
            heard = self.checks.alive(self._stopping, without=wrong)  # then it is one part of the state, and no hang
        if heard:
            self._proved_alive()
        if not wrong:
            return
        if not last:
            # A target that has ended is no damaged one, and the engine can say so late. A later check of this round can have
            # shown the end, after an earlier one had its answer.
            self._unproved = suspects
            self._client.check_end(self._stopping)
            self._count_exit(END_AFTER_REFUSAL_SECONDS if any(said == qa_protocol_state.NOT_REACHED for said, _ in wrong.values()) else 0.0)
            if self._ended:
                return
            self._unproved = None if heard else suspects
        # A target without a listener is the matter of the next connect.
        wrong = {name: item for name, item in wrong.items() if item[0] == qa_protocol_state.CHANGED or (
            item[0] == qa_protocol_state.NO_ANSWER and not last)}
        if self._reads is not None:  # a UDP target hangs only when it does not even read the question
            quiet = self._reads.look() and self._reads.left > 0
        if quiet and not heard and self._settings["silence_seconds"] and not any(said == qa_protocol_state.CHANGED for said, _ in wrong.values()):
            self._mute = True  # it hangs, or seems to: that rule knows which case to blame
            self._unread_check = self._reads is not None
            return
        if wrong:
            self._damaged(wrong, last)

    def _damaged(self, wrong: dict[str, tuple[str, Any]], last: bool) -> None:
        """Compare wrong answers with those of a new target, count what is left, and go on with the new target."""
        assert self.checks is not None
        checks, began = self.checks, time.monotonic()
        # What the damaged target should have answered, and the first case that it got after it last did.
        before = {name: (checks.known[name], checks.since(name)[0]) for name in wrong}
        age, start, tape = began - self._since, None, qa_protocol_state.Tape()
        results: dict[str, tuple[str, float]] = {}
        try:
            if not last:
                start = self._client.start("state_changed", self._port, cancelled=self._stopping)
            if start is not None:
                born = time.monotonic()
                self._count_previous()
                qa_protocol_state.OWN_PORTS.clear()
                checks.fresh(tape)
                for name, (said, got) in wrong.items():
                    results[name] = checks.untouched(name, said, got, age, self._stopping, tape)
        finally:  # also when no new target starts, or when a stop interrupts this
            self._leaving = True
            if not self._ended:
                self._count_damage(wrong, before, results, age)
        if start is not None:
            self._adopt("state_changed", start, born - began, born)
            if self._store is not None:
                tape.play(self._store)
            if checks.active():
                self._proved_alive()
            self._memory_ready()

    def _count_damage(self, wrong: dict[str, tuple[str, Any]], before: dict[str, tuple[Any, int]],
                      results: dict[str, tuple[str, float]], age: float) -> None:
        assert self.checks is not None
        end = self.seen()
        damaged: list[tuple[str, str, float]] = []
        for name, (said, got) in wrong.items():
            result, seconds = results.get(name, ("not_compared", 0.0))
            self.checks.note(name, said, got, result, before[name][0], start=self._start, first_case=before[name][1], last_case=end["last_case"])
            if result == "by_itself":
                self.checks.give_up(name, f"a target without any case changed its answer too, within {seconds:g} s")
            elif result == "same_damage" and self._clean == "clean":
                # Nothing of the old target is left, so its cases cannot be the cause.
                self.checks.give_up(name, "a new target without any case gave the same wrong answer")
            else:
                self.checks.found(name)
                damaged.append((name, result, seconds))
        if not damaged:
            return
        name, result, seconds = damaged[0]
        rule = qa_protocol_findings.STATE_CHANGED_RULE if wrong[name][0] == qa_protocol_state.CHANGED else qa_protocol_findings.STATE_SILENT_RULE
        self._client.note_time("case", self._start, end["last_case"])
        self._tracker.target_ended({
            **end, "first_case": min(before[name][1], end["last_case"]), "rule_id": rule + name, "exit_code": None, "basis": "since_check",
            "untouched": result, "untouched_seconds": seconds, "age_seconds": round(age, 1), "also": [other for other, _, _ in damaged[1:]]})

    def finish(self, stopped: bool) -> None:
        """Ask once more at the end of the session, for the cases since the last time."""
        if self.memory is not None and self._cases:
            if not stopped:
                self.memory.fresh(self._stopping)
            try:
                self._watch_memory(last=stopped)
            except qa_tools.QAToolError as exc:
                if exc.code != "TARGET_START_FAILED":
                    raise
                self._tracker.ended_start = self._client.state()["start"]  # it got no case, so its end is not the work of one
                # No case is left, so this target was only for the comparison, and the finding says that there was none.
                print(f"--- no new target to compare the memory with: {exc} ---", flush=True)
                return
        if self._ended or not self._cases:
            return
        if not stopped:
            self._ask_before_it_goes()
        elif self.checks is not None and not self._leaving:
            self._ask(self.checks.due(True), last=True)  # there is no time to tell a hang from a busy target, so none is counted

    def _ask_before_it_goes(self) -> None:
        """Ask all checks before the target is replaced or the session ends. Nothing else would tell of a hang then."""
        if self.checks is None or self._leaving:
            return
        self._follow()  # a UDP target that was busy can have read all that it got since then
        if self._mute and not self._lives():  # it can have been busy when it was asked last
            hangs = True
        else:
            self._ask(self.checks.due(True))
            hangs = self._mute
        if hangs and not self._ended and not self._stopping():
            self._count_silence()

    # ---- its memory ----

    def _memory_ready(self) -> None:
        """What the target took until now was not the work of a case."""
        if self.memory is not None and not self._ended:
            self.memory.ready(self._stopping)

    def _watch_memory(self, last: bool = False) -> None:
        """Did the target's memory jump while the last cases ran? last: there is no time for a new target."""
        if self.memory is None:
            return
        try:
            jump = self.memory.look()
        except (ValueError, OSError) as exc:
            print(f"--- the target's memory is no longer watched: {type(exc).__name__}: {exc} ---", flush=True)
            self.memory = None
            return
        facts = self.judge.facts
        if jump is None:
            if not self._jumped:
                self.judge.lived(self.memory.age())
            return
        self._jumped = True
        if not jump.cases:
            return
        if self.judge.own(jump):
            facts["by_itself"] += 1
        elif self.judge.is_normal(jump):
            facts["like_normal"] += 1
        elif last or self._ended or self._leaving or self._stopping() or not self.judge.worth_a_target():
            self._count_jump(jump, "not_compared", 0.0)
            self._masked = True
        else:
            self._compare_jump(jump)

    def _compare_jump(self, jump: qa_protocol_memory.Jump) -> None:
        """See whether a new target does the same without a case or with a good message, count the jump if not, and go on with the
        new target: the old one can keep the memory, and then a second jump would hide."""
        assert self.memory is not None
        began, start, tape, result, seconds = time.monotonic(), None, qa_protocol_state.Tape(), "not_compared", 0.0
        alone, window = self.judge.alone, self.memory.window
        if self.checks is not None:
            # The last chance to see other damage of this target. It is not compared, because that needs new targets of its own.
            self._ask(self.checks.due(True), last=True)
        self._leaving = True  # until there is a new target
        try:
            start = self._client.start("memory_jump", self._port, cancelled=self._stopping)
            if start is not None:
                born = time.monotonic()
                self._count_previous()
                self.memory.new_target(start["container_start"])
                self.memory.ready(self._stopping)
                result, seconds = self._grows_alone(jump)
                if result == "kept" and self.judge.untried(jump):
                    self._try_normal(jump, tape)
        finally:  # also when no new target starts
            self.memory.window = window
            if result == "by_itself":
                self.judge.facts["by_itself"] += 1
            elif self.judge.is_normal(jump):
                self.judge.facts["like_normal"] += 1
            else:
                self._count_jump(jump, result, seconds)
        if start is not None:
            self._adopt("memory_jump", start, born - began, born)
            self._jumped = self.judge.alone > alone
            if self._store is not None:
                tape.play(self._store)
            if self.checks is not None:
                qa_protocol_state.OWN_PORTS.clear()
                self.checks.fresh()
                if self.checks.active():
                    self._proved_alive()
            self._memory_ready()
        self.judge.spent(time.monotonic() - began)

    def _grows_alone(self, found: qa_protocol_memory.Jump) -> tuple[str, float]:
        """What a target without a case did, and for how long that is known."""
        assert self.memory is not None
        wait, jumps = self.judge.idle_seconds(found.age), []  # type: float, list[qa_protocol_memory.Jump]
        if not wait:
            return "kept", self.judge.calm
        # As the growth of one case can take long, that of this target may too.
        self.memory.window = max(qa_protocol_memory.WINDOW_SECONDS, 2 * found.seconds)
        while self.memory.age() < wait:
            jump = self.memory.look()
            if jump is not None:
                jumps.append(jump)
                self.judge.grew_alone(qa_protocol_memory.joined(jumps)[-1])
                if self.judge.own(found):
                    return "by_itself", 0.0
            if self._stopping() or not self.memory.current():
                return "not_compared", 0.0
            time.sleep(10 * POLL_SECONDS)
        if not jumps:
            self.judge.lived(wait)
        return "kept", wait

    def _try_normal(self, found: qa_protocol_memory.Jump, tape: qa_protocol_state.Tape) -> None:
        """Send the campaign's own messages, unchanged, and note how much memory the target needs for one. Those of the
        jump come first, and are watched for as long as it took. The others come only the first time."""
        wanted = self.judge.untried(found)
        patience = min(max(qa_protocol_memory.WINDOW_SECONDS, found.seconds), qa_protocol_memory.NORMAL_SECONDS / (len(wanted) + 1))
        assert self.memory is not None
        if self.normal is None or getattr(self._session, "_reuse_target_connection", False):
            return
        connection = self._session.targets[0]._target_connection
        recorded = type(connection) is qa_protocol_record.RecordingConnection
        store, used, reserved, began = connection._spt_store if recorded else None, 0, 0, time.monotonic()
        tried: list[str] = []
        # boofuzz keeps the message that it fuzzes there, and going through the messages changes it.
        node = getattr(self._session, "fuzz_node", None)
        try:
            if recorded:  # the segment that these belong to begins later
                connection._spt_store = tape
            messages = list(itertools.islice(self.normal(), MAX_PATHS))
            first = [item for item in messages if item[0] in wanted]
            if self.judge.facts["normal_used_mb"] is None:
                first += [item for item in messages if item[0] not in wanted][:qa_protocol_memory.MAX_NORMAL]
            for path, send in first:
                self.memory.ready()
                if send() is False or not self.memory.fresh(self._stopping):
                    if not self.memory.current() or self._stopping():
                        break
                    continue  # it did not get there
                until = time.monotonic() + (patience if path in wanted else 0.0)
                while time.monotonic() < until and self.memory.current() and not self._stopping():
                    time.sleep(POLL_SECONDS)
                grown = self.memory.grown()
                used, reserved = max(used, grown[0]), max(reserved, grown[1])
                tried.append(path)
                if time.monotonic() - began >= qa_protocol_memory.NORMAL_SECONDS or self._stopping():
                    break
        finally:
            self._session.fuzz_node = node
            if recorded:
                connection._spt_store = store
        self.judge.normal(tried, used, reserved)

    def _count_jump(self, jump: qa_protocol_memory.Jump, result: str, seconds: float) -> None:
        facts, end = self.judge.facts, self.seen()
        facts["jumps"] += 1
        facts["not_compared"] += result == "not_compared"
        (first, _), (last, name) = jump.cases[0], jump.cases[-1]
        fields = {qa_protocol_findings.parse_case_name(case) for _, case in jump.cases}
        self._client.note_time("case", self._start, last)
        self._tracker.target_ended({
            **end, "first_case": first, "last_case": last, "last_name": name[: self._tracker.NAME_CHARS], "rule_id": qa_protocol_findings.MEMORY_RULE,
            "exit_code": None, "basis": "by_memory", "untouched": result, "untouched_seconds": round(seconds, 1), "age_seconds": round(jump.age, 1),
            "used_mb": jump.used >> 10, "reserved_mb": jump.reserved >> 10, "limit_mb": facts["limit_mb"],
            "grew_seconds": round(jump.seconds, 3), "same_field": len(fields) == 1,
            "normal_tried": not self.judge.untried(jump)})
