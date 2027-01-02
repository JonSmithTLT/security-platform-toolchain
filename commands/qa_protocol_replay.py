"""Replays findings of a qa-protocol job against new targets, for commands/qa_protocol.py.

Each attempt gets a target of its own from the host command, sends the recorded bytes again and compares what the target
does with what the finding says. First comes the failing case alone. Only when that does not bring the failure back, all
that this target had got before it is sent too. The bytes come from the traffic records, never from the campaign script.

The finding of a state check is brought back when that check, asked before and after the traffic, says the same again.

A failure that seems to come back is worth nothing when a target does the same by itself. So before a verdict says that a
target ended, hung or logged something because of the traffic, one more target gets no traffic (Replay._control).
"""

from __future__ import annotations

import contextlib
import hashlib
import itertools
import json
import os
import re
import select
import signal
import socket
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import job_answers
import job_folder
import qa_protocol_findings as findings_of
import qa_protocol_handshake as handshake
import qa_protocol_memory as memory_of
import qa_protocol_record as record
import qa_protocol_state as state_of
import qa_protocol_transport as transport_of
import qa_protocol_watch as watch
import qa_tools

RESULT_NAME = "protocol-replay.json"
ATTEMPTS_RANGE, SETTLE_RANGE = (1, 50), (0.0, 600.0)
MAX_JSON_BYTES = 256 << 20
CONNECT_SECONDS = 2.0
# An answer that came in the campaign may take this long now, or SLOWER times as long as then if that is more.
ANSWER_SECONDS, SLOWER = 2.0, 3
# On top of what the campaign waited for an answer that did not come.
SILENCE_MARGIN_SECONDS = 0.05
# After a refused connect: how long the engine may take to say that the target ended.
END_AFTER_REFUSAL_SECONDS = 1.0
# How often a target that seems to hang gets a message that an earlier target answered.
KNOWN_GOOD_TRIES = 3
KNOWN_GOOD_BYTES = 1 << 20
MAX_NESTING = 20
# How long the target may take to close the connection after an answer, or a silence, before some messages of the case are
# sent (Plan.waits).
CLOSE_AFTER_SECONDS = 0.05
# How often an attempt waits for that, counted from the end: a line of the log can stand for thousands of cases.
CLOSE_WAITS = 20
# How many targets without traffic are tried when the log of one could not be read.
UNREAD_CONTROLS = 3
# How much longer than the attempts a target without traffic is watched.
CONTROL_MARGIN_SECONDS = 1.0
KEPT_ANSWER_BYTES = 4096
POLL_SECONDS = 0.02

VERDICTS = ("reproduced", "flaky", "changed", "not_reproduced", "not_replayable", "not_run")
_END_RE = re.compile(r"target-(?:died-[a-z0-9-]{1,40}|exited)")
_THREAD_RULES = (findings_of.THREADS_GONE_RULE, findings_of.THREADS_GROWING_RULE)
# Nothing of a job is trusted: these are the kinds of records that are sent again.
_PLAYED = {record.OPEN, record.CLOSE, record.SEND, record.RECV, record.IO_ERROR}


class NotReplayableError(Exception):
    """Why a finding cannot be replayed at all."""


def _read_json(path: Path) -> dict[str, Any]:
    with os.fdopen(record.open_regular(path), "rb") as handle:
        data = handle.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES:
        raise ValueError(f"{path.name} is too large")
    try:
        value = json.loads(data)
    except RecursionError as exc:
        raise ValueError(f"{path.name} is nested too deeply") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return value


def _checked_finding(item: Any) -> dict[str, Any]:
    """A finding whose parts have the types that are read here, or ValueError."""
    if not isinstance(item, dict) or not all(isinstance(item.get(name, {}), dict) for name in (
            "attribution", "first_case", "partial_fingerprints", "carried_from")):
        raise ValueError("a finding is malformed")
    end = item.get("attribution", {})
    if not all(isinstance(end.get(name, 0), int) for name in ("first_case", "last_case", "start")):
        raise ValueError("the attribution of a finding is malformed")
    level: list[Any] = [item]
    for _ in range(MAX_NESTING):
        level = [value for part in level for value in (part.values() if isinstance(part, dict) else part) if isinstance(value, (dict, list))]
    if level:
        raise ValueError("a finding is nested too deeply")
    return item


class SourceJob:
    """The job whose findings are replayed: its report, its findings and its traffic records."""

    def __init__(self, job_dir: Path, state_dir: Path | None) -> None:
        self._raw = job_dir / "results/protocol-fuzzing/raw/segments"
        self._checks = job_dir / "results/protocol-fuzzing/raw/boofuzz-results" / state_of.CHECKS_NAME
        self._state = state_dir / record.SEGMENTS_NAME if state_dir is not None else None
        try:
            report = job_answers.report_of(_read_json(job_dir / "job-report.json"))
            result = _read_json(job_dir / "results/protocol-fuzzing/tool-result.json")
            self.job_id = str(report["job_id"])
            target = report.get("target_container")
            if not isinstance(target, dict):
                raise ValueError("its target did not run in a container of its own")
            self.target: dict[str, Any] = target
            campaign = report.get("campaign")
            self.protocol = str(campaign["protocol"]) if isinstance(campaign, dict) else str(result["target"])
            # A job from before there were others has TCP.
            self.transport = str(campaign.get("transport", "tcp")) if isinstance(campaign, dict) else "tcp"
            self.findings = [_checked_finding(item) for item in result["findings"]]
            index = _read_json(self._raw / record.INDEX_NAME) if (self._raw / record.INDEX_NAME).exists() else {}
            self._segments = {item["id"]: item for item in index.get("segments", [])}
            self._hashes = {item["file"]: item["sha256"] for item in index.get("files", [])}
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise qa_tools.QAToolError("REPLAY_SOURCE_INVALID", f"--from-job is not the directory of a finished qa-protocol job: "
                                       f"{type(exc).__name__}: {exc}") from exc
        self._checked: dict[Path, bool] = {}

    def state_check(self, name: str) -> tuple[state_of.Check, float]:
        """The state check with this name, as the campaign asked it, and how long an answer may take."""
        try:
            checks, seconds = state_of.read_checks(self._checks)
            found = next((check for check in checks if check.name == name), None)
        except (OSError, ValueError) as exc:
            raise NotReplayableError(f"the state checks of the job cannot be read: {type(exc).__name__}") from exc
        if found is None:
            raise NotReplayableError("the job did not keep the state check that found it")
        return found, max(seconds, ANSWER_SECONDS)

    def memory_mb(self) -> int:
        """The limit for the memory of the job's target, 0 when it was not looked at."""
        limit = (self.target.get("settings") or {}).get("memory_mb")
        return limit if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0 else 0

    def segment_of_start(self, start: Any) -> int:
        """The segment of this job's start of the target. Earlier jobs of a campaign counted their starts from 1 too."""
        found = [number for number, item in self._segments.items() if item.get("start", {}).get("container_start") == start]
        if not found:
            raise NotReplayableError("the job has no traffic records of that start of the target")
        return max(found)

    def _intact(self, path: Path, sha256: str) -> bool:
        """Whether this is the file that the job knew. One without a known hash is none."""
        if path not in self._checked:
            try:
                self._checked[path] = bool(sha256) and qa_tools.hash_regular_file(path) == sha256
            except (OSError, ValueError):  # it is gone, or a symlink
                self._checked[path] = False
        return self._checked[path] and path.is_file()  # a campaign that goes on can delete it later

    def _parts(self, segment: int) -> Iterator[tuple[dict[str, Any], Path | None]]:
        for part in self._segments.get(segment, {}).get("parts", []):
            relative = f"seg-{segment:06d}/part-{part['n']:06d}.spr"
            places = [(self._raw / relative, self._hashes.get(relative, part.get("sha256", "")))]
            if self._state is not None:
                places.append((self._state / relative, part.get("sha256", "")))
            yield part, next((path for path, sha256 in places if self._intact(path, sha256)), None)

    def seqs_of_cases(self, segment: int, first: int, last: int) -> tuple[int, int] | None:
        """The first and the last record of these cases, None when a part that has some of them is in no file."""
        parts = [(part, path) for part, path in self._parts(segment) if part["first_case"] <= last and part["last_case"] >= first]
        if not parts or any(path is None for _, path in parts):
            return None
        seqs = [frame.seq for frame in self.frames(segment, parts[0][0]["first"], parts[-1][0]["last"]) if first <= frame.case <= last]
        return (seqs[0], seqs[-1]) if seqs else None

    def damaged(self, segment: int) -> bool:
        """Whether the job itself knew that not all of this segment was recorded."""
        entry = self._segments.get(segment, {})
        return any(entry.get(name) for name in ("unrecorded", "damaged_records", "missing_parts", "short_parts"))

    def gaps(self, segment: int) -> int:
        return int(self._segments.get(segment, {}).get("gaps", 0))

    def missing(self, segment: int, first: int, last: int) -> bool:
        """Whether a record of this range is in no file. Files that changed since the job count as missing."""
        need = first
        for part, path in self._parts(segment):
            if part["last"] < need or part["first"] > last:
                continue
            if path is None or part["first"] > need:
                return True
            need = part["last"] + 1
        return need <= last

    def places(self, segment: int, first: int, last: int) -> list[Path | None]:
        """The files of the parts of this range, None for a missing one."""
        return [path for part, path in self._parts(segment) if part["last"] >= first and part["first"] <= last]

    def frames(self, segment: int, first: int, last: int) -> Iterator[record.Frame]:
        """The records of this range, as far as there are any."""
        for part, path in self._parts(segment):
            if path is not None and part["last"] >= first and part["first"] <= last:
                yield from (frame for frame in record.read_frames(path) if first <= frame.seq <= last)

    def has_case_copy(self) -> bool:
        return self._intact(self._raw / record.CASES_NAME, self._hashes.get(record.CASES_NAME, ""))

    def case_copy(self, segment: int, first: int, last: int) -> Iterator[record.Frame]:
        """The records of one failing case from the job's file with only those."""
        path = self._raw / record.CASES_NAME
        if not self.has_case_copy():
            return
        now = 0
        for frame in record.read_frames(path):
            if frame.kind == record.FILE_HEADER:
                now = int(frame.info().get("segment", 0))
            elif now == segment and first <= frame.seq <= last:
                yield frame


def _cut_short(frame: record.Frame) -> bool:
    """Whether this message was not recorded as it was sent."""
    return frame.kind == record.SEND and bool(frame.flags & (record.FLAG_TRUNCATED | record.FLAG_UNKNOWN))


def _read_before(before: bool, frame: record.Frame) -> bool:
    """Whether the campaign read, or waited to, since it last sent a message or opened a connection, on any connection."""
    if frame.kind == record.IO_ERROR:
        return frame.info().get("operation") == "recv"
    return before if frame.kind not in (record.OPEN, record.SEND, record.RECV) else frame.kind == record.RECV


def _waits(frames: Iterator[record.Frame]) -> frozenset[int]:
    """Before which messages of the case, or cases, to wait for a close: on each connection the first and the last one that came
    after a read. A close between them is seen before the last one at the latest, and then at least that one is counted.
    Messages that were sent without a read between them are not held apart, because the failure can depend on that."""
    ends: dict[int, tuple[int, int]] = {}
    read = True
    for frame in frames:
        if frame.kind == record.SEND and read:
            ends[frame.conn] = (ends.get(frame.conn, (frame.seq, 0))[0], frame.seq)
        read = _read_before(read, frame)
    return frozenset(sorted({seq for both in ends.values() for seq in both})[-CLOSE_WAITS:])


class Plan:
    """What is sent for one finding: the case alone, and all that led to it."""

    def __init__(self, source: SourceJob, finding: dict[str, Any]) -> None:
        self._source = source
        self.rule = str(finding.get("rule_id", ""))
        if self.rule in _THREAD_RULES:
            raise NotReplayableError("a changed thread count shows only after minutes of traffic")
        if self.rule == findings_of.BEYOND_LIMIT_RULE:
            raise NotReplayableError("it stands for many failures and names no case")
        end = finding.get("attribution") or {}
        self.basis = str(end.get("basis", ""))
        ref = finding.get("evidence")
        if ref is not None:
            problem = findings_of.evidence_error(ref)
            if problem:
                raise NotReplayableError(f"its reference to the traffic records is malformed: {problem}")
            self.segment, (self.first, self.last) = ref["segment"], ref["records"]
            self.begin, self.sequence, self.gaps = ref["sequence_from"], ref["sequence"], ref["gaps"]
        elif self.rule.startswith(findings_of.LOG_RULE) and end:
            # Such a finding failed no check, so it names cases by their time and not by their records.
            self.segment = source.segment_of_start(end.get("start"))
            seqs = source.seqs_of_cases(self.segment, end["first_case"], end["last_case"])
            if seqs is None:
                raise NotReplayableError("not all traffic records of its cases are in the job's directory. If the campaign had a "
                                         "state directory, name it with --from-state-dir")
            (self.first, self.last), self.begin, self.gaps = seqs, 1, source.gaps(self.segment)
            self.sequence = "complete"
        else:
            raise NotReplayableError("the job has no traffic records of it")
        # The state check that found it, for damage of a target that still ran.
        self.state: state_of.Check | None = None
        self.state_seconds = 0.0
        if self.rule.startswith(findings_of.STATE_RULES):
            self.state, self.state_seconds = source.state_check(
                self.rule.removeprefix(findings_of.STATE_CHANGED_RULE).removeprefix(findings_of.STATE_SILENT_RULE))
        self.by_memory = self.rule == findings_of.MEMORY_RULE
        self.first_suspect = end["first_case"] if self.by_memory else 0
        self._places, self._had_copy = source.places(self.segment, self.begin, self.last), source.has_case_copy()
        self.case_first = self.first
        if self.basis in ("silent", "since_check", "by_memory"):
            # Which of the unanswered cases hung the target is not known, so all of them are the case. The same goes for the
            # cases after the last good answer to a state check, and for those that ran while the memory grew.
            silent = (frame.seq for frame in source.frames(self.segment, self.begin, self.last) if frame.case >= end["first_case"])
            self.case_first = min(next(silent, self.first), self.first)
        # An end counts once this record is reached. The finding names the last case before the end was seen, and when an
        # earlier one is the cause, the target can end earlier now than it did then.
        self.cause = {"silent": self.case_first, "since_check": self.case_first, "by_memory": self.case_first, "later": self.begin}.get(self.basis, self.first)
        self.whole = not source.missing(self.segment, self.begin, self.last) and not source.damaged(self.segment)
        if not any(frame.kind == record.SEND for frame in self.frames("case")):
            raise NotReplayableError("the records of its case are not in the job's directory, or it sent nothing")
        if any(map(_cut_short, self.frames("case"))):
            raise NotReplayableError("a message of its case was not recorded in full")
        kind = transport_of.CONNECTION_CLASSES.get(source.transport)
        if any(frame.kind == record.OPEN and frame.info().get("connection") != kind for frame in self.frames("case")):
            raise NotReplayableError(f"its connection was not a {source.transport.upper()} one")
        # SPT's own requests, to a target that was replaced within the case, are sent again but are no part of it.
        own = [frame for frame in self.frames("case") if frame.seq >= self.first and frame.traffic != record.PROBE]
        self.waits = _waits(frame for frame in self.frames("case") if frame.traffic != record.PROBE)
        self.is_check = not self.rule.startswith("target-")
        if self.is_check and not any(frame.kind in (record.RECV, record.IO_ERROR) for frame in own):
            raise NotReplayableError("its case has no recorded answer to compare with")
        # A UDP target that hung no longer read its messages. So it is asked to read one, which needs no answer.
        self.by_reads = self.rule == findings_of.NOT_ANSWERING_RULE and end.get("unread_after") is True and source.transport == "udp"
        self.known_good = self._known_good()
        # Only a silence or a lost connection: a target that never answers would give the same.
        if self.is_check and any(frame.kind == record.RECV and frame.transferred for frame in own):
            self.known_good = []
        elif (self.is_check or self.rule == findings_of.NOT_ANSWERING_RULE) and not self.known_good:
            raise NotReplayableError("that target got no message before its case, so there is none to ask a new target with" if self.by_reads
                                     else "no recorded message of that target had an answer, so a hang could not be told from silence")
        # Whether there is anything to send besides the case.
        self.more = False
        for frame in source.frames(self.segment, self.begin, self.case_first - 1):
            self.more = self.more or frame.kind == record.SEND
            if _cut_short(frame):
                self.whole = False
                break

    def check_records(self) -> None:
        """OSError when some were deleted since. An attempt with fewer would look like one that did not bring it back."""
        if self._source.places(self.segment, self.begin, self.last) != self._places or self._source.has_case_copy() != self._had_copy:
            raise FileNotFoundError("records were deleted since the replay began")

    def frames(self, scope: str) -> Iterator[record.Frame]:
        """What is sent."""
        self.check_records()
        frames = self._frames(scope)
        if self.state is None or scope == "case":
            return frames
        # The replay prepares and asks the state check itself, as the campaign did before the first case.
        return itertools.chain.from_iterable(self._without_first_probes(frames))

    @staticmethod
    def _without_first_probes(frames: Iterator[record.Frame]) -> Iterator[list[record.Frame]]:
        begun = False
        for frame in frames:
            begun = begun or (frame.kind == record.SEND and frame.traffic != record.PROBE)
            if begun or frame.traffic != record.PROBE:
                yield [frame]

    def _frames(self, scope: str) -> Iterator[record.Frame]:
        first = self.case_first if scope == "case" else self.begin
        if scope == "case" and self._source.missing(self.segment, first, self.last):
            return self._source.case_copy(self.segment, self.first, self.last)
        return self._source.frames(self.segment, first, self.last)

    def _known_good(self) -> list[record.Frame]:
        """The first connection that had an answer, or got a message at all (by_reads), with what its case did before it, to ask a
        target whether it still answers."""
        kept: list[record.Frame] = []
        case, size, answered = 0, 0, False
        for frame in self._source.frames(self.segment, self.begin, self.case_first - 1):
            if frame.case != case:
                if answered and size <= KNOWN_GOOD_BYTES:
                    return kept
                kept, case, size, answered = [], frame.case, 0, False
            if frame.kind in _PLAYED and size <= KNOWN_GOOD_BYTES:
                kept.append(frame)
                size += frame.size
            answered = answered or (frame.kind == record.RECV and frame.transferred > 0) or (self.by_reads and frame.kind == record.SEND)
            if answered and frame.kind == record.CLOSE and size <= KNOWN_GOOD_BYTES:
                return kept
        return kept if answered and size <= KNOWN_GOOD_BYTES else []


MEMORY_JUMPED = "the target's memory jumped: "


class Side:
    """What came back on one connection, in the campaign or in the replay."""

    def __init__(self) -> None:
        self.size, self.errors = 0, []  # type: int, list[str]
        self._head, self._digest = b"", hashlib.sha256()

    def add(self, data: bytes) -> None:
        self.size += len(data)
        self._digest.update(data)
        self._head += data[:KEPT_ANSWER_BYTES - len(self._head)]

    def key(self) -> tuple[int, str, list[str]]:
        return self.size, self._digest.hexdigest(), self.errors

    def facts(self) -> dict[str, Any]:
        return {"bytes": self.size, "sha256": self._digest.hexdigest(), "errors": self.errors, "hex": self._head.hex()}


class Link:
    """A connection of the replay. TCP and TLS can cut an answer anywhere, so only the bytes of a whole connection are compared."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.due = self.got = 0  # bytes that the campaign had by now, and bytes that came
        self.fresh = True  # it got no message yet
        self.compared: tuple[Side, Side] | None = None

    def closed_by_peer(self, seconds: float) -> bool:
        """Whether the target has closed it, also behind bytes that nobody read. The first message after that can still be
        sent, but nobody gets it. UDP has no close."""
        if self.sock.type == socket.SOCK_DGRAM:
            return False
        events = select.poll()
        events.register(self.sock, select.POLLRDHUP)
        return bool(events.poll(seconds * 1000))


class Player:
    """Sends recorded traffic to one target and notes what comes back."""

    def __init__(self, port: int, ended: Callable[[], bool], stopping: Callable[[], bool], *, recorded_pace: bool = False,
                 transport: transport_of.Transport = transport_of.TCP) -> None:
        self._transport = transport
        self._port, self._ended, self._stopping, self._paced = port, ended, stopping, recorded_pace
        self._links: dict[int, Link] = {}
        # unsent: messages that the target cannot have got, because it had closed the connection. Whether it had in the campaign
        # too is not in the records, so every close that is seen counts. unsent_of_case: those of the case.
        self.unsent = self.unsent_of_case = 0
        self.sent = self.cause_sent = self.answers = 0
        self._read = False  # as _read_before says
        self._held = 0.0  # seconds spent on waits for a close, which the campaign did not have
        self.unreachable = self.finished = False
        # Of each connection in the compared range: what the campaign had and what the replay has.
        self.sides: list[tuple[Side, Side]] = []

    def close(self) -> None:
        for link in self._links.values():
            with contextlib.suppress(OSError):
                transport_of.hang_up(link.sock)
        self._links.clear()

    def compared(self) -> str:
        """same, different, or not_compared: the case was not played to its end, or had no answer."""
        if not self.finished or not self.sides:
            return "not_compared"
        return "same" if all(before.key() == now.key() for before, now in self.sides) else "different"

    def play(self, frames: Iterator[record.Frame], first: int = 0, cause: int = 0, waits: frozenset[int] = frozenset()) -> None:
        """Play the records in order. Ends early when the target ended.

        first: the first record of the case. cause: the first record that can be the cause of the failure. waits: the records
        before which to wait for a close.
        """
        began, base, look = time.monotonic(), 0, 0.0
        for frame in frames:
            if frame.kind not in _PLAYED:
                continue
            base = base or frame.mono_ns
            while self._paced and not self._stopping():
                wait = (frame.mono_ns - base) / 1e9 - (time.monotonic() - began - self._held)
                if wait <= 0:
                    break
                time.sleep(min(wait, 0.2))
            now = time.monotonic()
            if self._stopping():
                return
            if now >= look:
                look = now + 0.1
                if self._ended():
                    return
            own = frame.traffic != record.PROBE  # else it is a request of SPT, and what it brings is not compared
            if not self._step(frame, own and frame.seq >= first, own and frame.seq >= cause, frame.seq in waits and self._read):
                return
            self._read = _read_before(self._read, frame)
        self.finished = True

    def _open(self, conn: int, took: float = 0.0) -> bool:
        """took: the seconds that the campaign needed for it."""
        try:
            self._links[conn] = Link(self._transport.connect(watch.HOST, self._port,
                                                            self._transport.patience(max(CONNECT_SECONDS, SLOWER * took))))
        except OSError:
            deadline = time.monotonic() + END_AFTER_REFUSAL_SECONDS
            while not self._ended() and time.monotonic() < deadline:
                time.sleep(POLL_SECONDS)
            self.unreachable = True
            return False
        return True

    def _step(self, frame: record.Frame, of_case: bool, can_be_cause: bool, wait: bool) -> bool:
        """Play one record. False when the target takes no more connections."""
        if frame.kind == record.OPEN:
            return self._open(frame.conn, frame.elapsed_us / 1e6)
        if frame.conn not in self._links:  # it was opened before the first record that is played
            if frame.kind != record.SEND:
                return True
            if not self._open(frame.conn):
                return False
        link = self._links[frame.conn]
        if frame.kind == record.CLOSE:
            transport_of.hang_up(self._links.pop(frame.conn).sock)
            return True
        failed = frame.kind == record.IO_ERROR
        operation = str(frame.info().get("operation")) if failed else ""
        if of_case and link.compared is None and (failed or frame.kind == record.RECV):
            link.compared = (Side(), Side())
            link.due = link.got  # an answer that was longer or shorter before the case is not counted here
            self.sides.append(link.compared)
        sides = link.compared if of_case else None
        if failed and sides is not None:
            sides[0].errors.append(operation)
        if frame.kind == record.RECV or operation == "recv":
            self._receive(link, frame, failed, sides)
            return True
        body = frame.body().partition(b"\n")[2] if failed else frame.body()
        udp = self._transport.name == "udp"
        if udp and (link.fresh or self._read):
            self.wait_until_read()  # the campaign did too, before each case
        link.fresh = False
        began = time.monotonic()
        lost = link.closed_by_peer(CLOSE_AFTER_SECONDS if wait else 0)
        self._held += time.monotonic() - began
        try:
            link.sock.settimeout(CONNECT_SECONDS)
            link.sock.sendall(body)
            if udp and transport_of.refused(link.sock, self._port, True):
                raise ConnectionRefusedError("the datagram was refused")
            self.sent += 1
            self.cause_sent += can_be_cause and not lost
        except OSError:
            lost = True
            if sides is not None:
                sides[1].errors.append("send")
        self.unsent += lost
        self.unsent_of_case += lost and of_case and not failed  # else it did not work in the campaign either
        return True

    def wait_until_read(self, seconds: float = transport_of.READ_SECONDS) -> bool:
        """Whether a UDP target read all that it got."""
        return transport_of.wait_until_read(self._port, seconds, lambda: self._stopping() or self._ended())

    def _receive(self, link: Link, frame: record.Frame, failed: bool, sides: tuple[Side, Side] | None) -> None:
        """Read until this connection has as many bytes as the campaign had then, or as long as it had waited."""
        if sides is not None and not failed:
            sides[0].add(frame.body())
        link.due += 0 if failed else frame.transferred
        expected, took = link.got < link.due, frame.elapsed_us / 1e6
        if link.got >= link.due and frame.transferred:
            return  # it came with an earlier part
        limit = max(ANSWER_SECONDS, SLOWER * took) if expected or failed else took + SILENCE_MARGIN_SECONDS
        deadline = time.monotonic() + limit
        while not self._stopping():
            left = min(deadline - time.monotonic(), 0.2)
            if left <= 0:
                return
            link.sock.settimeout(left)
            try:
                chunk = link.sock.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                if sides is not None:
                    sides[1].errors.append("recv")
                return
            if not chunk:
                return
            link.got += len(chunk)
            self.answers += 1
            if sides is not None:
                sides[1].add(chunk)
            if link.got >= link.due:
                return


class Replay:
    """All attempts of one job."""

    def __init__(self, client: watch.TargetClient, source: SourceJob, args: Any, runner_dir: Path, raw: Path, stopping: Callable[[], bool],
                 transport: transport_of.Transport = transport_of.TCP) -> None:
        self._transport = transport
        self._client, self._source, self._args, self._runner, self._raw = client, source, args, runner_dir, raw
        self._stopping = stopping
        self.attempts = self.controls = 0
        # Why no more targets can be started. The verdicts until then still count.
        self.broken: qa_tools.QAToolError | None = None
        # What targets did without any traffic, and whether they then answered a message: each with the seconds that it had.
        self._idle: list[tuple[float, dict[str, Any], dict[str, float]]] = []
        self._failed_after: dict[str, float] = {}
        # The memory of the targets. Not looked at when the campaign or this replay is told not to.
        limit = source.memory_mb() if client.state()["container"].get("settings", {}).get("memory_mb", 0) else 0
        self._memory = client.memory(limit) if limit else None
        self._jumps: list[memory_of.Jump] = []  # of the last target
        self._grew: list[memory_of.Jump] = []  # in the attempts of this finding
        self._limit, self._unread = limit << 10, 0  # targets in a row
        self._answering: dict[tuple[int, int, bool], list[tuple[float, bool]]] = {}
        # For each state check, how long each target without traffic was watched before it gave the same answer again.
        self._kept: dict[str, list[float]] = {}

    def finding(self, finding: dict[str, Any]) -> dict[str, Any]:
        """The verdict on one finding, with its attempts."""
        prints = finding.get("partial_fingerprints", {})
        said: dict[str, Any] = {"id": str(finding.get("id", "")), "rule_id": str(finding.get("rule_id", "")),
                                "fingerprint": str(prints.get(findings_of.FINGERPRINT_NAME, "")), "verdict": "not_run", "needs": "",
                                "reproduced": 0, "of": 0, "reason": "", "sequence": "", "gaps": 0, "attempts": []}
        if self.broken is not None or self._stopping():
            return {**said, "reason": self._why_stopped()}
        try:
            self._grew = []
            plan = Plan(self._source, finding)
            self._same_log_options(plan)
            if plan.by_memory and self._memory is None:
                raise NotReplayableError("this replay does not look at the memory of the target (--target-memory-mb 0)")
        except NotReplayableError as exc:
            return {**said, "verdict": "not_replayable", "reason": str(exc)}
        except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError) as exc:
            return {**said, "verdict": "not_replayable", "reason": f"its records cannot be read: {type(exc).__name__}"}
        said.update(sequence=plan.sequence if plan.whole else "incomplete", gaps=plan.gaps)
        problem = ""
        try:
            self._try(plan, said["attempts"])
            said = self._verdict(said, plan)
            if said["reproduced"]:
                problem = self._by_itself(plan, said)
                if said["verdict"] == "flaky" and not problem and (plan.known_good or not plan.is_check):
                    asked = plan.is_check or plan.rule == findings_of.NOT_ANSWERING_RULE
                    said["reason"] = "; ".join(filter(None, (said["reason"], (
                        f"{said['of']} targets without this traffic {'still answered' if asked else 'did not do the same'}, "
                        "which is no proof for a failure that comes only sometimes"))))
                if (plan.state is not None or plan.by_memory) and said["verdict"] == "reproduced" and not problem:
                    said["damaged_by"] = self._damaged_by(plan, said["needs"])
        except NotReplayableError as exc:
            said, problem = self._verdict(said, plan), str(exc)
        except qa_tools.QAToolError as exc:
            self.broken = exc
            said = self._verdict(said, plan)
            problem = "no control" if said["reproduced"] else ""
        except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError) as exc:
            # A campaign that goes on in the same state directory can delete records at any time.
            said = {**self._verdict(said, plan), "verdict": "not_run", "needs": "", "reason": f"its records could not be read to the end: {type(exc).__name__}"}
        if problem == "no control":
            said.update(verdict="not_run", needs="", reason=f"it came back, but {self._why_stopped()} before a target without traffic was "
                        "compared, so the target may do this by itself")
        elif problem:
            said.update(verdict="not_replayable", needs="", reason=problem)
        return said

    def _why_stopped(self) -> str:
        return f"no new target could be started ({self.broken.code})" if self.broken is not None else "the time was up or the job was stopped"

    def _try(self, plan: Plan, done: list[dict[str, Any]]) -> None:
        for scope in ("case", "sequence") if plan.more else ("case",):
            tried = 0
            while tried < self._args.attempts:
                attempt = self._attempt(plan, scope)
                if attempt is None:
                    return
                done.append(attempt)
                tried += 1
                # One look at the case alone. More of it is only worth its time once it has worked.
                if scope == "case" and plan.more and tried == 1 and attempt["outcome"] != "reproduced":
                    break
            if any(item["outcome"] == "reproduced" for item in done if item["scope"] == scope):
                return

    def _verdict(self, said: dict[str, Any], plan: Plan) -> dict[str, Any]:
        done = said["attempts"]
        if not done:
            return {**said, "reason": self._why_stopped()}
        scope = done[-1]["scope"]
        outcomes = [item["outcome"] for item in done if item["scope"] == scope]
        good, cut = outcomes.count("reproduced"), len(outcomes) < self._args.attempts
        said = {**said, "reproduced": good, "of": len(outcomes)}
        if good:
            said.update(verdict="reproduced" if good == len(outcomes) else "flaky", needs=scope)
            if cut:
                said["reason"] = f"{self._why_stopped()} after {len(outcomes)} of {self._args.attempts} attempts"
        elif cut:
            said["reason"] = (f"{self._why_stopped()} after {len(outcomes)} of {self._args.attempts} attempts"
                              + (", before all that led to the case was sent" if scope == "case" and plan.more else ""))
        else:
            said["verdict"] = "changed" if any(item["outcome"] == "changed" for item in done) else "not_reproduced"
            unsent = sum(item["messages_not_sent"] for item in done if item["scope"] == scope)
            unread = next((item["target_log_unread"] for item in done if item["target_log_unread"]), "")
            if plan.rule.startswith(findings_of.LOG_RULE) and unread:
                said.update(verdict="not_replayable", reason=f"the target's log could not be read in full: {unread}")
            elif unsent:
                said["reason"] = f"the target had closed the connection before {unsent} of the messages were sent, so a part of the cause can be missing"
            elif not plan.whole or plan.sequence != "complete" or plan.gaps:
                said["reason"] = "not all that led to the case is in the records, so a part of the cause can be missing"
        counted = [words for item in done if item["scope"] == scope for words in item["went_wrong"]]
        same: dict[str, list[str]] = {}
        for words in counted:  # the size of a jump can differ a little each time
            same.setdefault(MEMORY_JUMPED if words.startswith(MEMORY_JUMPED) else words, []).append(words)
        told = [f"in {len(each)} of {len(outcomes)} attempts {each[0]}" + (" (the first time)" if len(set(each)) > 1 else "") for each in same.values()]
        # The one look at the case alone is not among these attempts.
        told += [f"with the failing case alone, {words}" for item in done if item["scope"] != scope for words in item["went_wrong"]
                 if words not in counted and not (words.startswith(MEMORY_JUMPED) and MEMORY_JUMPED in same)]
        said["reason"] = "; ".join(filter(None, (said["reason"], *told)))
        return said

    def _same_log_options(self, plan: Plan) -> None:
        if plan.rule.startswith(findings_of.LOG_RULE) and (
                self._client.state()["container"]["signals_sha256"] != self._source.target.get("signals_sha256")):
            raise NotReplayableError("the options about the target's log are not those of the job: give the same --target-log-file, "
                                     "--target-log-text and --target-signal-off")

    # ---- one target ----

    def _with_target(self, traffic: Callable[[Callable[[], bool]], None]) -> dict[str, Any] | None:
        """Start a target, let traffic happen, stop it. Returns what became of it, None when stopped before its end."""
        if self._stopping():
            return None
        start = self._client.start("replay", self._args.port, cancelled=self._stopping)
        if start is None:
            return None
        number = start["container_start"]

        def _ended() -> bool:
            self._look_at_memory()  # often enough to miss none of the readings
            state = self._client.state()
            return state["start"] == number and state["state"] == "exited"

        self._jumps = []
        if self._memory is not None:
            self._memory.new_target(number)
            self._memory.ready(self._stopping)
        began, clock = time.time(), time.monotonic()
        try:
            traffic(_ended)
            lasted = time.monotonic() - clock
            self._look_at_memory(fresh=not _ended())
        except BaseException:
            self._client.stop()
            raise
        stopped, end = self._stopping(), self._client.stop()
        if self._client.stopped != "confirmed":
            self._client.check_runner()
            raise qa_tools.QAToolError("TARGET_RESET_FAILED", "The host command did not confirm that a target was stopped")
        if stopped:
            return None
        ended = end if end is not None and end["by_itself"] else None
        marks, unread = self._log_of(number, began)
        # When it failed: the seconds from the first message until the target ended, or until each line of its log.
        self._failed_after = {**{findings_of.LOG_RULE + name: at - began for name, at in marks.items()}, "": lasted,
                              **{findings_of.MEMORY_RULE: jump.since - clock for jump in self._jumps[:1]}}
        return {"start": number, "clean_start": start["state"], "ended": watch.end_of(ended)[0] if ended is not None else "",
                "exit_code": ended["exit_code"] if ended is not None else None, "target_log": sorted(marks), "target_log_unread": unread,
                "memory_grew": [{"used_mb": jump.used >> 10, "reserved_mb": jump.reserved >> 10} for jump in self._jumps]}

    def _look_at_memory(self, fresh: bool = False) -> None:
        if self._memory is None:
            return
        if fresh:
            self._memory.fresh(self._stopping)
        try:
            jump = self._memory.look()
        except ValueError:
            return  # a later look can work, and an attempt without any is none
        if jump is not None:
            self._jumps.append(jump)

    def _told(self, frames: Iterator[record.Frame]) -> Iterator[record.Frame]:
        """The same records, and the watch of the memory knows which case runs."""
        assert self._memory is not None
        case, name = 0, ""
        for frame in frames:
            if frame.kind == record.CASE_BEGIN:
                name = str(frame.info().get("name", ""))
            if frame.kind == record.SEND and frame.traffic != record.PROBE and frame.case != case:
                case = frame.case
                self._memory.sent((case, name))
            yield frame  # it was played when this goes on
            if frame.kind == record.RECV:
                self._memory.answered()

    def _settle(self, ended: Callable[[], bool], seconds: float | None = None) -> None:
        """Time for a late crash, or for a line of the log that comes later."""
        deadline = time.monotonic() + (self._args.settle_seconds if seconds is None else seconds)
        while not ended() and time.monotonic() < deadline and not self._stopping():
            time.sleep(POLL_SECONDS)

    def _attempt(self, plan: Plan, scope: str) -> dict[str, Any] | None:
        """One new target, the traffic, and what came of it. None when stopped before there was a result."""
        player: Player | None = None
        silent, seconds, state = False, 0.0, ""

        def _traffic(ended: Callable[[], bool]) -> None:
            nonlocal player, silent, seconds, state
            began = time.monotonic()
            known = self._prepared(plan) if plan.state is not None else ()
            player = Player(self._args.port, ended, self._stopping, recorded_pace=self._args.pace == "recorded",
                            transport=self._transport)
            try:
                frames = plan.frames(scope)
                player.play(self._told(frames) if plan.by_memory else frames, plan.first, plan.cause, plan.waits)
                plan.check_records()  # a file that is gone is skipped
                if plan.rule == findings_of.UNREACHABLE_RULE:
                    player.unreachable = player.unreachable or not self._connects()
                if plan.rule == findings_of.NOT_ANSWERING_RULE and (player.finished or player.unreachable) and not ended():
                    player.close()  # a server can serve one connection at a time
                    if not self._answers(plan, ended):
                        self._client.check_end(self._stopping)  # the engine can say late that it died
                        silent = not ended()
                if not silent:
                    self._settle(ended)
                if plan.state is not None and player.finished and not ended():
                    player.close()
                    state = self._state_of(plan, known, ended)
            finally:
                player.close()
            seconds = round(time.monotonic() - began, 3)

        seen = self._with_target(_traffic)
        if seen is None or player is None:
            return None
        self.attempts += 1
        self._grew += self._jumps
        if plan.by_memory and not self._memory_known():
            self._unread += 1
            if self._unread >= UNREAD_CONTROLS:
                raise NotReplayableError("the memory of new targets could not be read")
            return self._attempt(plan, scope)
        self._unread = 0
        if player.compared() == "different":
            with (self._raw / "answers.jsonl").open("a", encoding="ascii") as lines:
                lines.write(json.dumps({"start": seen["start"], "campaign": [before.facts() for before, _ in player.sides],
                                        "replay": [now.facts() for _, now in player.sides]}) + "\n")
        return {"scope": scope, "went_wrong": self._went_wrong(plan, player, seen, state), "outcome": self._outcome(plan, scope, player, seen, silent, state), "messages_sent": player.sent, "messages_not_sent": player.unsent,
                "answers": player.compared(), "seconds": seconds, **seen}

    def _prepared(self, plan: Plan) -> state_of.Answer:
        """What a new target answers to the state check before any traffic."""
        assert plan.state is not None
        try:
            return state_of.baseline(plan.state, self._args.port, plan.state_seconds, transport=self._transport)[1]
        except state_of.UnusableError as exc:
            raise NotReplayableError(f"its state check cannot be asked: {exc}") from exc

    def _state_of(self, plan: Plan, known: state_of.Answer, ended: Callable[[], bool]) -> str:
        """What the state check says now: the start of a rule ID, "unreachable", or empty when the answer is right."""
        assert plan.state is not None
        said, _got, wrong = state_of.differs(plan.state, self._args.port, plan.state_seconds, known, stop=self._stopping,
                                             transport=self._transport)
        if said == state_of.SAME or wrong <= len(state_of.PAUSES):
            return ""
        self._client.check_end(self._stopping)  # the engine can say late that it died
        if ended():
            return ""
        return {state_of.CHANGED: findings_of.STATE_CHANGED_RULE, state_of.NO_ANSWER: findings_of.STATE_SILENT_RULE}.get(said, "unreachable")

    def _damaged_by(self, plan: Plan, scope: str) -> dict[str, Any] | None:
        """The case after which the answer was wrong for the first time, on one more target. None when none was seen.

        This only adds to a verdict, so nothing that goes wrong here may change it.
        """
        try:
            return self._first_wrong_answer(plan, scope)
        except qa_tools.QAToolError as exc:
            self.broken = exc  # there are no more targets for the next finding
        except (NotReplayableError, ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError):
            pass
        return None

    def _memory_known(self) -> bool:
        return self._memory is not None and self._memory.known()

    def _first_wrong_answer(self, plan: Plan, scope: str) -> dict[str, Any] | None:
        wrong = plan.rule.removesuffix(plan.state.name) if plan.state is not None else ""
        found: dict[str, Any] | None = None
        jumps = 0  # before the case

        def _came_back(known: state_of.Answer, ended: Callable[[], bool]) -> bool:
            if plan.state is not None:
                return self._state_of(plan, known, ended) == wrong
            self._look_at_memory(fresh=True)
            return len(self._jumps) > jumps

        def _step(ended: Callable[[], bool]) -> None:
            nonlocal found, jumps
            known: state_of.Answer = self._prepared(plan) if plan.state is not None else ()
            case: dict[str, Any] | None = None
            player = Player(self._args.port, ended, self._stopping, transport=self._transport)
            try:
                for index, group in itertools.groupby(plan.frames(scope), lambda frame: frame.case):
                    frames = list(group)
                    if index:  # else these are requests of SPT between two cases, and what they show is the work of the last one
                        name = next((str(frame.info().get("name", "")) for frame in frames if frame.kind == record.CASE_BEGIN), "")
                        case = {"index": index, "name": name}
                    jumps = len(self._jumps)
                    player.play(self._told(iter(frames)) if plan.by_memory else iter(frames))
                    if not player.finished or ended() or self._stopping():
                        return
                    player.finished = False
                    if case is not None and frames[-1].seq >= plan.case_first and _came_back(known, ended):
                        found = case
                        return
                self._settle(ended)  # as in the attempts: the damage can come late
                if case is not None and not ended() and _came_back(known, ended):
                    found = case
            finally:
                player.close()

        self.controls += 1
        return found if self._with_target(_step) is not None else None

    def _connects(self) -> bool:
        try:
            # A handshake can be slow. A port that is closed says so at once.
            self._transport.check(watch.HOST, self._args.port, 5 * CONNECT_SECONDS)
        except OSError:
            return False
        return True

    def _answers(self, plan: Plan, ended: Callable[[], bool]) -> bool:
        """Whether a target answers a message that one like it answered in the campaign, or for by_reads: reads it."""
        for _ in range(KNOWN_GOOD_TRIES):
            probe = Player(self._args.port, ended, self._stopping, transport=self._transport)
            try:
                probe.play(iter(plan.known_good))
                if probe.answers or (plan.by_reads and probe.sent and probe.wait_until_read(ANSWER_SECONDS)):
                    return True
            finally:
                probe.close()
        return False

    def _went_wrong(self, plan: Plan, player: Player, seen: dict[str, Any], state: str) -> list[str]:
        """What the target did besides the finding, in words. Messages that were not sent are counted elsewhere."""
        early = "" if player.cause_sent else ", before the failing case was sent"
        said = []
        if seen["ended"] and (early or seen["ended"] != plan.rule):
            said.append(findings_of.end_words(seen["ended"]) + early)
        if player.unreachable and plan.rule != findings_of.UNREACHABLE_RULE:
            said.append("the target accepted no connection" + early)
        if state and plan.state is not None and state + plan.state.name != plan.rule:
            said.append("the target accepted no connection for the state check" if state == "unreachable" else findings_of.end_words(state + plan.state.name))
        if plan.is_check and player.compared() == "different":
            silent = all(not now.size for before, now in player.sides if before.key() != now.key())
            said.append("the target did not answer as it did in the campaign" if silent else "the target gave another answer than in the campaign")
        if self._jumps and not plan.by_memory:
            most = max(self._jumps, key=lambda jump: max(jump.used, jump.reserved))
            said.append(f"{MEMORY_JUMPED}{memory_of.words(most.used, most.reserved).replace('It', 'it', 1)}")
        return said

    def _outcome(self, plan: Plan, scope: str, player: Player, seen: dict[str, Any], silent: bool, state: str) -> str:
        """Whether the finding came back. changed: something else went wrong, or a check's case had another answer."""
        rule, wrong = seen["ended"], bool(seen["ended"]) or silent or player.unreachable or bool(state)
        # The case alone can miss a login. That says nothing when all that led to it is sent next.
        wrong = wrong or (player.unsent_of_case > 0 and (scope == "sequence" or not plan.more))
        if plan.is_check:
            # A check of the script cannot run without its session. The same answers would fail it again.
            good = player.compared() == "same" and not player.unsent_of_case
            wrong = wrong or player.compared() == "different"
        elif not player.cause_sent:
            good = False  # whatever happened, its messages did not do it
        elif plan.by_memory:
            # Cases before those that can be the cause made no jump then, or one that a good message makes too.
            good = any(index >= plan.first_suspect for jump in self._jumps for index, _name in jump.cases)
        elif plan.state is not None:
            good = not rule and state + plan.state.name == plan.rule
        elif plan.rule == findings_of.UNREACHABLE_RULE:
            good = player.unreachable or bool(rule)
        elif plan.rule == findings_of.NOT_ANSWERING_RULE:
            good = silent
        elif _END_RE.fullmatch(plan.rule):
            good = rule == plan.rule
        else:
            good = plan.rule.startswith(findings_of.LOG_RULE) and plan.rule.removeprefix(findings_of.LOG_RULE) in seen["target_log"]
        return "reproduced" if good else "changed" if wrong else "not_reproduced"

    def _log_of(self, start: int, began: float) -> tuple[dict[str, float], str]:
        """What the target's log had, with the first time of each, after the traffic began and before SPT stopped it, and why not all of it was read."""
        stops = [item.get("stop_at") for item in handshake.read_lines(self._runner / handshake.STARTS_NAME)
                 if item.get("event") == "end" and item.get("start") == start]
        stop = findings_of.seconds_of(stops[-1]) if stops and stops[-1] else float("inf")
        found = [findings_of.checked_signals(item) for item in handshake.read_lines(self._runner / handshake.SIGNALS_NAME) if item.get("start") == start]
        if not found:
            return {}, "nothing is known of it"
        unread = [source["unread"] or "a part of it is missing" for item in found for source in item.get("sources", {}).values()
                  if source["unread"] or source["gaps"]]
        times = sorted((findings_of.seconds_of(mark["at"]), mark["name"]) for item in found for mark in item["marks"])
        return {name: at for at, name in reversed(times) if began <= at <= stop}, findings_of.plain_text("; ".join(unread), 300)

    # ---- does the target do this by itself? ----

    def _by_itself(self, plan: Plan, said: dict[str, Any]) -> str:
        """Compare with targets that do not get this traffic. Empty when they do not do the same, else why it proves nothing.

        They run at least as long as the attempts did: a target can also fail by itself after some time. One is enough for a
        failure that came back each time, else there are as many as attempts. "no control" when stopped before that was seen.
        """
        attempts = [item for item in said["attempts"] if item["scope"] == said["needs"]]
        need = max(self._args.settle_seconds, *(item["seconds"] for item in attempts))
        wanted = len(attempts) if said["verdict"] == "flaky" else 1
        if plan.state is not None:
            return self._changes_by_itself(plan, need, wanted)
        if plan.is_check or plan.rule == findings_of.NOT_ANSWERING_RULE:
            if not plan.known_good:
                return ""
            seen = self._answering.setdefault((plan.segment, plan.known_good[0].seq, plan.by_reads), [])
            while True:
                if not all(answered for seconds, answered in seen if seconds <= need):  # after more time it can have failed later
                    return (f"a new target does not {'read' if plan.by_reads else 'answer'} a message that the one of the campaign "
                            f"{'read' if plan.by_reads else 'answered'}, so its silence says nothing")
                if sum(answered and seconds >= need for seconds, answered in seen) >= wanted:
                    return ""
                answered = self._new_target_answers(plan, need)
                if answered is None:
                    return "no control"
                seen.append((need, answered))
        # As the growth of one case can take long, that of a target without traffic may too.
        window = max([memory_of.WINDOW_SECONDS, *(2 * jump.seconds for jump in self._grew)]) if plan.by_memory else 0.0
        while True:
            for _, idle, after in self._idle:
                if self._same_end(plan, idle) and after.get(plan.rule, after[""]) <= need + CONTROL_MARGIN_SECONDS + POLL_SECONDS * 5:
                    return "a target that gets no traffic does the same, so the recorded messages are not the cause"
            enough = [idle for seconds, idle, _ in self._idle if seconds >= need and idle["window"] >= window]
            unread = [idle["target_log_unread"] for idle in enough if idle["target_log_unread"]] if plan.rule.startswith(findings_of.LOG_RULE) else []
            if plan.by_memory:
                unread = ["the host command got nothing" for idle in enough if not idle["memory_known"]]
            if len(enough) - len(unread) >= wanted:
                return ""
            if len(unread) >= UNREAD_CONTROLS:
                what = "memory" if plan.by_memory else "log"
                return f"the {what} of a target that gets no traffic could not be read in full, so there is nothing to compare with: {unread[-1]}"
            self.controls += 1
            if self._memory is not None:
                self._memory.window = max(window, memory_of.WINDOW_SECONDS)
            try:
                idle = self._with_target(lambda ended: self._settle(ended, need + CONTROL_MARGIN_SECONDS))
            finally:
                if self._memory is not None:
                    self._memory.window = memory_of.WINDOW_SECONDS
            if idle is None:
                return "no control"
            self._idle.append((need, {**idle, "memory_known": self._memory_known(), "window": window,
                                      "jumps": self._jumps}, self._failed_after))

    def _changes_by_itself(self, plan: Plan, need: float, wanted: int) -> str:
        """Whether a target without traffic changes its answer to a state check, as _by_itself says it."""
        assert plan.state is not None
        kept, right = self._kept.setdefault(plan.state.name, []), False

        def _wait(ended: Callable[[], bool]) -> None:
            nonlocal right
            known = self._prepared(plan)
            self._settle(ended, need)
            right = not ended() and self._state_of(plan, known, ended) == "" and not ended()

        while sum(seconds >= need for seconds in kept) < wanted:
            self.controls += 1
            if self._with_target(_wait) is None:
                return "no control"
            if not right:
                return "a target that gets no traffic does not keep its answer to the state check either, so the recorded messages are not the cause"
            kept.append(need)
        return ""

    def _same_end(self, plan: Plan, idle: dict[str, Any]) -> bool:
        if plan.rule.startswith(findings_of.LOG_RULE):
            return plan.rule.removeprefix(findings_of.LOG_RULE) in idle["target_log"]
        if plan.by_memory:
            # The attempts can have had that growth too, besides the one of the message.
            return all(any(jump.excused_by(alone, self._limit) for alone in memory_of.joined(idle["jumps"])) for jump in self._grew)
        return bool(idle["ended"]) if plan.rule == findings_of.UNREACHABLE_RULE else idle["ended"] == plan.rule

    def _new_target_answers(self, plan: Plan, seconds: float) -> bool | None:
        answers = False

        def _ask(ended: Callable[[], bool]) -> None:
            nonlocal answers
            self._settle(ended, seconds)
            answers = self._answers(plan, ended)

        self.controls += 1
        return answers if self._with_target(_ask) is not None else None


def chosen(findings: list[dict[str, Any]], wanted: list[str]) -> list[dict[str, Any]]:
    """The findings with these IDs or fingerprints, all of them when none is named."""
    if not wanted:
        return findings
    found = []
    for name in wanted:
        same = [item for item in findings if name in (item.get("id"), (item.get("partial_fingerprints") or {}).get(findings_of.FINGERPRINT_NAME))]
        if not same:
            raise qa_tools.QAToolError("REPLAY_FINDING_UNKNOWN", f"The job has no finding {findings_of.plain_text(name, 100)!r}")
        found += [item for item in same if item not in found]
    return found


def confirmed(finding: dict[str, Any], said: dict[str, Any], job_id: str) -> dict[str, Any]:
    """The finding as this job reports it, once a replay brought it back. The fingerprint stays the same."""
    kept = ("id", "title", "severity", "rule_id", "check", "message_path", "fields", "partial_fingerprints", "logical_locations")
    again = said["verdict"] == "reproduced"
    what = "its case alone" if said["needs"] == "case" else "all that the target got before it, and its case"
    check = not said["rule_id"].startswith("target-")
    by, memory = said.get("damaged_by"), said["rule_id"] == findings_of.MEMORY_RULE
    late = f" ({said['reason']})" if said["reason"] else ""
    return {
        **{name: finding[name] for name in kept if name in finding}, "confidence": "high" if again and not check else "medium",
        "message": f"{finding.get('title', '')}. Found by job {findings_of.plain_text(job_id, 200)} and replayed against new targets: it came back "
        f"in {said['reproduced']} of {said['of']} attempts with {what}{late}."
        + (" The target gave the same answers as in the campaign. The campaign script's own check did not run again." if check else "")
        + (f" On one more target, {'the memory grew' if memory else 'the answer was wrong for the first time'} after case {by['index']} "
           f"{findings_of.plain_text(by['name'], 300)}." if by else ""),
        **({"cwe": findings_of.MEMORY_CWE} if memory else {}),
        **({"first_case": {name: finding["first_case"].get(name) for name in ("id", "index", "name")}} if "first_case" in finding else {}),
        "occurrences": said["reproduced"], "replay": {name: value for name, value in said.items() if name != "attempts"},
    }


def validate(args: Any) -> None:
    for name, low, high in (("attempts", *ATTEMPTS_RANGE), ("settle_seconds", *SETTLE_RANGE), ("port", 1, 65535),
                            ("heartbeat_interval", 0.5, 3600)):
        if not low <= getattr(args, name) <= high:
            raise qa_tools.QAToolError("BAD_REPLAY_OPTION", f"--{name.replace('_', '-')} must be between {low} and {high}")
    qa_tools.check_timeout(args.timeout)
    if args.heartbeat_file is not None and args.heartbeat_file.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink heartbeat file: {args.heartbeat_file}")


def _markdown(result: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    def known(value: bool) -> str:
        return "yes" if value else "no"

    lines = ["# Protocol Replay Summary", "", f"- Findings of job: {findings_of.plain_text(result['source_job_id'], 200)}",
             f"- Same target image: {known(result['same_image'])}", f"- Same target options: {known(result['same_options'])}",
             f"- Stop reason: {result['stop_reason']}" + (" (time budget reached)" if result["budget_reached"] else ""),
             *(["- **Stopped early:** by Ctrl+C or a stop signal"] if result["stop_reason"] == "cancelled" else []),
             f"- Duration: {result['duration_seconds']}s", "", f"## Findings replayed: {len(result['results'])}", ""]
    titles = {str(item.get("id", "")): str(item.get("title", "")) for item in findings}
    lines += qa_tools.markdown_table(("Result", "Came back", "Problem", "Needs", "Finding", "Remark"), [
        (item["verdict"].replace("_", " "), f"{item['reproduced']} of {item['of']}" if item["of"] else "not tried",
         findings_of.plain_text(titles.get(item["id"], ""), 200), item["needs"] or "", findings_of.plain_text(item["id"], 200), item["reason"] or "")
        for item in result["results"]])
    lines += qa_tools.files_section("results/protocol-fuzzing", [
        ("raw/target", "what the target printed, for each start"), (f"normalized/{RESULT_NAME}", "each attempt"),
        ("tool-result.json", "the findings that came back"), ("reports/protocol-summary.md", "this summary")])
    return "\n".join([*lines, ""])


def run(args: Any, beats: Any, sarif_writer: Callable[[], dict[str, Any]]) -> int:
    """The replay subcommand: one job directory like that of a campaign, with a verdict on each finding."""
    artifacts = args.artifacts_dir.resolve()
    job_folder.take(artifacts, qa_tools.say, own=(getattr(args, "heartbeat_file", None),), reads=job_folder.read_by(args))
    qa_tools.need_writable(artifacts)
    base = artifacts / "results/protocol-fuzzing"
    raw, normalized = base / "raw", base / "normalized"
    args.began = True
    for directory in (raw, normalized, base / "reports"):
        directory.mkdir(parents=True)
    common = {"schema_version": qa_tools.SCHEMA_VERSION, "tool": "protocol-fuzzing", "stage": "protocol-replay"}
    beats.writer.latest = artifacts / qa_tools.HEARTBEAT_NAME
    report: dict[str, Any] = {**common, "job_id": args.job_id, "timestamp": qa_tools.utc_now(), "status": "error", "exit_code": 1}
    tool_result: dict[str, Any] = {**common, "target": args.protocol, "findings": [], "status": "error",
                                   "summary": {name: 0 for name in ("total", "critical", "high", "medium", "low", "info")}}
    cancel = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        first = not cancel.is_set()
        cancel.set()
        if first:
            qa_tools.say_stopping()

    before = {number: signal.signal(number, _on_signal) for number in (signal.SIGTERM, signal.SIGINT)}
    transport = transport_of.Transport(args.transport, args.tls_server_name)
    client = watch.TargetClient(args.target_container, transport)
    deadline, next_beat = beats.started + qa_tools.seconds_allowed(args.timeout), 0.0
    beats.writer.interval = args.heartbeat_interval  # so that a later job knows how long a silence is normal
    results: list[dict[str, Any]] = []

    def _counts() -> dict[str, int]:
        return {f"replay_{name}": sum(item["verdict"] == name for item in results) for name in VERDICTS}

    def _stopping() -> bool:
        nonlocal next_beat
        now = time.monotonic()
        if now >= next_beat:
            next_beat = now + args.heartbeat_interval
            beats.emit("running", findings_done=len(results), **_counts(), **client.progress())
        return cancel.is_set() or now >= deadline

    final: dict[str, Any] = {}
    try:
        try:
            validate(args)
            writer = sarif_writer()
            source = SourceJob(args.from_job, args.from_state_dir)
            if source.transport != transport.name:
                raise qa_tools.QAToolError("REPLAY_SOURCE_INVALID", "The host command and the job do not name the same transport")
            todo = chosen(source.findings, args.finding)
            if not todo:
                raise qa_tools.QAToolError("REPLAY_NO_FINDINGS", f"Job {findings_of.plain_text(source.job_id, 200)} has no finding to replay")
            beats.start(f"Replaying {len(todo)} {'finding' if len(todo) == 1 else 'findings'} of job {findings_of.plain_text(source.job_id, 200)}, "
                        f"up to {args.attempts} times each{f', for at most {qa_tools.clock_text(args.timeout)}' if args.timeout else ''}. "
                        "Ctrl+C ends it early and keeps the results.", args.timeout)
            replay = Replay(client, source, args, args.target_container / handshake.RUNNER_DIR, raw, _stopping, transport)
            for finding in todo:
                results.append(replay.finding(finding))
            now_over = time.monotonic() >= deadline
            target = client.state()["container"]
            stop = "cancelled" if cancel.is_set() else "completed"
            result = {
                "schema_version": qa_tools.SCHEMA_VERSION, "job_id": args.job_id, "source_job_id": source.job_id, "protocol": source.protocol,
                "target_port": args.port, "transport": transport.name, "attempts_wanted": args.attempts, "settle_seconds": args.settle_seconds, "pace": args.pace,
                # Not reproduced on another image can mean that the bug is fixed there.
                "same_image": target["image_id"] == source.target.get("image_id"),
                "same_options": target["options_sha256"] == source.target.get("options_sha256"),
                "attempt_count": replay.attempts, "control_count": replay.controls, "verdicts": {name: sum(item["verdict"] == name for item in results) for name in VERDICTS},
                "stop_reason": stop, "budget_reached": not cancel.is_set() and now_over,
                "duration_seconds": round(time.monotonic() - beats.started, 3), "results": results,
            }
            found = [confirmed(finding, said, source.job_id) for finding, said in zip(todo, results, strict=True)
                     if said["verdict"] in ("reproduced", "flaky")]
            tool_result.update(findings=found, summary=writer["summarize"](found), status="success")
            qa_tools.write_json(normalized / RESULT_NAME, result)
            (base / "reports/protocol-summary.md").write_text(_markdown(result, todo), encoding="utf-8")
            told = ", ".join(f"{count} {name}" for name, count in result["verdicts"].items() if count)
            if replay.broken is not None:
                raise replay.broken
            qa_tools.write_json_atomic(normalized / "protocol-fuzzing.sarif", writer["tool_result_to_sarif"](tool_result))
            report.update(status="success", exit_code=0, replay={name: value for name, value in result.items() if name != "results"},
                          gaps=job_answers.protocol_replay_gaps(result), cancelled=cancel.is_set(), stop_reason=stop, message=f"protocol replay {stop} ({len(results)} findings: {told})")
            final = {"state": stop, "budget_reached": result["budget_reached"]}
        except qa_tools.QAToolError as exc:
            report.update(error_code=exc.code, message=str(exc))
        except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
            report.update(message=f"{type(exc).__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001 - a fault in this code must not cost the job its report
            traceback.print_exc()
            report.update(error_code="INTERNAL_ERROR", message=f"{type(exc).__name__}: {exc}")

        def _end_target() -> None:
            if client.asked and client.stopped != "confirmed":
                client.stop()
            problem = client.copy_evidence(raw / "target")
            report["target_container"] = client.summary()
            report["gaps"] = [*report.get("gaps", ()), *job_answers.container_gaps(report["target_container"], problem)]
            if problem:
                report["message"] += f"; raw/target/ is not complete ({problem})"

        job_answers.still(report, "the end of the target could not be read", _end_target)
        if report["status"] != "success":
            (normalized / "protocol-fuzzing.sarif").unlink(missing_ok=True)
            tool_result["status"] = "error"  # with what came back until then
            final = {"state": "error", "error_code": report.get("error_code", ""), "message": report["message"][:300]}
        beats.final(final.pop("state"), findings_done=len(results), **_counts(), **client.progress(), **final)
        report["duration_seconds"] = int(time.monotonic() - beats.started)
        qa_tools.write_json(base / "tool-result.json", tool_result)
        beats.ending.save(artifacts, job_answers.of(report), args.job_id)
    except BaseException as exc:
        beats.ending.writer = beats.writer   # It can have failed before its last state.
        beats.ending.failed(exc)
        raise
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
    qa_tools.print_result(report, base / "reports/protocol-summary.md", "")
    return int(report["exit_code"])
