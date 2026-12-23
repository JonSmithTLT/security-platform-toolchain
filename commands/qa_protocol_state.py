"""State checks of a protocol campaign: known-good requests whose answer shows that the target's state is damaged.

A campaign script names them in STATE_CHECKS. Each has messages that store something in a new target (setup) and
messages that read it again (ask). Between cases SPT asks again, and compares the answer with the one that the same
target gave before it got any case. qa_protocol_watch.py decides when to ask and what a changed answer means, and
qa_protocol_replay.py asks the same of the targets of a replay.

Two things are never taken for damage: an answer that did not come because the target ended or was not reached, and an
answer that an untouched target changes by itself.
"""

from __future__ import annotations

import errno
import json
import os
import re
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, NamedTuple

import qa_tools
from qa_protocol_record import OPEN, PROBE, SEND, open_regular
from qa_protocol_transport import CONNECTION_CLASSES, READ_SECONDS, TCP, HandshakeTimeoutError, Transport, hang_up, refused, wait_until_read

HOST = "127.0.0.1"
# What a job keeps of its checks, next to the boofuzz database: the messages, and each answer that was another one.
CHECKS_NAME, ANSWERS_NAME = "state-checks.json", "state-answers.jsonl"
MAX_CHECKS, MAX_MESSAGES, MAX_MESSAGE_BYTES, MAX_ANSWER_BYTES = 20, 50, 1 << 20, 1 << 20
MAX_FILE_BYTES = 256 << 20
MAX_KEPT_ANSWERS, KEPT_ANSWER_BYTES = 1000, 4096
NAME_RE = re.compile(r"(?=.{1,40}\Z)[a-z0-9]+(?:-[a-z0-9]+)*")
# An answer is over when nothing more came for this long, unless it is the known one.
QUIET_SECONDS = 0.5
# A wrong answer counts when it comes this often in a row. The pauses let a busy target finish.
PAUSES = (0.2, 1.0)
# Without "every", the checks may take this part of the session's time, and come at least this often.
SHARE, MOST_CASES = 0.1, 50
# A check that keeps finding damage is asked less often, so that a campaign does not only replace targets.
FREE_FINDS, MAX_DOUBLINGS = 3, 10
# A check that this many new targets in a row did not answer is given up.
MAX_BAD_STARTS = 3
# How long an untouched target is watched, at most, to see whether it changes its answer by itself.
CONTROL_SECONDS = 60.0
# Two answers of an untouched target this far apart must be the same: a clock in an answer shows here.
CLOCK_SECONDS = 1.1
# For all checks together, when the session is being stopped. qa_protocol.STOP_FORCE_SECONDS came before, and 5 are the limit.
LAST_SECONDS = 1.2
# How long the campaign's own messages may take before the first case: this part of the job's time, and never longer than
# this. The checks do without the rest of them.
NORMAL_SHARE, NORMAL_SECONDS = 0.2, 60.0
# A campaign can have endlessly many ways through its messages. So this many are tried, and this many more are counted.
MAX_NORMAL, MAX_UNTRIED = 300, 100
MAX_ANSWER_SECONDS = 30.0

# The client's ports of SPT's own connections to the target of now, since it last had an answer. One that is left open is no case.
OWN_PORTS: set[int] = set()

SAME, CHANGED, NO_ANSWER, NOT_REACHED = "same", "changed", "no_answer", "not_reached"


class Check(NamedTuple):
    name: str
    setup: tuple[bytes, ...]
    ask: tuple[bytes, ...]
    expect: bytes
    ignore: tuple[bytes, ...]
    every: int  # cases between two asks. 0: as often as SHARE allows

    def plain(self, answer: bytes) -> bytes:
        """The answer without the parts that may differ."""
        for pattern in self.ignore:
            answer = re.sub(pattern, b"", answer)
        return answer


def _messages(value: Any, what: str, least: int) -> tuple[bytes, ...]:
    if not (isinstance(value, (list, tuple)) and least <= len(value) <= MAX_MESSAGES
            and all(isinstance(item, bytes) and 0 < len(item) <= MAX_MESSAGE_BYTES for item in value)):
        raise ValueError(f"{what} must be a list of {least} to {MAX_MESSAGES} messages, each of 1 to {MAX_MESSAGE_BYTES} bytes")
    return tuple(value)


def checked(raw: Any) -> list[Check]:
    """The checks of a campaign script's STATE_CHECKS, or ValueError."""
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)) or len(raw) > MAX_CHECKS:
        raise ValueError(f"STATE_CHECKS must be a list of at most {MAX_CHECKS} checks")
    found: list[Check] = []
    for item in raw:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not NAME_RE.fullmatch(item["name"]):
            raise ValueError("each of STATE_CHECKS must be a dict with a name of at most 40 lower-case letters, digits and single dashes")
        name = f"STATE_CHECKS {item['name']!r}"
        unknown = sorted(map(str, set(item) - set(Check._fields)))
        if unknown:
            raise ValueError(f"{name} has unknown keys: {unknown}")
        ignore, expect, every = item.get("ignore", ()), item.get("expect", b""), item.get("every", 0)
        if not isinstance(ignore, (list, tuple)) or not all(isinstance(pattern, bytes) for pattern in ignore):
            raise ValueError(f"{name}: ignore must be a list of regular expressions as bytes")
        for pattern in ignore:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"{name}: ignore has a bad regular expression: {exc}") from exc
        if not isinstance(expect, bytes):
            raise ValueError(f"{name}: expect must be bytes")
        if not isinstance(every, int) or isinstance(every, bool) or every < 0:
            raise ValueError(f"{name}: every must be a number of cases, or 0")
        found.append(Check(item["name"], _messages(item.get("setup", ()), f"{name}: setup", 0), _messages(item.get("ask"), f"{name}: ask", 1),
                           expect, tuple(ignore), every))
    if len({check.name for check in found}) != len(found):
        raise ValueError("two of STATE_CHECKS have the same name")
    return found


def write_checks(path: Path, checks: list[Check], seconds: float) -> None:
    """Keep the checks, and how long an answer may take, for a replay, which does not have the script."""
    qa_tools.write_json(path, {"answer_seconds": seconds, "checks": [{"name": check.name, "every": check.every, "expect": check.expect.hex(),
                                **{part: [item.hex() for item in getattr(check, part)] for part in ("setup", "ask", "ignore")}}
                               for check in checks]})


def read_checks(path: Path) -> tuple[list[Check], float]:
    """The checks that a job kept, or ValueError or OSError. The file is not trusted."""
    with os.fdopen(open_regular(path), "rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{path.name} is too large")
    try:
        doc = json.loads(data)
        seconds = doc["answer_seconds"]
        if not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or not 0 < seconds <= MAX_ANSWER_SECONDS:
            raise ValueError(f"{path.name} has a bad answer_seconds")
        return checked([{"name": item["name"], "every": item["every"], "expect": bytes.fromhex(item["expect"]),
                         **{part: [bytes.fromhex(text) for text in item[part]] for part in ("setup", "ask", "ignore")}}
                        for item in doc["checks"]]), float(seconds)
    except (KeyError, TypeError, RecursionError) as exc:
        raise ValueError(f"{path.name} is malformed: {type(exc).__name__}") from exc


class Tape:
    """Takes what a store would record, until the segment that it belongs to exists."""

    traffic = PROBE

    def __init__(self) -> None:
        self._calls: list[tuple[str, tuple[Any, ...]]] = []
        self._conns = 0

    def before(self, *_args: Any) -> None:
        return

    def opened(self, *args: Any) -> int:
        self._conns += 1
        self._calls.append(("opened", args))
        return self._conns

    def __getattr__(self, name: str) -> Any:
        if name not in ("open_failed", "closed", "sent", "received", "io_error"):
            raise AttributeError(name)
        return lambda *args: self._calls.append((name, args))

    def play(self, store: Any) -> None:
        numbers: list[int] = []
        before, store.traffic = store.traffic, PROBE
        try:
            for name, args in self._calls:
                if name == "opened":
                    numbers.append(store.opened(*args))
                elif name == "open_failed":
                    store.open_failed(*args)
                else:
                    getattr(store, name)(numbers[args[0] - 1], *args[1:])
        finally:
            store.traffic = before
        self._calls.clear()


class _Line:
    """One connection of SPT's own to the target. What goes over it is recorded as a probe."""

    def __init__(self, port: int, seconds: float, store: Any, until: float, transport: Transport) -> None:
        self._port, self._udp = port, transport.name == "udp"
        self._store, self._seconds, self._until, self._conn = store, seconds, until, 0
        began = time.monotonic_ns()
        if store is not None:
            store.before(OPEN, 0)
        try:
            self._sock = transport.connect(HOST, port, self._left(transport.patience(seconds)), opened=OWN_PORTS.add)
        except OSError as exc:
            if store is not None:
                store.open_failed(exc, (time.monotonic_ns() - began) // 1000)
            raise
        if store is not None:
            self._conn = store.opened(CONNECTION_CLASSES[transport.name], False, (time.monotonic_ns() - began) // 1000)

    def _left(self, seconds: float) -> float:
        return max(0.01, min(seconds, self._until - time.monotonic()))

    def close(self) -> None:
        hang_up(self._sock)
        if self._store is not None:
            self._store.closed(self._conn)

    def send(self, message: bytes) -> None:
        if self._udp:
            wait_until_read(self._port, self._left(READ_SECONDS))  # else it could be lost behind the cases
        began = time.monotonic_ns()
        if self._store is not None:
            self._store.before(SEND, self._conn, message)
        try:
            self._sock.settimeout(self._left(self._seconds))
            self._sock.sendall(message)
            if self._udp and refused(self._sock, self._port, True):
                raise ConnectionRefusedError(errno.ECONNREFUSED, "the datagram was refused")
        except OSError as exc:
            if self._store is not None:
                self._store.io_error(self._conn, "send", exc, message, None, (time.monotonic_ns() - began) // 1000)
            raise
        if self._store is not None:
            self._store.sent(self._conn, message, len(message), (time.monotonic_ns() - began) // 1000)

    def read(self, check: Check, known: bytes | None) -> bytes:
        """The answer to a message. Ends at once when it is the known one, else when nothing more comes."""
        # Known to have no answer: a short wait keeps the next message apart, as a target can need that.
        answer, wait = b"", self._seconds if known != b"" else min(QUIET_SECONDS, self._seconds)
        while len(answer) < MAX_ANSWER_BYTES:
            # The known answer is here: only what has come already can make it another one.
            over = bool(known) and check.plain(answer) == known
            began = time.monotonic_ns()
            try:
                self._sock.settimeout(0.0 if over else max(0.0, min(wait, self._until - time.monotonic())))
                chunk = self._sock.recv(65536)
            except (TimeoutError, BlockingIOError):
                chunk = b""
            except OSError as exc:
                if self._store is not None:
                    self._store.io_error(self._conn, "recv", exc, None, 65536, (time.monotonic_ns() - began) // 1000)
                return answer
            if not chunk:
                return answer
            if self._store is not None:
                self._store.received(self._conn, chunk, 65536, (time.monotonic_ns() - began) // 1000)
            answer, wait = answer + chunk, min(QUIET_SECONDS, self._seconds)
        return answer


Answer = tuple[bytes, ...]


def exchange(check: Check, messages: tuple[bytes, ...], port: int, seconds: float, known: Answer | None = None,
             store: Any = None, until: float = float("inf"), transport: Transport = TCP, *, all_of_them: bool = False) -> Answer | None:
    """What a target answers to each of these messages, on one connection. None when it takes no connection.

    The parts that the check ignores are left out. A message that could not be sent has no answer.
    all_of_them: send the next message also when a known answer did not come. HandshakeTimeoutError when none could be sent.
    """
    before = store.traffic if store is not None else 0
    line, parts = None, []  # type: _Line | None, list[bytes]
    try:
        if store is not None:
            store.traffic = PROBE
        try:
            line = _Line(port, seconds, store, until, transport)
        except HandshakeTimeoutError:  # it took the connection, as a TCP server that hangs does
            if all_of_them:
                raise  # nothing was stored
            return (b"",) * len(messages)
        except OSError:
            return None
        for number, message in enumerate(messages):
            if time.monotonic() >= until:
                break
            try:
                line.send(message)
            except OSError:
                break
            parts.append(check.plain(line.read(check, known[number] if known is not None else None)))
            if not all_of_them and known is not None and known[number] and not parts[-1]:
                break  # it waits for an answer that does not come
    finally:
        if line is not None:
            line.close()
        if store is not None:
            store.traffic = before
    return (*parts, *[b""] * (len(messages) - len(parts)))


def compare(known: Answer, got: Answer | None) -> str:
    if got is None:
        return NOT_REACHED
    if got == known:
        return SAME
    # Once a connection is lost, all later answers are missing too: an answer that came and is another one says more.
    return CHANGED if any(one != other and other for one, other in zip(known, got, strict=True)) else NO_ANSWER


def differs(check: Check, port: int, seconds: float, known: Answer, *, store: Any = None, pauses: Iterable[float] = PAUSES,
            stop: Callable[[], bool] = lambda: False, until: float = float("inf"), transport: Transport = TCP) -> tuple[str, Answer | None, int]:
    """Ask until the known answer comes or was missed often enough: (what came last, the answer, how many were wrong)."""
    left = list(pauses)
    wrong = 0
    while True:
        got = exchange(check, check.ask, port, seconds, known, store, until, transport)
        said = compare(known, got)
        if said == SAME or not left or stop() or time.monotonic() >= until:
            return said, got, wrong + (said != SAME)
        wrong += 1
        pause = time.monotonic() + left.pop(0)
        while time.monotonic() < pause and not stop():
            time.sleep(0.02)


def checked_facts(value: Any) -> dict[str, Any] | None:
    """What a session says of its state checks, or ValueError. None: the campaign has none."""
    if value is None:
        return None
    checks = value.get("checks") if isinstance(value, dict) else None
    untried = value.get("messages_untried") if isinstance(value, dict) else None
    if not (isinstance(checks, dict) and isinstance(value.get("active"), bool) and isinstance(untried, int) and untried >= 0 and all(
            NAME_RE.fullmatch(name) and isinstance(facts, dict) and isinstance(facts.get("given_up"), str)
            and all(isinstance(facts.get(count), int) and facts[count] >= 0 for count in ("asked", "found", "recovered", "starts_differ", "bad_starts"))
            for name, facts in checks.items())):
        raise ValueError("the facts of the state checks are malformed")
    return value


def notes(facts: dict[str, Any] | None) -> list[str]:
    """The same for a person."""
    if facts is None:
        return []
    if not facts["active"]:
        return ["the script's state checks were not asked: they need a target in its own container (qa_protocol_target.py)"]
    said = [f"state check {name}: " + (f"given up after {item['asked']} times, because {item['given_up']}" if item["given_up"] else
                                       f"asked {item['asked']} times, found damage {item['found']} times")
            for name, item in facts["checks"].items()]
    said += [f"state check {name}: {item['starts_differ']} new targets gave another answer than the one before them. Data that a reset "
             "does not touch can be damaged" for name, item in facts["checks"].items() if item["starts_differ"]]
    said += [f"state check {name}: {item['bad_starts']} new targets gave no usable answer to it, and it was not asked of them"
             for name, item in facts["checks"].items() if item["bad_starts"]]
    if facts["messages_untried"]:
        count = facts["messages_untried"]
        said.append(f"state checks: {'at least ' if count >= MAX_UNTRIED else ''}{count} of the campaign's own messages were not tried before the first case. "
                    "If one of them changes an answer, a finding of a state check can be wrong")
    return said


class UnusableError(Exception):
    """Why a check cannot say anything of this target. answer: what it said to ask, if that is why."""

    def __init__(self, why: str, answer: Answer | None = None) -> None:
        super().__init__(why)
        self.answer = answer


class NoAnswerError(qa_tools.QAToolError):
    """A target gave no answer to a check before the first case. It may have ended."""


def baseline(check: Check, port: int, seconds: float, *, store: Any = None, setup: Answer | None = None,
             known: Answer | None = None, transport: Transport = TCP) -> tuple[Answer, Answer]:
    """Prepare a target that got no case yet: (what it answers to setup, what it answers to ask), or UnusableError.

    setup, known: what a target before it answered. They only save time.
    """
    stored: Answer = ()
    if check.setup:
        got, said = None, None  # type: Answer | None, Answer | None
        for pause in (0.0, *PAUSES):
            time.sleep(pause)
            said = None
            try:
                got = exchange(check, check.setup, port, seconds, setup, store, transport=transport, all_of_them=True)
            except HandshakeTimeoutError:
                said = (b"",)  # it is there and silent
            if got is not None:
                break
        if got is None:
            raise UnusableError("a new target takes no connection for it", said)
        stored = got
    answer = None
    for pause in (0.0, *PAUSES):  # a new target can be busy
        time.sleep(pause)
        answer = exchange(check, check.ask, port, seconds, known, store, transport=transport)
        if answer is not None and answer[-1]:
            break
    if answer is None or not answer[-1]:
        raise UnusableError("a new target gives no answer to its last message", answer)
    if check.expect not in b"".join(answer):
        raise UnusableError("the answer of a new target does not have what expect says", answer)
    return stored, answer


class Checks:
    """The checks of one session: what the target of now should answer, when to ask, and what came of it."""

    def __init__(self, checks: list[Check], port: int, seconds: float, store: Any, directory: Path,
                 transport: Transport = TCP) -> None:
        self._checks = {check.name: check for check in checks}
        self._port, self._seconds, self._store, self._dir, self._transport = port, seconds, store, directory, transport
        self._setup: dict[str, Answer] = {}
        self.known: dict[str, Answer] = {}
        # Since its last good answer: the first case, as (index, name), and how many.
        self._since: dict[str, tuple[int, str]] = {}
        self._cases = dict.fromkeys(self._checks, 0)
        self._finds = dict.fromkeys(self._checks, 0)
        # For how long an untouched target was seen to keep its answer.
        self._kept = dict.fromkeys(self._checks, 0.0)
        # Checks that the target of now did not answer when it was new, with how many targets in a row did so. They wait for the
        # next one.
        self._bad_starts: dict[str, int] = {}
        self._ready_at = 0.0  # when the target of now was prepared
        # What a new target said when a check could not be used for that.
        self._refused: dict[str, Answer | None] = {}
        self.messages_untried = 0
        self._began, self._spent, self._lines = time.monotonic(), 0.0, 0
        self.facts: dict[str, dict[str, Any]] = {name: {
            "asked": 0, "found": 0, "recovered": 0, "starts_differ": 0, "bad_starts": 0, "given_up": ""} for name in self._checks}
        write_checks(directory / CHECKS_NAME, checks, seconds)

    # ---- targets that got no case ----

    def first(self, normal: Iterable[tuple[str, Callable[[], None]]], seconds: float = NORMAL_SECONDS,
              stop: Callable[[], bool] = lambda: False) -> None:
        """Prepare the first target, and refuse a check that would raise false alarms. QAToolError then.

        normal: the campaign's own messages, unchanged: (path, what sends it). None of them may change an answer.
        seconds: how long they may take.
        """
        for name, check in self._checks.items():
            try:
                self._setup[name], self.known[name] = baseline(check, self._port, self._seconds, store=self._store, transport=self._transport)
            except UnusableError as exc:
                raise self._refusal(name, str(exc), exc.answer is None or not exc.answer[-1]) from exc
        time.sleep(CLOCK_SECONDS)
        self._all_same("a new target does not give the same answer twice. Name what differs in ignore, such as a time or a counter")
        began = time.monotonic()
        for number, (path, send) in enumerate(normal):
            if self.messages_untried >= MAX_UNTRIED:
                break
            if self.messages_untried or number >= MAX_NORMAL or time.monotonic() - began >= min(seconds, NORMAL_SECONDS) or stop():
                self.messages_untried += 1
                continue
            send()
            self._all_same(f"the campaign's own message {path} changes the answer, also when nothing in it is fuzzed. "
                           "Ask for something that the campaign's messages leave alone")
        self._began = time.monotonic()

    def _all_same(self, problem: str) -> None:
        for name, check in self._checks.items():
            said, got, _wrong = differs(check, self._port, self._seconds, self.known[name], store=self._store, transport=self._transport)
            if said != SAME:
                self.note(name, said, got, "refused")
                raise self._refusal(name, problem if said == CHANGED else f"{problem} (here no answer came)", said != CHANGED)

    @staticmethod
    def _refusal(name: str, why: str, silent: bool) -> qa_tools.QAToolError:
        return (NoAnswerError if silent else qa_tools.QAToolError)("STATE_CHECK_UNUSABLE", f"The state check {name!r} cannot be used: {why}")

    def fresh(self, store: Any = None) -> None:
        """Prepare a new target. A check that it does not answer waits for the next one."""
        began, store = time.monotonic(), store or self._store
        for name in [name for name, facts in self.facts.items() if not facts["given_up"]]:
            check, before = self._checks[name], self.known[name]
            try:
                self._setup[name], self.known[name] = baseline(check, self._port, self._seconds, store=store, setup=self._setup[name], known=before,
                                                                    transport=self._transport)
            except UnusableError as exc:
                self._refused[name] = exc.answer
                bad = self._bad_starts[name] = self._bad_starts.get(name, 0) + 1
                self.facts[name]["bad_starts"] += 1
                if bad >= MAX_BAD_STARTS or (exc.answer is not None and exc.answer[-1]):
                    self.give_up(name, str(exc))
                continue
            self._bad_starts.pop(name, None)
            self.facts[name]["starts_differ"] += self.known[name] != before
        self._since.clear()
        self._cases = dict.fromkeys(self._checks, 0)
        self._ready_at = time.monotonic()
        self._spent += time.monotonic() - began

    def give_up(self, name: str, why: str) -> None:
        self.facts[name]["given_up"] = why
        print(f"--- state check {name} is given up: {why} ---", flush=True)

    def active(self) -> list[str]:
        """The checks that can be asked of the target of now."""
        return [name for name, facts in self.facts.items() if not facts["given_up"] and name not in self._bad_starts]

    # ---- between cases ----

    def sent(self, case: tuple[int, str]) -> None:
        """A case has reached the target."""
        for name in self._checks:
            self._since.setdefault(name, case)
            self._cases[name] += 1

    def due(self, now: bool = False) -> list[str]:
        """The checks to ask before the next case. now: all that a case followed."""
        found, spare = [], self._spent <= SHARE * (time.monotonic() - self._began)
        for name in self.active():
            cases, every = self._cases[name], self._checks[name].every
            step = 1 << min(max(0, self._finds[name] - FREE_FINDS + 1), MAX_DOUBLINGS)
            if cases and (now or (cases >= every * step if every else cases >= step and (spare or cases >= MOST_CASES * step))):
                found.append(name)
        return found

    def since(self, name: str) -> tuple[int, str]:
        """The first case after the last good answer."""
        return self._since[name]

    def alive(self, stop: Callable[[], bool] = lambda: False, without: Iterable[str] = ()) -> bool:
        """Whether the target answers anything to a known-good request. without: checks that had no answer just now."""
        names = [name for name in self.active() if name not in without]
        for name in (*names, *names[:1]):
            if stop():
                return False
            got = exchange(self._checks[name], self._checks[name].ask, self._port, self._seconds, self.known[name], self._store,
                           transport=self._transport)
            if got is not None and any(got):
                return True
        return False

    def ask(self, names: list[str], stop: Callable[[], bool], *, last: bool = False) -> tuple[bool, dict[str, tuple[str, Answer | None]]]:
        """(whether any answer came, the checks whose answer stays wrong).

        last: the session is being stopped, and there is little time.
        """
        began, wrong, heard = time.monotonic(), {}, False
        until, pauses = (began + LAST_SECONDS, PAUSES[:1]) if last else (float("inf"), PAUSES)
        for name in names:
            said, got, missed = differs(self._checks[name], self._port, min(self._seconds, LAST_SECONDS) if last else self._seconds, self.known[name],
                                        store=self._store, pauses=pauses, stop=(lambda: False) if last else stop, until=until,
                                        transport=self._transport)
            if said != SAME and time.monotonic() >= until:
                break  # what came may be only a part
            heard = heard or (got is not None and any(got))
            facts = self.facts[name]
            facts["asked"] += 1
            if said == SAME:
                facts["recovered"] += missed > 0
                self._since.pop(name, None)
                self._cases[name] = 0
            elif missed > len(pauses):  # else a stop came before it was asked often enough
                wrong[name] = (said, got)
        self._spent += time.monotonic() - began
        return heard, wrong

    # ---- a wrong answer ----

    def untouched(self, name: str, said: str, got: Answer | None, age: float, stop: Callable[[], bool], store: Any) -> tuple[str, float]:
        """Compare a wrong answer with a new target, which fresh has just prepared: (result, seconds that it was watched).

        same_damage: it gives the wrong answer too. by_itself: it does so after some time. kept: it does not. not_compared: it
        cannot be asked, or no longer.
        age: how old the target with the wrong answer was.
        """
        if name not in self.active():
            refused = self._refused.get(name)
            same = refused is not None and (not refused[-1] if said == NO_ANSWER else refused == got)
            return ("same_damage" if same else "not_compared"), 0.0
        if self.known[name] == got:
            return "same_damage", 0.0
        need = min(age, CONTROL_SECONDS)
        if self._kept[name] < need:
            while time.monotonic() - self._ready_at < need:  # one wait is enough for all checks
                if stop():
                    return "kept", round(self._kept[name], 1)
                time.sleep(0.02)
            now, _got, wrong = differs(self._checks[name], self._port, self._seconds, self.known[name], store=store, stop=stop,
                                       transport=self._transport)
            if now == NOT_REACHED or 0 < wrong <= len(PAUSES) and now != SAME:
                return "not_compared", 0.0  # it ended, or a stop came before it was asked often enough
            if now != SAME:
                return "by_itself", round(need, 1)
            self._kept[name] = need
        return "kept", round(self._kept[name], 1)

    def found(self, name: str) -> None:
        self.facts[name]["found"] += 1
        self._finds[name] += 1

    def note(self, name: str, said: str, got: Answer | None, result: str, known: Answer | None = None, **more: Any) -> None:
        """Keep both answers, for a person. They can hold target data, so they are in no report."""
        self._lines += 1
        if self._lines > MAX_KEPT_ANSWERS:
            return
        known = known if known is not None else self.known[name]
        with (self._dir / ANSWERS_NAME).open("a", encoding="ascii") as lines:
            lines.write(json.dumps({"at": qa_tools.utc_now(), "check": name, "said": said, "result": result, **more,
                                    "expected": [part[:KEPT_ANSWER_BYTES].hex() for part in known],
                                    "got": [part[:KEPT_ANSWER_BYTES].hex() for part in got or ()]}) + "\n")
