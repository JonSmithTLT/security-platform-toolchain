"""Host command: runs the target of a qa-protocol campaign in its own container, and replaces it when it ends.

    JOB_ID=... qa_protocol_target.py run [options] -- docker run ... IMAGE ...
    JOB_ID=... qa_protocol_target.py run ... -- docker compose -f FILE up -d SERVICE
    JOB_ID=... qa_protocol_target.py replay --from-job DIR [options] -- docker run ...
    qa_protocol_target.py cleanup [--job JOB_ID]

After "--" comes the line that starts the target today. Three containers run for a job: the holder, which only owns a
network that has nothing but a loopback interface, and the target and the fuzzer, which both join it. This command
calls the Docker CLI and is the only one that does: the fuzzer asks it for a new target through files
(qa_protocol_handshake.py), and SPT mounts the engine's socket into no container.

A target starts only when the fuzzer asks. Before a container is removed, its exit state and the end of its output are
kept. Every container has a name of SPT's own, and labels that name its job and the lock of the command that made it.
Only containers with both are ever removed, each with its anonymous volumes. Images, named volumes and bind mounts are
never touched.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import itertools
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import command_help  # noqa: E402
import job_answers  # noqa: E402
import job_folder  # noqa: E402
import qa_protocol  # noqa: E402
import qa_protocol_findings  # noqa: E402
import qa_protocol_handshake as handshake  # noqa: E402
import qa_protocol_memory  # noqa: E402
import qa_protocol_replay  # noqa: E402
import qa_protocol_signals  # noqa: E402
import qa_protocol_target_line as target_line  # noqa: E402
import qa_protocol_transport  # noqa: E402
import qa_protocol_watch  # noqa: E402
import qa_tools  # noqa: E402
import spt_settings  # noqa: E402

LABEL = "spt.qa-target"
FUZZER_IMAGE = "registry.internal/security-platform/spt-qa-protocol:latest"
ROLES = ("fuzzer", "target", "holder")  # in the order in which they are removed
FUZZER_OUTPUT, FUZZER_RESULT = "fuzzer-output.txt", "fuzzer-result.txt"
# Limits of the calls to the engine. The fuzzer waits 300 seconds for a whole reset, and ends the session after that.
QUICK_SECONDS, REMOVE_SECONDS, START_SECONDS = 30, 60, 60
AWAY_SECONDS = 60
LOG_BYTES, LOG_LINES, MAX_LOGS = 256 << 10, 5000, 200
STUCK_MARGIN_SECONDS = 15 * 60
CANCEL_MARGIN_SECONDS = 45
POLL_SECONDS = 0.02
# A line of the fuzzer's table, or its header. A dashboard shows the same numbers.
TABLE_LINE = re.compile(r"  (Time {3}|[0-9]+:[0-9]{2}(:[0-9]{2})? )")
# The options about the target that a replay has too, with their defaults.
TARGET_DEFAULTS: dict[str, Any] = {
    "target_ready_seconds": 60, "target_stop_seconds": 10, "target_memory_mb": qa_protocol_memory.DEFAULT_MB, "target_log_file": None,
    "target_log_text": [], "target_signal_off": [], "allow_untested_engine": False,
}
# Where the engine and containerd listen, next to the address that the CLI uses.
ENGINE_SOCKETS = ("/var/run/docker.sock", "/run/containerd/containerd.sock", "/run/docker/containerd/containerd.sock",
                  "/run/podman/podman.sock")
# It leads to the files of every process of the host, so to the sockets too.
PROC = "/proc"
# With one of these a target can change the network or the host, which outlive it.
FAR_REACHING = {"ALL", "NET_ADMIN", "SYS_ADMIN"}


class EngineError(qa_tools.QAToolError):
    pass


def say(text: str, stream: Any = None) -> None:
    """Print to stderr, or to this stream. Who started this command may have stopped reading: that changes nothing."""
    if qa_tools.dashboard is not None and stream is None:
        qa_tools.dashboard.tell(text)
        return
    stream = stream or qa_tools.screen or sys.stderr
    if stream is None:  # started without stderr
        return
    try:
        print(text + "\n", end="", file=stream, flush=True)  # in one piece: others write there too
    except (OSError, ValueError):
        os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())  # else Python tries again when it exits, and fails


def docker(*args: str, limit: float = QUICK_SECONDS, ok: bool = True) -> str:
    """Run the Docker CLI and return its output. EngineError names the subcommand, never an option: it can be a secret."""
    what = "docker " + " ".join(word for word in args[:2] if re.fullmatch(r"[a-z]+", word))
    try:
        # In a session of its own, so that Ctrl-C reaches this command only.
        done = subprocess.run(["docker", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=limit,
                              start_new_session=True, check=False)
    except FileNotFoundError as exc:
        raise EngineError("DOCKER_MISSING", "The docker command is not on the PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise EngineError("DOCKER_TIMEOUT", f"{what} did not end within {limit:g} s") from exc
    if done.returncode and ok:
        said = qa_protocol_findings.plain_text(done.stderr.decode("utf-8", "replace"), 600)
        raise EngineError("DOCKER_FAILED", f"{what} failed (exit {done.returncode}): {said}")
    return done.stdout.decode("utf-8", "replace").strip()


def wait_for_engine() -> None:
    """EngineError unless the engine answers within a minute. Containers can outlive a restart of the engine."""
    deadline = time.monotonic() + AWAY_SECONDS
    while True:
        try:
            docker("version")
            return
        except EngineError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)


def exists(container: str) -> bool:
    """Whether the engine has this container. EngineError when it does not answer: that does not mean gone."""
    return container in docker("ps", "-aq", "--no-trunc").split()


def facts_of(container: str) -> dict[str, Any] | None:
    """The facts of a container, None when the engine says that it is gone."""
    found = json.loads(docker("container", "inspect", container, ok=False) or "[]")
    if not found and exists(container):
        raise EngineError("DOCKER_FAILED", f"The engine gave no facts of the container {container[:12]}")
    return found[0] if found else None


def check_engine(allow_untested: bool) -> dict[str, Any]:
    """What the job says of the engine. Refuses one that was not tested, and always one on another host."""
    address = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}", ok=False)
    server = json.loads(docker("version", "--format", "{{json .Server}}")) or {}
    info = json.loads(docker("info", "--format", "{{json .}}"))
    engine = next((part for part in server.get("Components") or [] if part.get("Name") == "Engine"), None)
    if engine is not None and not address.startswith("unix://"):
        raise EngineError("ENGINE_NOT_LOCAL", "The Docker engine must be on this host, at a Unix socket: the job's "
                          "directories are mounted into its containers")
    options = " ".join(info.get("SecurityOptions") or [])
    enforcing = Path("/sys/fs/selinux/enforce")
    untested = [name for name, found in (
        ("not Docker Engine (Podman?)", engine is None), ("rootless mode", "name=rootless" in options),
        ("SELinux", "name=selinux" in options or (enforcing.is_file() and enforcing.read_text().strip() == "1")),
    ) if found]
    if untested and not allow_untested:
        raise EngineError("ENGINE_NOT_TESTED", f"SPT was not tested with this engine: {', '.join(untested)}. "
                          "--allow-untested-engine goes on anyway, and the job says so")
    return {"version": str(server.get("Version", "")), "kernel": str(info.get("KernelVersion", "")),
            "cgroup": str(info.get("CgroupVersion", "")), "untested": untested, "address": address}


def core_dumps() -> dict[str, str]:
    """Where the host puts a core dump. A file inside the container goes with it at the next reset."""
    try:
        pattern = Path("/proc/sys/kernel/core_pattern").read_text(encoding="utf-8").strip()
    except OSError:
        return {"core_pattern": "", "goes_to": "unknown"}
    return {"core_pattern": pattern, "goes_to": "host_program" if pattern.startswith("|") else "container_file"}


def _overlap(place: str, others: tuple[str, ...]) -> bool:
    """Whether place is one of the others, or is in one, or has one in it."""
    return any(os.path.commonpath([place, other]) in (place, other) for other in map(os.path.realpath, others))


def check_mounts(facts: dict[str, Any], sockets: tuple[str, ...], own: tuple[str, ...] = ()) -> list[str]:
    """What is wrong with the mounts of a created container. own: what it must not write to.

    This finds mistakes. It is no boundary for a program that wants to get out: capabilities, devices and other sockets
    of the host can be ways too.
    """
    wrong = []
    for mount in facts["Mounts"]:
        source = mount.get("Source", "") if mount["Type"] == "bind" else ""
        if mount["Type"] == "volume":
            volume = json.loads(docker("volume", "inspect", mount["Name"]))[0]
            source = (volume.get("Options") or {}).get("device", "")
        if not source.startswith("/"):
            continue
        here = f"the mount at {mount['Destination']}"
        try:
            place = os.path.realpath(source, strict=True)
        except FileNotFoundError:
            place = os.path.realpath(source)
        except OSError as exc:  # the engine follows it as root
            wrong.append(f"{here} leads where this user cannot look ({exc.strerror})")
            continue
        if _overlap(place, (*sockets, PROC)):
            wrong.append(f"{here} reaches the engine's socket or the host's {PROC}")
        elif mount["RW"] and _overlap(place, own):
            wrong.append(f"{here} lets it write to the directories of this job: mount it read-only, or put the job elsewhere")
    return wrong


def check_target(facts: dict[str, Any], holder: str, image_id: str, labels: dict[str, str], sockets: tuple[str, ...],
                 own: tuple[str, ...] = ()) -> list[str]:
    """What is wrong with a created target. The created container counts, whatever its options looked like."""
    host, config = facts["HostConfig"], facts["Config"]
    health = (config.get("Healthcheck") or {}).get("Test") or ["NONE"]
    return check_mounts(facts, sockets, own) + [f"its {name} is not what SPT asked for" for name, right in (
        ("network", host["NetworkMode"] == f"container:{holder}"), ("PID namespace", not host["PidMode"]),
        ("user namespace", not host["UsernsMode"]), ("IPC namespace", not host["IpcMode"].startswith(("host", "container"))),
        ("restart policy", host["RestartPolicy"]["Name"] in ("", "no")), ("automatic removal", not host["AutoRemove"]),
        ("init process", host["Init"] is True), ("privileged mode", not host["Privileged"]),
        ("list of volumes from other containers", not host["VolumesFrom"]), ("image", facts["Image"] == image_id),
        ("health check", health == ["NONE"]), ("set of labels", labels.items() <= (config.get("Labels") or {}).items()),
    ) if not right]


def _signal_number(name: str) -> int:
    known = signal.Signals.__members__.get("SIG" + name.upper().removeprefix("SIG"))
    return int(name) if name.isdigit() else int(known or signal.SIGTERM)


def anonymous_volumes(facts: dict[str, Any]) -> list[str]:
    """The volumes that the engine made up for this container. One that its line names is the user's, whatever its name."""
    host = facts["HostConfig"]
    named = {bind.split(":")[0] for bind in host["Binds"] or []} | {mount.get("Source") for mount in host.get("Mounts") or []}
    return sorted(mount["Name"] for mount in facts["Mounts"] if mount["Type"] == "volume" and mount["Name"] not in named)


def kept_data(facts: dict[str, Any]) -> list[str]:
    """What this target can hand on to the next one, by its place in the container. Nothing: each start is clean."""
    anonymous, host = anonymous_volumes(facts), facts["HostConfig"]
    capabilities = {name.upper().removeprefix("CAP_") for name in host.get("CapAdd") or []}
    return sorted([
        *(f"{mount['Type']} at {mount['Destination']}" for mount in facts["Mounts"]
          if mount["Type"] != "tmpfs" and mount["RW"] and mount.get("Name") not in anonymous),
        *(f"device {device['PathInContainer']}" for device in host.get("Devices") or []),
        *(f"devices {rule}" for rule in host.get("DeviceCgroupRules") or []),
        *(f"capability {name}" for name in capabilities & FAR_REACHING),
        # With --security-opt systempaths=unconfined it can write there: settings of the network, which the holder keeps.
        *([] if host.get("ReadonlyPaths") else ["/proc/sys"]),
    ])


def output_end(container: str, path: Path, *, errors: bool = True) -> str:
    """Write the end of a container's output to path, with what it wrote to stderr or without. Returns why there is none."""
    kept = b""
    with subprocess.Popen(["docker", "logs", "--tail", str(LOG_LINES), container], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT if errors else subprocess.DEVNULL,
                          start_new_session=True) as proc:
        timer = threading.Timer(QUICK_SECONDS, proc.kill)
        timer.start()
        try:
            assert proc.stdout is not None
            while chunk := proc.stdout.read(1 << 16):
                kept = (kept + chunk)[-LOG_BYTES:]  # one line can be endless
        finally:
            timer.cancel()
    if proc.returncode and not kept:
        return "the engine cannot read this output"
    try:
        path.touch(mode=0o600)
        path.write_bytes(kept)
    except OSError as exc:
        return f"not kept ({exc.strerror})"
    return "" if not proc.returncode else qa_protocol_findings.plain_text(kept.decode("utf-8", "replace"), 200)


def remove(container: str, volumes: list[str]) -> None:
    """Remove a container and these volumes, which the engine made for it, and make sure of it. EngineError otherwise."""
    deadline = time.monotonic() + REMOVE_SECONDS
    while True:
        docker("rm", "-f", "-v", container, limit=REMOVE_SECONDS, ok=False)
        if not exists(container):
            break
        if time.monotonic() >= deadline:
            raise EngineError("TARGET_RESET_FAILED", f"The engine does not remove the container {container[:12]}")
        time.sleep(0.2)  # another command removes it already
    left = sorted(set(volumes) & set(docker("volume", "ls", "-q").split())) if volumes else []
    if left:  # something else removed the container without them
        docker("volume", "rm", *left)


def stop_fuzzer(container: str, seconds: int) -> None:
    """End a session whose host command is gone or failed: what it found is only in the report that it still has to write."""
    docker("stop", "-t", str(seconds), container, limit=seconds + QUICK_SECONDS, ok=False)


def own_containers(lock: str = "", token: str = "[0-9a-f]{8}") -> list[tuple[str, dict[str, Any]]]:
    """(role, facts) of the containers that SPT made, in the order in which they are removed.

    The label is not enough: a copy that somebody made of a target with docker commit has it too. The name tells.
    """
    found = []
    for container in docker("ps", "-aq", "--no-trunc", "--filter", f"label={LABEL}.lock" + (f"={lock}" if lock else "")).split():
        facts = facts_of(container)
        name = re.fullmatch(f"/spt-qa-{token}-({'|'.join(ROLES)})", facts["Name"]) if facts is not None else None
        if facts is not None and name is not None:
            found.append((name[1], facts))
    return sorted(found, key=lambda item: ROLES.index(item[0]))


def cleanup(job: str = "") -> list[str]:
    """Remove the containers of commands that are gone. Returns a line for each one that is left alone.

    With the ID of a job, also its containers whose private directory no longer exists.
    """
    left: list[str] = []
    found = True
    while found:
        found, left = False, []
        for role, facts in own_containers():
            labels = facts["Config"]["Labels"]
            lock, owner = Path(labels[f"{LABEL}.lock"]), labels.get(f"{LABEL}.job", "")
            name = f"{facts['Name'].lstrip('/')} of job {owner}"
            try:
                held = handshake.lock_is_held(lock)
            except FileNotFoundError:
                if not job or owner != job:
                    left.append(f"{name}: its private directory {lock.parent.parent} is gone; cleanup --job {owner} removes it")
                    continue
                held = False
            except (ValueError, OSError) as exc:
                left.append(f"{name}: cannot tell whether its command still runs ({exc})")
                continue
            if held:
                continue
            try:
                if role == "fuzzer" and facts["State"]["Running"]:
                    stop_fuzzer(facts["Id"], CANCEL_MARGIN_SECONDS)
                if lock.is_file():
                    output_end(facts["Id"], lock.parent / f"log-left-{role}.txt")
                    _add_line(lock.parent / handshake.STARTS_NAME, event="removed_after_a_kill", role=role,
                              was_running=facts["State"]["Running"], exit_code=facts["State"]["ExitCode"], oom=facts["State"]["OOMKilled"])
                remove(facts["Id"], anonymous_volumes(facts))
            except (ValueError, OSError) as exc:
                left.append(f"{name}: {exc}")
                continue
            say(f"qa-protocol: removed {name}, which a killed command left. What it knew is in {lock.parent.parent}")
            found = True
        # An engine call of a killed command can still finish: look again until nothing is found.
        time.sleep(0.5 if found else 0)
    return left


def _add_line(path: Path, **fields: Any) -> None:
    with path.open("a", encoding="utf-8") as lines:
        lines.write(json.dumps({"at": qa_tools.utc_now(), **fields}) + "\n")


class Runner:
    """One job: its private directory, its three containers, and the answers to the fuzzer's requests."""

    line: target_line.Line

    def __init__(self, args: argparse.Namespace, fuzzer: argparse.Namespace, fuzzer_words: list[str]) -> None:
        self.args, self.fuzzer, self.words = args, fuzzer, fuzzer_words
        self.began, self.began_at = time.monotonic(), qa_tools.utc_now()
        # What a replay reads: the job and the state directory of its campaign.
        self.sources: dict[str, Path | None] = {"--from-job": args.from_job, "--from-state-dir": args.from_state_dir} if (
            fuzzer.command == "replay") else {}
        self.artifacts = args.artifacts_dir.resolve()
        # Before the campaign's script can make a symlink there.
        self.beats = args.heartbeat_file and args.heartbeat_file.parent.resolve() / args.heartbeat_file.name
        # Where the fuzzer can write, as the paths are now: later it can have put a link there.
        self.shared = tuple(path.resolve() for path in (args.artifacts_dir, args.state_dir) if path is not None)
        self.private = self.artifacts.with_name(self.artifacts.name + ".target")
        self.dir = self.private / handshake.RUNNER_DIR
        self.token = secrets.token_hex(4)
        self.lock: int | None = None
        self.ids: dict[str, str] = {}
        self.waits: dict[str, subprocess.Popen[bytes]] = {}
        self.volumes: list[str] = []
        self.logs = 0
        self.plan = qa_protocol_signals.Plan(args.target_log_text, args.target_log_file, args.target_signal_off)
        self.signals: qa_protocol_signals.Signals | None = None
        self.memory: qa_protocol_memory.Sampler | None = None
        self.memory_number = 0  # of the last reading, over all targets
        self.marked_bytes = self.word_bytes = 0
        self.stop_at = ""
        self.end_due = False  # the start of now has no end line yet
        self.kill_at = float("inf")
        self.why_killed = ""
        self.killed = self.cancelled = False
        self.follower: subprocess.Popen[bytes] | None = None
        self.follower_broke = False
        self.reader: threading.Thread | None = None  # of the follower, when there is a dashboard or a drawn result
        self.draws, self.summary = qa_tools.drawn(), ""  # the summary, when a drawn result takes its place
        self.progress = qa_tools.campaign_progress(fuzzer.heartbeat_interval) if fuzzer.command == "run" else qa_tools.Progress()
        self.news_lock, self.news_at, self.news = threading.Lock(), 0.0, {}
        self.state: dict[str, Any] = {"version": handshake.VERSION, "state": "waiting", "answered": 0, "start": 0, "end": None,
                                      "error_code": "", "error": ""}
        self.facts: dict[str, Any] = {}
        self.sockets = ENGINE_SOCKETS

    # ---- files ----

    def take_directory(self) -> None:
        """Claim the job directory. Until this is done, nothing may be written there: it can belong to another job."""
        given = self.args.artifacts_dir
        refused = qa_tools.QAToolError("ARTIFACTS_NOT_EMPTY", f"--artifacts-dir must be a directory, or not exist yet: {given}")
        missing = not self.artifacts.exists()
        # A symlink that leads nowhere is not a missing directory: SPT would make one wherever it points.
        if given.is_symlink() if missing else not self.artifacts.is_dir():
            raise refused
        if not self.artifacts.parent.is_dir():
            raise qa_tools.QAToolError("ARTIFACTS_PARENT_MISSING", f"The directory that holds --artifacts-dir does not exist: {given}")
        self._put_dead_away()
        try:
            # The engine must get through to the folders in it, also as a user without rights on a network drive.
            self.private.mkdir(mode=0o700)
            self.private.chmod(0o711)  # mkdir() would take the umask off
        except FileExistsError:
            raise qa_tools.QAToolError("PRIVATE_DIR_EXISTS", f"{self.private} is there already: another command uses it, or one "
                                       "was killed and left what it knew of its target there. Look at it, then delete it") from None
        if missing:  # only now: whoever has the private directory has the job
            try:
                self.artifacts.mkdir(mode=0o700)
            except OSError as exc:
                self.private.rmdir()
                if isinstance(exc, FileExistsError):
                    raise refused from None
                raise
            return
        try:
            # The fuzzer keeps others out itself, so this lock ends here.
            job_folder.take(self.artifacts, say, reads=self.sources.values(), hold=False)
        except (ValueError, OSError) as exc:
            self.private.rmdir()
            raise qa_tools.QAToolError("ARTIFACTS_NOT_EMPTY", str(exc)) from None

    def _put_dead_away(self) -> None:
        """Give the private directory of a command that was killed another name. It can hold passwords of the target, so it
        does not go to the results."""
        try:
            if handshake.lock_is_held(self.private / handshake.RUNNER_DIR / handshake.LOCK_NAME):
                return
        except (ValueError, OSError):
            return  # Nobody knows, so making the directory fails and says so.
        if left := [line for line in cleanup() if str(self.private) in line]:
            raise qa_tools.QAToolError("PRIVATE_DIR_EXISTS", f"An earlier command was killed, and its containers cannot be removed: {'; '.join(left)}")
        number = 1
        while (place := self.private.with_name(f"{self.private.name}-{number}")).exists():
            number += 1
        self.private.rename(place)
        say(f"qa-protocol: an earlier command was killed. What it knew of its target is in {place}. Delete it when you have looked at it.")

    def prepare(self, line_words: list[str]) -> None:
        """Everything that can be refused before the first container starts."""
        self.line_words = line_words
        if self.fuzzer.target_container is not None:
            raise qa_tools.QAToolError("TARGET_OPTION_CONFLICT", "--target-container is for SPT's own use")
        self.fuzzer.target_container = Path("/target")
        self.fuzzer.state_dir, self.fuzzer.heartbeat_file = self.args.state_dir, self.args.heartbeat_file
        if self.fuzzer.command == "replay":
            qa_protocol_replay.validate(self.fuzzer)
        else:
            qa_protocol._validate_run_args(self.fuzzer)
        self.line = target_line.read(line_words, docker)
        for name in (handshake.RUNNER_DIR, handshake.FUZZER_DIR):
            (self.private / name).mkdir(mode=0o700)  # also where the folder above gives new files other rights
        if self.args.target_memory_mb:
            (self.dir / handshake.MEMORY_NAME).touch()
        try:
            self.lock = handshake.take_lock(self.dir / handshake.LOCK_NAME)  # until this process ends
        except OSError as exc:
            raise qa_tools.QAToolError("LOCK_UNAVAILABLE", f"The file system of {self.private} has no locks ({exc.strerror}), so the "
                                       "fuzzer could not tell whether this command still runs") from exc
        engine = check_engine(self.args.allow_untested_engine)
        self.sockets = (*ENGINE_SOCKETS, engine.pop("address").removeprefix("unix://") or ENGINE_SOCKETS[0])
        for note in cleanup():
            say(f"qa-protocol: left alone: {note}")
        self.image_id = self.line.prepare(self.private, f"spt-qa-{self.token}")
        settings = {"reset_seconds": self.args.target_reset_seconds, "ready_seconds": self.args.target_ready_seconds,
                    "stop_seconds": self.args.target_stop_seconds, "silence_seconds": self.args.target_silence_seconds,
                    "memory_mb": self.args.target_memory_mb}
        self.facts = {
            "image": self.line.image, "image_id": self.image_id, "options_sha256": "", "start_state": "unknown", "kept_data": [],
            "started_with": self.line.kind, "dropped_options": self.line.dropped, "services_not_started": self.line.not_started,
            "starts": 0, "ends": {}, "resets": {}, "reset_seconds_total": 0.0, "reset_seconds_max": 0.0, "logs_not_kept": 0,
            "engine": engine, "core_dumps": core_dumps(), "settings": settings, "signals_sha256": self.plan.sha256,
            "signals": {"off": sorted(self.args.target_signal_off), "file": self.plan.log and self.plan.log_file is not None,
                        "log_lines": 0, "sources": {}, "threads": None},
            **({"memory": {"starts_read": 0, "starts_unread": 0, "unread": "", "most_used_mb": 0, "most_reserved_mb": 0}}
               if self.args.target_memory_mb else {}),
        }

    def put(self, **changes: Any) -> None:
        self.state.update(changes)
        qa_tools.write_json_atomic(self.dir / handshake.STATE_NAME, {**self.state, "container": self.facts})

    def fail(self, code: str, message: str) -> None:
        """No more targets: the fuzzer ends its session when it reads this."""
        self.put(state="failed", error_code=code, error=message)

    # ---- containers ----

    def labels(self, role: str) -> dict[str, str]:
        return {f"{LABEL}.job": self.fuzzer.job_id, f"{LABEL}.role": role, f"{LABEL}.lock": str(self.dir / handshake.LOCK_NAME)}

    def _own(self, role: str) -> list[str]:
        """The options of SPT's own two containers."""
        return ["--name", f"spt-qa-{self.token}-{role}", *(word for name, value in self.labels(role).items()
                                                           for word in ("--label", f"{name}={value}")),
                "--pull", "never", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--log-driver", "json-file"]

    def _run(self, role: str, container: str) -> None:
        self.ids[role] = container
        docker("start", container, limit=START_SECONDS)
        self._watch(role)

    def _watch(self, role: str) -> None:
        self.waits[role] = subprocess.Popen(["docker", "wait", self.ids[role]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL, start_new_session=True)

    def _follow(self, *options: str) -> None:
        """What the fuzzer says while it works goes to stderr here too. Its result comes last, in finish()."""
        self.follower = subprocess.Popen(["docker", "logs", "--follow", *options, self.ids["fuzzer"]], stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, start_new_session=True,
                                         stderr=subprocess.PIPE if self.progress.live or self.draws else None)
        if self.progress.live or self.draws:
            self.reader = threading.Thread(target=self._read_follower, args=(self.follower,), daemon=True)
            self.reader.start()

    def _read_follower(self, follower: subprocess.Popen[bytes]) -> None:
        """The same for a terminal with a dashboard, which has the numbers from heartbeat.json, or with a drawn result."""
        assert follower.stderr is not None
        with follower.stderr:
            for data in follower.stderr:
                text = qa_tools.shown_text(data.decode("utf-8", "replace").rstrip("\r\n"))
                # The last heartbeat comes before the summary. So the dashboard is gone when that is printed.
                if self.progress.live:
                    self._show_news()
                if self.draws and (self.summary or text.startswith("# Protocol ")):
                    self.summary += text + "\n"
                    continue
                if self.draws and text.startswith("[INFO] Artifact manifest"):
                    continue
                shown = self.progress.live and TABLE_LINE.match(text) or (qa_tools.dashboard is not None and text in ("", qa_tools.STOPPING.strip()))
                if not shown:
                    say(text)

    def _show_news(self) -> None:
        """Give the last heartbeat of the fuzzer to the dashboard, once."""
        with self.news_lock:
            try:
                beat = job_answers.fields_of(handshake._load(self.artifacts / qa_tools.HEARTBEAT_NAME, qa_protocol_replay.MAX_JSON_BYTES))
            except (OSError, ValueError):
                return
            if beat != self.news:
                self.news = beat
                self.progress.show(beat)

    def start_holder(self) -> None:
        """The network outlives each target, so what a target leaves in it must not stop the next one."""
        self._run("holder", docker(
            "create", *self._own("holder"), "--init", "--network", "none",
            # Without old connections in TIME_WAIT, a server that does not set SO_REUSEADDR can bind its port again.
            "--sysctl", "net.ipv4.tcp_max_tw_buckets=0",
            # A connect to the closed port must never pick that port for its own end: it would connect to itself.
            "--sysctl", f"net.ipv4.ip_local_reserved_ports={self.fuzzer.port}",
            *self.line.holder_options, "--entrypoint", "sleep", self.args.fuzzer_image, "infinity", limit=START_SECONDS))

    def create_target(self) -> None:
        """Create the next target, and refuse it unless it is what SPT asked for. It has not run yet."""
        labels = self.labels("target")
        self.ids["target"] = container = self.line.create(self.image_id, self.ids["holder"], labels, START_SECONDS)
        facts = json.loads(docker("container", "inspect", container))[0]
        own = (self.artifacts, self.private, *(path for path in (self.args.state_dir, *self.sources.values()) if path is not None))
        wrong = check_target(facts, self.ids["holder"], self.image_id, labels, self.sockets, tuple(map(str, own)))
        if wrong:
            raise qa_tools.QAToolError("TARGET_REFUSED", "The target container was not started: " + "; ".join(wrong))
        self.volumes = anonymous_volumes(facts)
        self.stop_signal = _signal_number(facts["Config"].get("StopSignal") or "TERM")
        kept = kept_data(facts)
        same = json.dumps([self.line.identity(), sorted(facts["Config"]["Env"] or [])], sort_keys=True)
        self.facts.update(options_sha256=hashlib.sha256(same.encode()).hexdigest(), kept_data=kept,
                          start_state="unknown" if kept else "clean")

    def start_fuzzer(self) -> None:
        mounts = [(self.artifacts, "/artifacts", "rw"), (self.dir, "/target/runner", "ro"),
                  (self.private / handshake.FUZZER_DIR, "/target/fuzzer", "rw")]
        words = [self.fuzzer.command, "--target-container", "/target", *self.words]
        for (option, source), place in zip(self.sources.items(), ("/replay/job", "/replay/state")):
            if source is not None:
                mounts.append((source, place, "ro"))
                words += [option, place]
        if self.args.workspace is not None:
            mounts.append((self.args.workspace, "/workspace", "ro"))
        if self.args.state_dir is not None:
            mounts.append((self.args.state_dir, "/state", "rw"))
            words += ["--state-dir", "/state"]
        beats = self.args.heartbeat_file.resolve() if self.args.heartbeat_file is not None else None
        if beats is not None and beats.is_relative_to(self.artifacts):  # the fuzzer makes it, once its directory was seen to be empty
            words += ["--heartbeat-file", f"/artifacts/{beats.relative_to(self.artifacts)}"]
        elif beats is not None:
            beats.touch(mode=0o600)
            mounts.append((beats, "/heartbeat.jsonl", "rw"))
            words += ["--heartbeat-file", "/heartbeat.jsonl"]
        container = docker(
            "create", *self._own("fuzzer"), "--init", "--network", f"container:{self.ids['holder']}", "--user", f"{os.getuid()}:{os.getgid()}",
            "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m", "-e", f"JOB_ID={self.fuzzer.job_id}",
            # The engine reads this as CSV, and a path can have a comma.
            *(word for source, place, mode in mounts for word in ("--mount", ",".join(
                ['"' + f"source={source.resolve()}".replace('"', '""') + '"', "type=bind", f"target={place}", *(["readonly"] if mode == "ro" else [])]))),
            self.args.fuzzer_image, *words, limit=START_SECONDS)
        self.ids["fuzzer"] = container
        wrong = check_mounts(json.loads(docker("container", "inspect", container))[0], self.sockets)
        if wrong:
            raise qa_tools.QAToolError("FUZZER_REFUSED", "The fuzzer was not started: " + "; ".join(wrong))
        self.kill_at = time.monotonic() + qa_tools.seconds_allowed(self.fuzzer.timeout) + self.args.target_ready_seconds + STUCK_MARGIN_SECONDS
        self.why_killed = "The fuzzer did not end long after its time budget, so it was killed"
        self._run("fuzzer", container)
        self.progress.about(f"{self.line.image}, port {self.fuzzer.port}", "boofuzz", protocol=True)
        self.progress.planned = self.fuzzer.timeout
        self._follow()
        if self.cancelled:
            self._pass_stop()

    # ---- one target after the other ----

    def _look(self) -> dict[str, Any]:
        """The engine's word on the state of the target."""
        found = facts_of(self.ids["target"])
        return found["State"] if found is not None else {
            "Running": False, "ExitCode": 137, "OOMKilled": False, "FinishedAt": "", "Error": "the container was removed by something else"}

    def _ended(self, state: dict[str, Any], by_itself: bool) -> None:
        # When it still runs, its removal follows, which is a SIGKILL.
        facts = {"exit_code": 137 if state["Running"] else state["ExitCode"], "oom": state["OOMKilled"],
                 "ended_at": "" if state["Running"] else state["FinishedAt"]}
        if state["Error"]:
            facts["note"] = qa_protocol_findings.plain_text(state["Error"], 300)
        if by_itself:
            rule = qa_protocol_findings.end_rule(facts["exit_code"], facts["oom"])
            self.facts["ends"][rule] = self.facts["ends"].get(rule, 0) + 1
        self.put(state="failed" if self.state["state"] == "failed" else "exited",
                 end={"start": self.state["start"], "by_itself": by_itself, **facts})

    def end_target(self, why: str) -> None:
        """Keep what is known of the target, then remove it. When the session ends, let it stop in order first."""
        if "target" not in self.ids:
            return
        if self.end_due and (self.state["end"] or {}).get("start") != self.state["start"]:
            before = after = self._look()
            if before["Running"] and why == "session_ended":
                if self.signals is not None:
                    self.signals.look()
                seconds, self.stop_at = self.args.target_stop_seconds, qa_protocol_signals.now()
                with contextlib.suppress(EngineError):  # it is killed below, and what it said so far is kept
                    docker("stop", "-t", str(seconds), self.ids["target"], limit=seconds + QUICK_SECONDS)
                after = self._look()
            # After a stop these are normal; anything else is a crash on the way out. The engine's mark for "out of memory"
            # stays when only a child was killed, so it counts when it is new.
            code, new_oom = after["ExitCode"], after["OOMKilled"] and not before["OOMKilled"]
            self._ended(after, by_itself=not before["Running"] or (
                not after["Running"] and (code not in (0, 137, 128 + self.stop_signal) or (code == 137 and new_oom))))
        if self.end_due:
            end, log = self.state["end"], ""
            self._end_memory()
            self._end_signals(end["start"], why)
            if end["by_itself"] or why != "schedule":
                log = handshake.log_name(end["start"])
                if self.logs < MAX_LOGS:
                    self.logs += 1
                    log = output_end(self.ids["target"], self.dir / log) or log
                else:
                    self.facts["logs_not_kept"] += 1
                    log = "not kept"
            _add_line(self.dir / handshake.STARTS_NAME, event="end", why=why, log=log, stop_at=self.stop_at,
                      start_state=self.facts["start_state"], **end)
            self.end_due = False
        self.line.remove(self.ids["target"], REMOVE_SECONDS)
        remove(self.ids["target"], self.volumes)
        del self.ids["target"]
        self.waits.pop("target", None)

    def _end_memory(self) -> None:
        memory, self.memory = self.memory, None
        if memory is None:
            return
        memory.end()
        self.memory_number = memory.number
        sums = self.facts["memory"]
        sums["starts_unread" if memory.unread else "starts_read"] += 1
        if sums["unread"] in ("", job_answers.ENDED_FIRST):  # a reason that says more counts more
            sums["unread"] = qa_protocol_findings.plain_text(memory.unread, 200) or sums["unread"]
        sums["most_used_mb"] = max(sums["most_used_mb"], memory.most_used >> 10)
        sums["most_reserved_mb"] = max(sums["most_reserved_mb"], memory.most_reserved >> 10)

    def _processes(self, container: str) -> Path | None:
        """The file with the IDs of a container's processes, None when it has ended."""
        facts = facts_of(container)
        pid = facts["State"]["Pid"] if facts is not None else 0
        return qa_protocol_signals.thread_file(pid).with_name("cgroup.procs") if pid else None

    def _end_signals(self, start: int, why: str) -> None:
        """Read the signals of this start to their end, before its container goes."""
        signals, self.signals = self.signals, None
        if signals is None:
            return
        try:
            self._read_signals(signals, start, why)
        finally:
            signals.close()  # the engine can fail before their end was read

    def _read_signals(self, signals: qa_protocol_signals.Signals, start: int, why: str) -> None:
        if self._look()["Running"]:
            # Its removal is a SIGKILL anyway. Now the stream of its output ends by itself, with the last line in it.
            if not self.stop_at:
                signals.look()
                self.stop_at = qa_protocol_signals.now()
            docker("kill", self.ids["target"], ok=False)
        signals.finish()
        found = signals.facts(self.dir / qa_protocol_findings.marked_name(start))
        self.marked_bytes += signals.kept_bytes
        self.word_bytes += signals.word_bytes
        total = self.facts["signals"]
        total["log_lines"] += sum(found["counts"].values())
        for name, source in found["sources"].items():
            sums = total["sources"].setdefault(name, {"bytes": 0, "starts_read": 0, "starts_unread": 0, "unread": "", "gaps": 0, "fast_seconds": 0})
            sums["bytes"] += source["bytes"]
            sums["starts_unread" if source["unread"] else "starts_read"] += 1
            sums["unread"] = sums["unread"] or source["unread"]
            sums["gaps"] += len(source["gaps"])
            sums["fast_seconds"] += len(source["fast_seconds"])
        threads = found["threads"]
        if threads is not None:
            sums = total["threads"] = total["threads"] or {"starts_read": 0, "starts_unread": 0, "unread": "", "lowest": None, "highest": 0}
            sums["starts_unread" if threads["unread"] else "starts_read"] += 1
            if sums["unread"] in ("", job_answers.ENDED_FIRST):  # a reason that says more counts more
                sums["unread"] = threads["unread"] or sums["unread"]
            sums["highest"] = max(sums["highest"], threads["high"])
            if threads["low"]:
                sums["lowest"] = min(threads["low"] if sums["lowest"] is None else [sums["lowest"], *threads["low"]])
        # A start with nothing to tell is only in the sums: a target can die every few seconds for days.
        watched = len(threads["low"]) * threads["every"] if threads is not None else 0
        # A replay wants to know of each start whether its log was read.
        if (self.fuzzer.command == "replay" or found["marks"] or watched >= 2 * qa_protocol_findings.STEADY_SECONDS or (watched and why == "not_answering")
                or any(source["gaps"] or source["fast_seconds"] for source in found["sources"].values())):
            with (self.dir / handshake.SIGNALS_NAME).open("a", encoding="utf-8") as lines:
                lines.write(json.dumps({"start": start, **found}) + "\n")

    def answer(self, request: dict[str, Any]) -> None:
        began = time.monotonic()
        try:
            wait_for_engine()
            if request["want"] == "look":
                if self.signals is not None:
                    self.signals.ready()
                self.put(answered=request["n"])
                return
            if request["want"] == "check":
                # On a busy host, docker wait can end long after the target did.
                found = self._look() if self.state["state"] == "running" else {"Running": True}
                if not found["Running"]:
                    self._ended(found, True)
                self.put(answered=request["n"])
                return
            self.end_target(request["why"])
            if request["want"] == "stop":
                self.put(state="stopped", answered=request["n"])
                return
            first, number = not self.state["start"], self.state["start"] + 1
            self.create_target()
            self.state["start"] = self.facts["starts"] = number
            self.end_due = True
            _add_line(self.dir / handshake.STARTS_NAME, event="start", start=number, why=request["why"], container=self.ids["target"])
            self.stop_at = ""
            signals = qa_protocol_signals.Signals(self.plan, self.ids["target"], qa_protocol_signals.KEPT_BYTES - self.marked_bytes,
                                                  qa_protocol_signals.WORD_BYTES - self.word_bytes)
            signals.before_start()
            # When the engine cannot run its command, that is an end like others, and its facts say why.
            docker("start", self.ids["target"], limit=START_SECONDS, ok=False)
            self._watch("target")
            signals.started()
            self.signals = signals
            if self.args.target_memory_mb:
                container = self.ids["target"]
                self.memory = qa_protocol_memory.Sampler(self.dir / handshake.MEMORY_NAME, number, self.memory_number)
                self.memory.begin(lambda: self._processes(container))
            self.put(state="running", answered=request["n"])
            if not first:
                seconds = round(time.monotonic() - began, 3)
                self.facts["resets"][request["why"]] = self.facts["resets"].get(request["why"], 0) + 1
                self.facts["reset_seconds_total"] = round(self.facts["reset_seconds_total"] + seconds, 3)
                self.facts["reset_seconds_max"] = max(self.facts["reset_seconds_max"], seconds)
                self.put()
        except qa_tools.QAToolError as exc:
            self.fail("TARGET_RESET_FAILED" if isinstance(exc, EngineError) else exc.code, str(exc))

    def serve(self) -> None:
        """Answer the fuzzer until its container ends."""
        while self.waits["fuzzer"].poll() is None or self._still_runs("fuzzer"):
            if time.monotonic() >= self.kill_at:
                if self.killed:
                    raise EngineError("FUZZER_STUCK", f"{self.why_killed}, but the engine did not end its container")
                self.killed, self.kill_at = True, time.monotonic() + REMOVE_SECONDS
                docker("kill", self.ids["fuzzer"], ok=False)
            if self.progress.live and time.monotonic() >= self.news_at:
                self.news_at = time.monotonic() + qa_tools.LIVE_SECONDS
                self._show_news()
            if self.state["state"] != "failed":
                try:
                    if self.waits["holder"].poll() is not None and not self._still_runs("holder"):
                        raise EngineError("TARGET_NETWORK_GONE", "The container that owns the network ended, so no new target can join it")
                    if self.state["state"] == "running" and self.waits["target"].poll() is not None and not self._still_runs("target"):
                        self._ended(self._look(), True)  # the fuzzer decides what follows
                    request = handshake.read_request(self.private / handshake.FUZZER_DIR / handshake.REQUEST_NAME)
                except qa_tools.QAToolError as exc:
                    self.fail(exc.code, str(exc))
                    continue
                except (ValueError, OSError) as exc:
                    self.fail("TARGET_REQUEST_INVALID", f"The fuzzer's request cannot be read: {exc}")
                    continue
                if request is not None and request["n"] > self.state["answered"]:
                    self.answer(request)
                    continue
            time.sleep(POLL_SECONDS)

    def _still_runs(self, role: str) -> bool:
        """A wait can end because the engine restarted. Then wait again, unless the container is really gone."""
        wait_for_engine()
        found = facts_of(self.ids[role])
        if found is not None and found["State"]["Running"]:
            self._watch(role)
            if role == "fuzzer" and self.follower is not None:  # its connection is gone too, and something may be lost
                self.follower_broke = True
                self.follower.kill()
                self.follower.wait()
                self._follow("--since", f"{time.time():.3f}")
            return True
        return False

    def cancel(self, _signum: int, _frame: Any) -> None:
        """Pass a stop on to the fuzzer once, and go on answering it: it still needs its target stopped."""
        if not self.cancelled:
            self.cancelled = True
            if qa_tools.dashboard is not None:
                qa_tools.dashboard.stopping()
            if "fuzzer" in self.waits and "fuzzer" in self.ids:
                self._pass_stop()

    def _pass_stop(self) -> None:
        seconds = self.args.target_stop_seconds + CANCEL_MARGIN_SECONDS
        self.kill_at = time.monotonic() + seconds
        self.why_killed = f"The fuzzer did not end within {seconds} s of the stop, so it was killed"
        subprocess.Popen(["docker", "kill", "--signal", "TERM", self.ids["fuzzer"]], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

    # ---- the end of the job ----

    def _followed(self) -> bool:
        """Whether all that the ended fuzzer wrote to stderr has come out here. If not, it is printed again at the end."""
        if self.follower is None:
            return False
        try:
            whole = self.follower.wait(timeout=QUICK_SECONDS) == 0 and not self.follower_broke
            if self.reader is not None:
                self.reader.join(QUICK_SECONDS)
            return whole
        except subprocess.TimeoutExpired:
            self.follower.kill()
            self.follower.wait()
            return False

    def _remove_all(self) -> tuple[int, str, list[str]]:
        """Remove what is left in order: fuzzer, target, holder. Returns the fuzzer's exit code and what it means, and
        the containers that could not be removed."""
        code, how, left = 1, "it was removed by something else", []
        try:
            wait_for_engine()
            found = facts_of(self.ids["fuzzer"]) if "fuzzer" in self.waits else None
            if found is not None and found["State"]["Running"]:
                stop_fuzzer(self.ids["fuzzer"], self.args.target_stop_seconds + CANCEL_MARGIN_SECONDS)
                found = facts_of(self.ids["fuzzer"])
            if found is not None:
                code = found["State"]["ExitCode"]
                how = "out of memory" if found["State"]["OOMKilled"] else f"exit code {code}"
                output_end(self.ids["fuzzer"], self.private / FUZZER_OUTPUT)
                if self._followed():
                    output_end(self.ids["fuzzer"], self.private / FUZZER_RESULT, errors=False)
            for role in ROLES:
                try:
                    if role == "target":
                        self.end_target("session_ended")
                    elif role in self.ids:
                        remove(self.ids[role], [])
                        del self.ids[role]
                except (ValueError, OSError) as exc:
                    left.append(f"{role}: {exc}")
            # An engine call that was given up can still have made a container.
            for _role, facts in own_containers(str(self.dir / handshake.LOCK_NAME), self.token):
                remove(facts["Id"], anonymous_volumes(facts))
        except (ValueError, OSError) as exc:
            left.append(str(exc))
        return code, how, left

    def finish(self, error: qa_tools.QAToolError | None) -> int:
        """Remove the containers, write the report if the fuzzer did not, and print last. Returns the exit code of the job."""
        self.progress.close()
        unseen = "target" in self.ids  # the fuzzer has not seen how this target ends
        code, how, left = self._remove_all() if self.facts else (1, "", [])  # without facts no container was made
        if self.signals is not None:  # the target could not be ended
            self.signals.close()
        if self.memory is not None:
            self.memory.end()
        reported = all((self.artifacts / name).is_file() for name in ("job-report.json", "manifest.json"))
        if error is None and not reported:
            if self.killed:
                error = qa_tools.QAToolError("FUZZER_STUCK", self.why_killed)
            elif self.cancelled and ("fuzzer" not in self.waits or code == 128 + signal.SIGTERM):
                error = qa_tools.QAToolError("CANCELLED", "Stopped before the campaign began")
            else:
                error = qa_tools.QAToolError("FUZZER_DIED", f"The fuzzer's container ended before it wrote its report ({how})")
        keep, notes = bool(left) or (unseen and reported), []
        if error is not None:
            notes.append(f"{error.code}: {error}")
            if not reported and "fuzzer" not in self.ids:  # else its findings count more, or it can still write them
                try:
                    self.report(error)
                except (ValueError, OSError, subprocess.SubprocessError) as exc:
                    keep = True
                    notes.append(f"the report of this job could not be written: {exc}")
        if left:
            notes.append(f"containers of this job are left ({'; '.join(left)}); qa_protocol_target.py cleanup removes them")
        if keep:
            notes.append(f"what is known of the target is in {self.private}")
        # The summary has gone to stderr with the rest. What is left is the answer as a line of JSON, for a program.
        told, code, late = self._answer(error, left, code)
        if late is not None:
            notes.append(f"{late.code}: {late}")
        if not job_answers.for_a_program():
            told = None
        said = self.private / FUZZER_RESULT
        if not said.is_file():
            said = self.private / FUZZER_OUTPUT
        elif told is not None or sys.stdout is None or sys.stderr is not None and sys.stderr.isatty():
            said = None
        text = said.read_text(encoding="utf-8", errors="replace") if said is not None and said.is_file() else ""
        if not keep:
            # A network drive keeps the name of a deleted file that is still open, so its folder would not be empty.
            if self.lock is not None:
                os.close(self.lock)
            shutil.rmtree(self.private)
        qa_tools.give_screen()
        if told is not None:
            say(json.dumps(told), sys.stdout)
        if text:
            say(text.removesuffix("\n"), sys.stdout if told is None else None)
        elif self.summary and not self._draw_result():
            say(self.summary.removesuffix("\n"))
        for note in notes:
            say(f"qa-protocol: {note}")
        if error is None and not left and self.fuzzer.command == "run":
            self._say_replay()
        return code

    def _answer(self, error: qa_tools.QAToolError | None, left: list[str], code: int) -> tuple[dict[str, Any], int, qa_tools.QAToolError | None]:
        """The answer in job-report.json, and the exit code. It is an error too if something failed after the fuzzer had
        written it, and then its exit code is the one of this command. Last, an error that only this look has shown."""
        late = None
        try:
            told = handshake._load(self.artifacts / "job-report.json", qa_protocol_replay.MAX_JSON_BYTES)
            if told.get("schema") != job_answers.answer.SCHEMA:  # of an older fuzzer image
                told = job_answers.of({**told, "gaps": [job_answers.gap(
                    "GAPS_NOT_KNOWN", "The fuzzer's image is of an older SPT, which does not list what its job could not do")]})
            job_answers.report_of(told)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            told = None
            late = None if error else qa_tools.QAToolError("REPORT_UNREADABLE", f"The report of the fuzzer cannot be read: {exc}")
            error = error or qa_tools.QAToolError("REPORT_UNREADABLE", f"The report of the fuzzer cannot be read: {exc}")
        if error is None and left:
            error = qa_tools.QAToolError("CONTAINERS_LEFT", f"Containers of this job are left: {'; '.join(left)}")
        elif error is None and not told["error"] and told["data"]["job"]["exit_code"] != code:
            error = qa_tools.QAToolError("FUZZER_DIED", f"The fuzzer's container ended with exit code {code} after it had written its report")
            code = code or 1
            return self._failed(told, error, code), code, error
        code = 1 if left or error is not None else code
        if told is not None and (error is None or told["error"]):
            return {**told, "data": {**told["data"], "job": {**told["data"]["job"], "exit_code": code}}}, code, late
        return self._failed(told, error, code), code, late

    @staticmethod
    def _failed(told: dict[str, Any] | None, error: qa_tools.QAToolError, code: int) -> dict[str, Any]:
        """The answer of the fuzzer, which is here if it can be read, with an error of this command."""
        if told is None:
            return job_answers.answer.failed(None, error.code, str(error))
        data = {**told["data"], "job": {**told["data"]["job"], "exit_code": code}}
        return job_answers.answer.failed(told["data_schema"], error.code, str(error), data=data, gaps=told["gaps"])

    def _draw_result(self) -> bool:
        try:
            report = job_answers.report_of(handshake._load(self.artifacts / "job-report.json", qa_protocol_replay.MAX_JSON_BYTES))
        except (OSError, ValueError):
            return False
        log = "logs/protocol-fuzzing.log"
        return qa_tools.drawn_result(report, self.artifacts / "results/protocol-fuzzing/reports/protocol-summary.md",
                                     log if (self.artifacts / log).is_file() else "", on_host=True)

    def _say_replay(self) -> None:
        """End with the command that replays the findings of this job, if it has some."""
        try:
            found = job_answers.report_of(handshake._load(self.artifacts / "job-report.json", qa_protocol_replay.MAX_JSON_BYTES))["campaign"]["finding_count"]
        except (OSError, ValueError, KeyError, TypeError):
            return
        command = replay_text(self.args, self.fuzzer.job_id, self.line_words) if found else ""
        if found and self.draws:
            import qa_result

            qa_result.command("Replay the findings", "This sends them again to a new target, and says which ones come back. "
                              f"Run it in {Path.cwd()}:", command)
        elif found:
            say("## Replay the findings\n\nThis sends them again to a new target, and says which ones come back. "
                f"Run it in {shlex.quote(str(Path.cwd()))}:\n\n"
                + command)

    def report(self, error: qa_tools.QAToolError) -> None:
        """The report of a job whose fuzzer did not write one."""
        message, deaths = str(error), sum(self.facts.get("ends", {}).values())
        if "fuzzer" in self.waits:
            message += (f". Times that the target container ended by itself: {deaths}. No finding is reported here"
                        + ("; a job with --resume reports what this one found" if self.args.state_dir is not None else ""))
        beats = self.beats
        if beats is not None and any(path.is_symlink() for path in beats.parents if any(map(path.is_relative_to, self.shared))):
            beats = None  # as below: the link can lead anywhere. The file itself is checked where it is opened.
        qa_tools.HeartbeatWriter(beats, {
            "job_id": self.fuzzer.job_id, "tool": "protocol-fuzzing", "protocol": self.fuzzer.protocol,
        }, latest=self.artifacts / qa_tools.HEARTBEAT_NAME).emit(state="error", elapsed_seconds=round(time.monotonic() - self.began, 2), error_code=error.code, message=message[:300], target_deaths=deaths)
        results = self.artifacts / "results/protocol-fuzzing"
        for place in (results.parent, results, results / "raw", results / "raw/target", self.artifacts / "manifest.json"):
            if place.is_symlink():  # the campaign's script or the target can have made it, and it can lead anywhere
                raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink {place}")
        (results / "raw").mkdir(parents=True, exist_ok=True)
        shutil.rmtree(results / "raw/target", ignore_errors=True)  # the fuzzer can have died while it made this copy
        problem = qa_protocol_watch.TargetClient(self.private).copy_evidence(results / "raw/target") if self.facts else ""
        if problem:
            message += f"; raw/target/ is not complete ({problem})"
        common = {"schema_version": qa_tools.SCHEMA_VERSION, "tool": "protocol-fuzzing", "status": "error", "stage": "protocol-replay" if self.fuzzer.command == "replay" else "protocol-fuzzing"}
        qa_tools.write_json_atomic(results / "tool-result.json", {
            **common, "target": self.fuzzer.protocol, "findings": [],
            "summary": {name: 0 for name in ("total", "critical", "high", "medium", "low", "info")}})
        facts = {**self.facts, "stop": "not_confirmed" if "target" in self.ids else "confirmed"} if self.facts else {}
        qa_tools.write_json_atomic(self.artifacts / "job-report.json", job_answers.of({
            **common, "gaps": job_answers.container_gaps(facts, problem), "job_id": self.fuzzer.job_id, "timestamp": self.began_at, "duration_seconds": int(time.monotonic() - self.began), "exit_code": 1, "error_code": error.code,
            "message": message,
            **({"target_container": facts} if facts else {})}))
        qa_tools.emit_manifest(self.artifacts, self.fuzzer.job_id, quiet=True)


def without_values(line_words: list[str]) -> tuple[list[str], bool]:
    """The target's line without the values of its environment variables, which can be passwords, and whether it had one."""
    shown, hidden, is_next = [], False, False
    for word in line_words:
        # Where the setting starts in this word: -e A=1, --env=A=1, and as Docker takes them too, -eA=1, -e=A=1 and -iteA=1.
        start = 0 if is_next else len("--env=") if word.startswith("--env=") else None
        is_next = not is_next and word == "--env"
        if start is None and re.match(r"-[^-]", word):
            for place, letter in enumerate(word[1:], 2):
                name = target_line.SHORT.get(letter, "")
                if name == "env" and place == len(word):
                    is_next = True
                elif name == "env":
                    start = place + word[place:].startswith("=")
                if name in target_line.WITH_VALUE or not name:
                    break
        if start is not None:
            name, equals, _ = word[start:].partition("=")
            if equals:
                word, hidden = f"{word[:start]}{name}=VALUE", True
        shown.append(word)
    return shown, hidden


def replay_text(args: argparse.Namespace, job_id: str, line_words: list[str]) -> str:
    """The command that replays the findings of a run, with its own options and target."""
    job = args.artifacts_dir.resolve()
    options = [("--fuzzer-image", args.fuzzer_image), ("--from-job", str(job)),
               *([("--from-state-dir", str(args.state_dir.resolve()))] if args.state_dir is not None else []),
               ("--artifacts-dir", f"{job}-replay")]
    for name, default in TARGET_DEFAULTS.items():
        value = getattr(args, name)
        if value != default:
            option = f"--{name.replace('_', '-')}"
            options += [(f"{option}={one}",) for one in (value if isinstance(value, list) else [value])] if value is not True else [(option,)]
    if args.settings_path is not None:
        options.append(("--settings", str(args.settings_path.resolve())))
    line, hidden = without_values(line_words)
    words = [f"JOB_ID={shlex.quote(f'{job_id}-replay')} {shlex.join([sys.executable, str(Path(__file__).resolve()), 'replay'])}",
             *map(shlex.join, options), f"-- {shlex.join(line)}"]
    return " \\\n    ".join(words) + ("\n\nReplace each VALUE: SPT does not print what -e sets, because it can be a password." if hidden else "")


def _replay_words(args: argparse.Namespace, words: list[str]) -> list[str]:
    """The fuzzer's options of a replay, with the port, the protocol and the transport of the job that is replayed."""
    if any(word.partition("=")[0] in ("--protocol", "--port", "--transport", "--tls-server-name") for word in words):
        raise qa_tools.QAToolError("TARGET_OPTION_CONFLICT", "A replay takes --port, --protocol and --transport from the job that it replays")
    if any(word.partition("=")[0] == "--target-container" for word in words):
        raise qa_tools.QAToolError("TARGET_OPTION_CONFLICT", "This command sets --target-container itself")
    for option, path in (("--from-job", args.from_job), ("--from-state-dir", args.from_state_dir)):
        if path is not None and not path.is_dir():
            raise qa_tools.QAToolError("REPLAY_SOURCE_INVALID", f"{option} is not a directory: {path}")
    try:
        report = job_answers.report_of(handshake._load(args.from_job / "job-report.json", qa_protocol_replay.MAX_JSON_BYTES))
        port, protocol = report["campaign"]["target_port"], report["campaign"]["protocol"]
        # A job from before there were others has TCP.
        transport, server_name = report["campaign"].get("transport", "tcp"), report["campaign"].get("tls_server_name", "")
        if transport not in qa_protocol_transport.TRANSPORTS or not isinstance(server_name, str):
            raise ValueError("its transport is malformed")
        if not isinstance(report.get("target_container"), dict):
            raise ValueError("its target did not run in a container of its own")
        if not handshake._count(port, 1) or not isinstance(protocol, str):
            raise ValueError("its port or its protocol is malformed")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise qa_tools.QAToolError("REPLAY_SOURCE_INVALID", "--from-job is not the directory of a qa-protocol campaign that ended well: "
                                   f"{type(exc).__name__}: {exc}") from exc
    # An image from before UDP and TLS does not know these options, and can still replay a TCP job.
    more = [f"--transport={transport}", *([f"--tls-server-name={server_name}"] if server_name else [])] if transport != "tcp" else []
    return ["--port", str(port), f"--protocol={protocol}", *more, *words]


def fuzzer_settings(command: str, path: Path, values: dict[str, Any], words: list[str]) -> tuple[list[str], str]:
    """The [protocol] settings, or for a replay [protocol-replay], as options of the fuzzer, and the line that says what they are."""
    section = qa_protocol.parser_and_settings()[1][command]
    chosen = values.get(section.name, {})
    if not chosen:
        return [], ""
    section.apply(chosen, str(path))
    given = {word.partition("=")[0].removeprefix("--") for word in words}
    return section.words(chosen), spt_settings.note_text(path, chosen, [option for option in chosen if option in given])


def _own_words(words: list[str], others: list[str]) -> list[str]:
    """What is left of the words without the others, which are in the same order."""
    left = list(others)
    return [word for word in words if not (left and word == left[0] and left.pop(0) is not None)]


def _told_here(args: argparse.Namespace, line_words: list[str], added: int) -> Callable[[argparse.ArgumentParser], None]:
    """Let the fuzzer's parser name this command in what it says about a mistake, and not the words that SPT `added`."""
    def typed(words: list[str]) -> str:
        """The words as the person has them: without what SPT put in front, and with their own path of the script."""
        words = [word for word in words[1 + added:] if word != f"--settings={spt_settings.NO_FILE}"]
        if args.campaign_typed and "--campaign" in words[:-1]:
            words[words.index("--campaign") + 1] = args.campaign_typed
        return command_help.typed() + " " + shlex.join([*args.own, *words, "--", *(without_values(line_words)[0] or ["docker", "run", "our-server:latest"])])

    def about(parser: Any) -> None:
        commands = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
        for one, prog in ((parser, command_help.typed()), (commands.choices[args.command], f"{command_help.typed()} {args.command}")):
            one.image, one.prog, one.calls = False, prog, USE[args.command]["calls"]
        parser.as_typed = typed
    return about


def run(args: argparse.Namespace, fuzzer_words: list[str], line_words: list[str]) -> int:
    if args.command == "replay":
        fuzzer_words = _replay_words(args, fuzzer_words)
        # Only read here: the fuzzer gets these paths as it sees them.
        seen = ["--from-job", str(args.from_job), "--target-container", "/target"]
        fuzzer = qa_protocol._parse_args(["replay", *seen, *fuzzer_words], _told_here(args, line_words, len(seen) + len(fuzzer_words) - args.others))
        fuzzer.target_container = None
    else:
        # main() has read the settings. The folder that this process has as its workspace is not the campaign's.
        fuzzer = qa_protocol._parse_args(["run", *fuzzer_words, f"--settings={spt_settings.NO_FILE}"], _told_here(args, line_words, len(fuzzer_words) - args.others))
    runner = Runner(args, fuzzer, fuzzer_words)
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        if signal.getsignal(number) is not signal.SIG_IGN:  # as nohup and a shell's & set it
            signal.signal(number, runner.cancel)
    runner.take_directory()
    error = None
    try:
        runner.prepare(line_words)
        say("Starting the target once, to see that it answers.")
        runner.start_holder()
        # A trial: a line that SPT cannot take over is refused before the fuzzer starts.
        runner.create_target()
        runner.end_target("first_start")
        runner.put()
        if not runner.cancelled:
            runner.start_fuzzer()
            runner.serve()
    except Exception as exc:  # noqa: BLE001 - whatever it was, the containers have to go and the job needs a report
        error = exc if isinstance(exc, qa_tools.QAToolError) else qa_tools.QAToolError("TARGET_RUNNER_FAILED", f"{type(exc).__name__}: {exc}")
    return runner.finish(error)


def own_results(folder: Path) -> Path:
    """Where the jobs of a project are in SPT's folder."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import run_record  # noqa: PLC0415  (only this needs SPT's folder)
    return run_record.results() / run_record.place_of(folder)


def newest_job() -> Path:
    """The newest job with findings of the project in this folder, for a replay that names none."""
    parent = own_results(Path.cwd())
    found = [(int(path.name.partition("-")[2]), path) for path in parent.glob("protocol-*") if re.fullmatch(r"protocol-\d+", path.name)]
    for _, path in sorted(found, reverse=True):
        try:
            report = job_answers.report_of(handshake._load(path / "job-report.json", qa_protocol_replay.MAX_JSON_BYTES))
            if report["campaign"]["finding_count"]:
                return path
        except (OSError, ValueError, KeyError, TypeError):
            continue
    raise qa_tools.QAToolError("REPLAY_SOURCE_INVALID", f"No job in {parent} has findings. Start this in the folder that the campaign started in, or give the job with --from-job")


def with_campaign(known: argparse.Namespace, words: list[str]) -> list[str]:
    """The fuzzer sees only the workspace. Without one, it is the folder of the campaign script. Gives the words as the fuzzer needs them."""
    known.campaign_typed = None
    if known.command != "run" or known.workspace is not None:
        return words
    for number, word in enumerate(words):
        option, same, given = word.partition("=")
        if option != "--campaign" or not same and number + 1 == len(words):
            continue
        given = given if same else words[number + 1]
        path = Path(given)
        if path.is_file() and not path.is_relative_to("/opt/spt"):   # Those are in the image.
            inside = not path.is_absolute() and ".." not in path.parts
            known.campaign_typed = given
            known.workspace = Path.cwd() if inside else path.resolve().parent
            return [*words[:number], "--campaign", given if inside else path.resolve().name, *words[number + (1 if same else 2):]]
    return words


def new_folder(args: argparse.Namespace) -> Path:
    """Where the results go when nobody says it: beside the job that is replayed, or with the other results of the project."""
    if args.command == "replay":
        first = args.from_job.resolve()
        names = (f"{first.name}-replay{f'-{number}' * (number > 1)}" for number in itertools.count(1))
        parent = first.parent
    else:
        parent = own_results(Path.cwd())   # Where newest_job() looks, wherever the script is.
        parent.mkdir(parents=True, exist_ok=True)
        names = (f"protocol-{number}" for number in itertools.count(1))
    return next(parent / name for name in names if not os.path.lexists(parent / name) and not os.path.lexists(parent / f"{name}.target"))


_RUN = f"{command_help.typed()} run --campaign campaign.py --port 9000 --timeout 30"
_TARGET = {"The server": ["--target-ready-seconds", "--target-stop-seconds", "--target-memory-mb", "--target-log-file", "--target-log-text", "--target-signal-off"],
           "Folders, and the image": ["--artifacts-dir", "--state-dir", "--workspace", "--heartbeat-file", "--fuzzer-image", "--settings", "--allow-untested-engine"]}
USE: dict[str, dict[str, Any]] = {
    "run": {"guide": "docs/tasks/qa-rocky8.md",
            "description": "Fuzz a server in a container of its own. After -- comes the docker run line that starts it. --campaign names the script with your messages, and --port is where the server "
                           "listens. These two and every other option that is not below are those of run in the qa-protocol image.",
            "calls": [(f"{_RUN} -- docker run our-server:latest", "For 30 seconds. Without --timeout it goes on until Ctrl+C"),
                      (f"{_RUN} --state-dir state -- docker run our-server:latest", "Keep the campaign in the folder state. --resume goes on with it")],
            "parts": {**_TARGET, "When the server is replaced": ["--target-reset-seconds", "--target-silence-seconds"]},
            "then": f"{command_help.typed()} replay sends the findings again. The job ends with that line, filled in."},
    "replay": {"guide": "docs/tasks/qa-rocky8.md",
               "description": "Send the messages of each finding again, each time to a new server. After -- comes the docker run line that starts it.",
               "calls": [(f"{command_help.typed()} replay -- docker run our-server:latest", "All findings of the newest job, in the folder that it started in")],
               "parts": {"Which findings": ["--from-job", "--from-state-dir"], **_TARGET}, "then": "The job says how often each finding came back. commands/finding_report.py makes a report of one."},
    "cleanup": {"guide": "docs/tasks/qa-rocky8.md", "calls": [(f"{command_help.typed()} cleanup", "All of them")], "then": f"{command_help.typed()} run --help"},
}


def parser_and_settings() -> tuple[argparse.ArgumentParser, spt_settings.Section]:
    """The parser, and the settings of run, which spt.toml can have too."""
    parser = job_answers.Parser(prog=command_help.typed(), allow_abbrev=False, guide="docs/images/qa-protocol.md", calls=USE["run"]["calls"][:1] + USE["replay"]["calls"][:1],
                                description="Fuzz a server over the network, with the server in its own container. After each crash it gets a new one.",
                                then="Each command has its own help, such as: run --help",
                                epilog="All other options of run and replay go to the same command of qa_protocol.py.")
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("run", allow_abbrev=False, help="Fuzz a server in a container of its own", **USE["run"],
                                usage="%(prog)s [options] -- docker run ...")
    again = commands.add_parser("replay", allow_abbrev=False, help="Send the findings of a job again, each to a new server", **USE["replay"],
                                usage="%(prog)s [options] -- docker run ...")
    again.add_argument("--from-job", type=Path, metavar="DIR", help="The artifacts directory of the job with the findings (default: the newest one with findings of your project in SPT's folder)")
    again.add_argument("--from-state-dir", type=Path, metavar="DIR", help="The state directory of its campaign, for records that the job did not copy")
    for command in (start, again):
        command.add_argument("--fuzzer-image", default=FUZZER_IMAGE, help="The qa-protocol image, from the same SPT as this command (default: %(default)s)")
        command.add_argument("--artifacts-dir", type=Path,
                             help="An empty directory of this host for the job's results. It is made if it does not exist (default: a new one for "
                                  "your project in SPT's folder. For a replay, one beside the job)")
        command.add_argument("--heartbeat-file", type=Path, help="A file of this host for progress lines")
        command.add_argument("--target-ready-seconds", type=spt_settings.seconds, default=TARGET_DEFAULTS["target_ready_seconds"], metavar="TIME", help="How long a start may take until the port answers (default 1m)")
        command.add_argument("--target-stop-seconds", type=spt_settings.seconds, default=TARGET_DEFAULTS["target_stop_seconds"], metavar="TIME", help="What the target gets to stop in order (default 10s)")
        command.add_argument("--target-memory-mb", type=int, default=TARGET_DEFAULTS["target_memory_mb"], metavar="N",
                             help="Report a message after which the target asked for this many MiB more, or used a quarter of it more "
                                  "(default %(default)s, 0: do not look at its memory)")
        command.add_argument("--target-log-file", metavar="PATH", help="Also read this log file inside the target's container")
        command.add_argument("--target-log-text", action="append", default=[], metavar="NAME=TEXT",
                             help="A text whose line in the target's log is a finding, target-log-NAME. Can be given 20 times")
        command.add_argument("--target-signal-off", action="append", default=[], metavar="NAME",
                             help="Do not look at this signal: log, threads, or the name of a text that SPT knows. hang-skip: "
                                  "run also the values that keep hanging the target. Can be given more than once")
        command.add_argument("--allow-untested-engine", action="store_true", help="Go on with Podman, rootless mode or SELinux")
    again.add_argument("--settings", type=Path, metavar="FILE", help="Take the part [protocol-replay] of this spt.toml (default: none)")
    # A replay has one target for each attempt, and judges a silence by itself.
    again.set_defaults(state_dir=None, workspace=None, target_reset_seconds=0, target_silence_seconds=0)
    start.add_argument("--state-dir", type=Path, help="A directory of this host that keeps the campaign between jobs")
    start.add_argument("--workspace", type=Path, help="A directory of this host with the campaign script, and with spt.toml if it has one (default: the one that --campaign names, or this one)")
    start.add_argument("--target-reset-seconds", type=spt_settings.seconds, metavar="TIME", help="Replace a target that lives this long "
                       "(default 10m, or 20 times what the last replacement took if that is more; 0: never)")
    start.add_argument("--target-silence-seconds", type=spt_settings.seconds, default=30, metavar="TIME",
                       help="Replace a target that gave no answer for this long and to 10 cases, though a target of this job did (default 30s, 0: never)")
    spt_settings.add_option(start)
    target_settings = spt_settings.Section("protocol-target", start, (
        "target-ready-seconds", "target-reset-seconds", "target-silence-seconds", "target-stop-seconds", "target-memory-mb"),
        {"target-reset-seconds": '"10m"'})
    clean = commands.add_parser("cleanup", allow_abbrev=False, help="Remove the containers that killed commands left", **USE["cleanup"])
    clean.add_argument("--job", default="", help="Also those of this job whose private directory is gone")
    return parser, target_settings


def main(argv: list[str] | None = None) -> int:
    words = list(sys.argv[1:] if argv is None else argv)
    line_words = words[words.index("--") + 1:] if "--" in words else []
    words = words[:words.index("--")] if "--" in words else words
    parser, target_settings = parser_and_settings()

    def _read(argv: Sequence[str] | None) -> argparse.Namespace:
        known, others = parser.parse_known_args(argv)
        known.own, known.rest = _own_words(list(argv or []), others), with_campaign(known, others)
        known.others = len(known.rest)   # More comes in front of them, such as from spt.toml.
        return known

    args = spt_settings.parse(parser, words, {"run": target_settings}, folder=lambda found: found.workspace, read=_read)
    rest = args.rest
    notes = [args.settings_note] if args.settings_note else []
    if args.command == "run" and (args.settings_path is not None or str(args.settings) == spt_settings.NO_FILE):
        more, note = [], ""
        try:
            if args.settings_path is not None:
                more, note = fuzzer_settings("run", args.settings_path, args.settings_values, rest)
        except spt_settings.SettingsError as exc:
            message = f"The settings are not right, so nothing was started. {exc}"
            parser.refused("INVALID_SETTINGS", message)
            parser.exit(2, f"{message}\n")
        # The file is read here, or left out. The fuzzer in its container gets the settings as options, and must not read it again.
        rest = [f"--settings={spt_settings.NO_FILE}", *more, *rest]
        notes += [note] if note else []
    elif args.command == "replay" and args.settings is not None and str(args.settings) != spt_settings.NO_FILE:
        try:
            values, path = spt_settings.load(args.settings)
            if path is None:
                raise spt_settings.SettingsError(f"there is no settings file {args.settings}")
            more, note = fuzzer_settings("replay", path, values, rest)
        except spt_settings.SettingsError as exc:
            message = f"The settings are not right, so nothing was started. {exc}"
            parser.refused("INVALID_SETTINGS", message)
            parser.exit(2, f"{message}\n")
        rest = [*more, *rest]
        notes += [note] if note else []
    for note in notes:
        say(note)
    os.umask(0o077)
    try:
        if args.command == "cleanup":
            if rest:
                parser.error(f"unknown arguments: {' '.join(rest)}")
            left = cleanup(args.job)
            say("\n".join(left) or "nothing is left", sys.stdout)
            return 1 if left else 0
        for name, low in (("target_ready_seconds", 1), ("target_reset_seconds", 0), ("target_stop_seconds", 0), ("target_silence_seconds", 0),
                          ("target_memory_mb", 0)):
            if getattr(args, name) is not None and getattr(args, name) < low:
                parser.error(f"--{name.replace('_', '-')} must be at least {low}")
        wrong = qa_protocol_signals.options_error(args.target_log_text, args.target_log_file, args.target_signal_off)
        if wrong:
            parser.error(wrong)
        if args.fuzzer_image.startswith("-"):
            parser.error("--fuzzer-image needs the name of an image")
        if args.command == "replay" and args.from_job is None:
            args.from_job = newest_job()
            say(f"Replaying the findings of {args.from_job}")
        if args.artifacts_dir is None:
            args.artifacts_dir = new_folder(args)
            say(f"The results go to {args.artifacts_dir}")
        qa_tools.take_screen()
        return run(args, rest, line_words)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        code = f"{exc.code}: " if isinstance(exc, qa_tools.QAToolError) else ""
        say(f"qa-protocol: {code}{exc}")
        job_answers.say_refused(exc)
        return 1
    finally:
        qa_tools.give_screen()


if __name__ == "__main__":
    sys.exit(main())
