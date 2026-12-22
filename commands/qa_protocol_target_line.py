"""Takes over the line that starts a target today, for commands/qa_protocol_target.py: docker run or docker compose up.

SPT owns the target's name, start, restarts, removal and network, so options for those are dropped, moved to the holder
or refused. What is dropped is named in the job, and all refusals come in one message. All else stays as it is typed.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import qa_tools

# The options of "docker run" in Docker 26.1. A name that is not here is refused: a later Docker has an option that
# hands the engine's socket to the container.
NO_VALUE = frozenset(
    "detach disable-content-trust help init interactive no-healthcheck oom-kill-disable privileged publish-all quiet read-only "
    "rm sig-proxy tty".split())
WITH_VALUE = frozenset(
    "add-host annotation attach blkio-weight blkio-weight-device cap-add cap-drop cgroup-parent cgroupns cidfile cpu-count "
    "cpu-percent cpu-period cpu-quota cpu-rt-period cpu-rt-runtime cpu-shares cpus cpuset-cpus cpuset-mems detach-keys device "
    "device-cgroup-rule device-read-bps device-read-iops device-write-bps device-write-iops dns dns-option dns-search domainname "
    "entrypoint env env-file expose gpus group-add health-cmd health-interval health-retries health-start-interval "
    "health-start-period health-timeout hostname io-maxbandwidth io-maxiops ip ip6 ipc isolation kernel-memory label label-file "
    "link link-local-ip log-driver log-opt mac-address memory memory-reservation memory-swap memory-swappiness mount name network "
    "network-alias oom-score-adj pid pids-limit platform publish pull restart runtime security-opt shm-size stop-signal "
    "stop-timeout storage-opt sysctl tmpfs ulimit user userns uts volume volume-driver volumes-from workdir".split())
SHORT = {"a": "attach", "c": "cpu-shares", "d": "detach", "e": "env", "h": "hostname", "i": "interactive", "l": "label",
         "m": "memory", "p": "publish", "P": "publish-all", "q": "quiet", "t": "tty", "u": "user", "v": "volume", "w": "workdir"}
OLD_NAMES = {"net": "network", "net-alias": "network-alias", "dns-opt": "dns-option"}

DROPPED = frozenset(
    "cidfile detach disable-content-trust dns dns-option dns-search expose health-cmd health-interval health-retries "
    "health-start-interval health-start-period health-timeout init name no-healthcheck publish publish-all pull quiet restart "
    "rm".split())
# The holder owns the network, and the target takes these from there.
MOVED = frozenset({"add-host", "domainname", "hostname"})
# They reach the host, another container or a network, or have no meaning for a target that nobody is attached to.
REFUSED = frozenset(
    "attach detach-keys help ip ip6 link link-local-ip mac-address network-alias pid privileged sig-proxy userns "
    "volumes-from".split())
NO_NETWORK = ("bridge", "default", "none")
HOLDER_SYSCTLS = ("net.ipv4.tcp_max_tw_buckets", "net.ipv4.ip_local_reserved_ports")
LOG_LIMIT = {"max-size": "16m", "max-file": "2"}

COMPOSE_OPTIONS = {"-f": "--file", "-p": "--project-name", **{name: name for name in (
    "--file", "--project-name", "--profile", "--env-file", "--project-directory")}}
UP_DROPPED = frozenset(
    "-d --detach --no-deps --force-recreate -V --renew-anon-volumes --remove-orphans --wait --no-build --quiet-pull".split())
SERVICE_DROPPED = ("container_name", "depends_on", "dns", "dns_opt", "dns_search", "expose", "healthcheck", "networks", "ports", "restart")
SERVICE_REFUSED = ("external_links", "links", "mac_address", "pid", "post_start", "pre_stop", "privileged", "provider", "userns_mode",
                   "volumes_from")

Docker = Callable[..., str]


def _refuse(problems: list[str]) -> None:
    if problems:
        raise qa_tools.QAToolError("TARGET_LINE_REFUSED", "SPT cannot take over this target: " + "; ".join(sorted(set(problems))))


def _shares(value: str) -> bool:
    return value == "host" or value.startswith(("container:", "service:"))


def _image_id(docker: Docker, image: str) -> str:
    if image.startswith("-"):
        _refuse(["an image name cannot start with -"])
    found = docker("image", "inspect", "--format", "{{.Id}}", image, ok=False)
    if not found:
        raise qa_tools.QAToolError("TARGET_IMAGE_MISSING", f"The target's image {image} is not on this host. Pull or build it first")
    return found


class Line:
    """What both kinds have in common."""

    kind = ""

    def __init__(self, docker: Docker) -> None:
        self.docker = docker
        self.image = ""
        # Names only: the values can be secret.
        self.dropped: list[str] = []
        self.not_started: list[str] = []
        self.holder_options: list[str] = []

    def _sysctl(self, name: str, value: str, problems: list[str]) -> bool:
        """Whether this setting belongs to the network, so to the holder."""
        if name in HOLDER_SYSCTLS:
            problems.append(f"SPT sets {name} itself")
        elif name.startswith("net."):
            self.holder_options += ["--sysctl", f"{name}={value}"]
        else:
            return False
        return True

    def prepare(self, private: Path, project: str) -> str:
        """Everything that needs the engine. Returns the ID of the image that each start uses."""
        raise NotImplementedError

    def identity(self) -> Any:
        """What must be the same in every job of a campaign."""
        raise NotImplementedError

    def create(self, image_id: str, holder: str, labels: dict[str, str], limit: float) -> str:
        """Create a target that does not run yet, and return its ID."""
        raise NotImplementedError

    def remove(self, container: str, limit: float) -> None:
        """What has to come before the container's own removal."""


class RunLine(Line):
    kind = "docker run"

    def __init__(self, words: list[str], docker: Docker) -> None:
        super().__init__(docker)
        self._options: list[str] = []
        problems: list[str] = []
        rest = self._split(words, problems)
        if not rest:
            problems.append("no image is named")
        _refuse(problems)
        self.image, self._command = rest[0], rest[1:]
        if not any(option.startswith(("--log-driver=", "--log-opt=")) for option in self._options):
            self._options += ["--log-driver=json-file", *(f"--log-opt={name}={value}" for name, value in LOG_LIMIT.items())]

    def _split(self, words: list[str], problems: list[str]) -> list[str]:
        """Take the options as Docker does, and return the image and its command."""
        left = list(words)
        while left and left[0].startswith("-") and left[0] != "-":
            word = left.pop(0)
            if word == "--":
                break
            if word.startswith("--"):
                name, equals, value = word[2:].partition("=")
                self._option(OLD_NAMES.get(name, name), value if equals else None, left, problems)
                continue
            letters = word[1:]
            while letters:  # -itd, -p9000:9000 and -p=9000:9000 are all right
                name, letters = SHORT.get(letters[0], ""), letters[1:]
                if not name:
                    problems.append(f"{word} is unknown")
                    break
                if letters.startswith("=") or (letters and name in WITH_VALUE):
                    self._option(name, letters.removeprefix("="), left, problems)
                    break
                self._option(name, None, left, problems)
        return left

    def _option(self, name: str, value: str | None, left: list[str], problems: list[str]) -> None:
        shown = f"--{name}"
        if name not in NO_VALUE | WITH_VALUE:
            problems.append(f"{shown} is unknown")
            return
        if value is None:
            if name in WITH_VALUE and not left:
                problems.append(f"{shown} has no value")
                return
            value = left.pop(0) if name in WITH_VALUE else "true"
        key, _equals, setting = value.partition("=")
        if name in REFUSED or (name == "network" and value not in NO_NETWORK) or (name == "ipc" and _shares(value)):
            problems.append(f"{shown} is not possible with a target container of SPT")
        elif name == "env" and not key:
            problems.append(f"{shown} has no name")  # Docker's own message would quote the value
        elif name == "label" and key.startswith("spt."):
            problems.append(f"{shown} {key}: labels that start with spt. are SPT's own")
        elif name in DROPPED or name == "network":
            if shown not in self.dropped:
                self.dropped.append(shown)
        elif name in MOVED:
            self.holder_options.append(f"{shown}={value}")
        elif not (name == "sysctl" and self._sysctl(key, setting, problems)):
            self._options.append(f"{shown}={value}")

    def prepare(self, private: Path, project: str) -> str:
        self._name = f"{project}-target"
        return _image_id(self.docker, self.image)

    def identity(self) -> Any:
        return [self._options, self.holder_options, self._command]

    def create(self, image_id: str, holder: str, labels: dict[str, str], limit: float) -> str:
        return self.docker(
            "create", *self._options, "--name", self._name, *(word for name, value in labels.items() for word in ("--label", f"{name}={value}")),
            "--network", f"container:{holder}", "--init", "--no-healthcheck", "--restart", "no", "--pull", "never",
            image_id, *self._command, limit=limit)


class ComposeLine(Line):
    """One service of a Compose file, in a project of SPT's own, so that the containers of a running project are not touched."""

    kind = "docker compose"

    def __init__(self, words: list[str], docker: Docker) -> None:
        super().__init__(docker)
        problems: list[str] = []
        left, self._options = list(words), []
        while left and left[0].startswith("-"):
            name, equals, value = left.pop(0).partition("=")
            if name not in COMPOSE_OPTIONS or not (equals or left):
                problems.append(f"docker compose {name} is unknown or has no value")
                break
            self._options += [COMPOSE_OPTIONS[name], value if equals else left.pop(0)]
        if left[:1] != ["up"]:
            problems.append("the command after docker compose must be up")
        _refuse(problems)
        services = [word for word in left[1:] if not word.startswith("-")]
        problems += [f"docker compose up {word} is not possible with a target container of SPT" for word in left[1:]
                     if word.startswith("-") and word not in UP_DROPPED]
        if len(services) != 1:
            problems.append("name the one service that is the target after docker compose up")
        _refuse(problems)
        self._service = services[0]

    def prepare(self, private: Path, project: str) -> str:
        config = json.loads(self.docker("compose", *self._options, "config", "--format", "json", self._service))
        self._spec = spec = config["services"][self._service]
        problems = [f"{name} of the service is not possible with a target container of SPT" for name in SERVICE_REFUSED if spec.get(name)]
        deploy = spec.get("deploy") or {}
        if (spec.get("scale") or 1) != 1 or (deploy.get("replicas") or 1) != 1:
            problems.append("the service must have one replica")
        if _shares(spec.get("ipc") or ""):
            problems.append("ipc of the service is not possible with a target container of SPT")
        if (spec.get("network_mode") or "none") not in NO_NETWORK:
            problems.append("network_mode of the service is not possible with a target container of SPT")
        problems += [f"label {name}: labels that start with spt. are SPT's own" for name in spec.get("labels") or {} if name.startswith("spt.")]
        for name, value in list((spec.get("sysctls") or {}).items()):
            if self._sysctl(name, str(value), problems):
                del spec["sysctls"][name]
        _refuse(problems)
        self.not_started = sorted(spec.get("depends_on") or {})
        self.dropped = [name for name in SERVICE_DROPPED if spec.pop(name, None)]
        deploy.pop("restart_policy", None)
        self.holder_options += [f"--{name}={spec[name]}" for name in ("hostname", "domainname") if spec.get(name)]
        self.holder_options += [f"--add-host={entry.replace('=', ':', 1)}" for entry in spec.get("extra_hosts") or []]
        for name in ("hostname", "domainname", "extra_hosts", "build", "scale", "network_mode"):
            spec.pop(name, None)
        self.image = spec.get("image") or f"{config['name']}-{self._service}"
        spec["image"] = image_id = _image_id(self.docker, self.image)
        spec.setdefault("logging", {"driver": "json-file", "options": LOG_LIMIT})
        self._own = {"container_name": f"{project}-target", "init": True, "restart": "no", "pull_policy": "never",
                     "healthcheck": {"disable": True}, "stop_grace_period": "0s"}
        self._rest = {name: config[name] for name in ("volumes", "secrets", "configs") if config.get(name)}
        # It has the target's environment, so the fuzzer does not get to see it.
        self._file = private / "compose.json"
        self._project = ["compose", "--project-name", project, "--file", str(self._file)]
        self._name = project
        return image_id

    def identity(self) -> Any:
        return [self._spec, self._rest, self.holder_options]

    def create(self, image_id: str, holder: str, labels: dict[str, str], limit: float) -> str:
        own = {name: value.replace("$", "$$") for name, value in labels.items()}  # Compose reads $ as the start of a name
        spec = {**self._spec, **self._own, "network_mode": f"container:{holder}", "labels": {**(self._spec.get("labels") or {}), **own}}
        qa_tools.write_json_atomic(self._file, {"name": self._name, "services": {self._service: spec}, **self._rest})
        self.docker(*self._project, "up", "--no-start", "--no-deps", self._service, limit=limit)
        return self.docker(*self._project, "ps", "-aq", "--no-trunc", self._service)

    def remove(self, container: str, limit: float) -> None:
        self.docker(*self._project, "rm", "-s", "-v", "-f", self._service, limit=limit, ok=False)


def read(words: list[str], docker: Docker) -> Line:
    """The target's line as typed after "--", or QAToolError. Starts nothing."""
    if words[:2] == ["docker", "run"]:
        return RunLine(words[2:], docker)
    if words[:3] == ["docker", "container", "run"]:
        return RunLine(words[3:], docker)
    if words[:2] == ["docker", "compose"]:
        return ComposeLine(words[2:], docker)
    raise qa_tools.QAToolError("TARGET_LINE_REFUSED", 'After "--" must come the line that starts the target: docker run ... or '
                               "docker compose ... up SERVICE")
