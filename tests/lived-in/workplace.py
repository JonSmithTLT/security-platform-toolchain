"""The invented workplace as a container: start it, and do there what a person would."""

import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
USER, HOME, WORK = "mira", "/home/mira", "/disk/work"
CODE = f"{WORK}/code/tidewatch"
REGISTRY = "registry.internal/security-platform"


def docker(*words, **more):
    return subprocess.run(["docker", *words], text=True, capture_output=True, **more)


class Machine:
    def __init__(self, args):
        self.name, self.args, self.home, self.log = args.name, args, HOME, []
        self.facts = {}
        # In a virtual machine, commands go through SSH as the user who types them.
        self.vm = args.vm
        self.door = ["ssh", "-i", "/system/boot/key", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                     "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=30"]

    def build(self):
        """The images of the machine. They need nothing of the release, so they can be made before it is there."""
        arguments = shlex.split(os.environ.get("LIVED_IN_BUILD", ""))
        for target in ("harbour", "build", "office", "vm" if self.vm else "workplace"):
            if target == "build":
                # All others take the company's certificate from this one image. Docker can drop a stage from its cache at any time, and a stage
                # that runs again makes another certificate, which would not fit an image from before.
                arguments += ["--build-context", "harbour=docker-image://lived-in-harbour"]
            done = docker("build", *arguments, "--target", target, "--tag", f"lived-in-{target}", str(HERE / "machine"))
            if done.returncode:
                sys.exit(done.stderr[-3000:])

    def start(self):
        self.build()
        self.stop()
        network = f"{self.name}-office"
        # Nothing here can reach the internet.
        docker("network", "create", "--internal", network, check=True)
        docker("run", "--detach", "--name", network, "--network", network, "lived-in-office", check=True)
        address = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", network, check=True).stdout.strip()
        settings = f"OFFICE={address} HOME_ON={self.args.home} SMALL={'yes' if self.args.small else ''}"
        place = "/media/lived-in" if self.vm else "/lived-in"
        given = ["--volume", f"{HERE}:{place}:ro", "--volume", f"{self.args.release.resolve()}:/media/release:ro",
                 "--volume", f"{self.args.source.resolve()}:/media/source:ro"]
        start = ["run", "--detach", "--name", self.name, "--privileged", "--network", network, *given]
        if self.vm:
            docker(*start, "--volume", f"{self.name}-disk:/vm", "lived-in-vm", check=True)
            self.wait("true", 1800)
            # Not a service of the system, so that it runs as an administrator who types it.
            code, said = self.root(f"env {settings} bash /lived-in/machine/boot.sh")
            if code:
                sys.exit(said[-3000:])
        else:
            docker(*start, "--hostname", "pier", "--ulimit", "core=-1", *(word for pair in settings.split() for word in ("--env", pair)),
                   "--volume", f"{self.name}-docker:/var/lib/docker", "--volume", f"{self.name}-disk:/disk", "lived-in-workplace", check=True)
        self.wait("docker info > /dev/null 2>&1", 300)
        # The company's own image is on every machine there.
        save = subprocess.Popen(["docker", "save", "lived-in-build"], stdout=subprocess.PIPE)
        subprocess.run([*self.enter("root", interactive=True), "docker load"], stdin=save.stdout, stdout=subprocess.DEVNULL, check=True)
        self.root("docker tag lived-in-build harbour/build:7 && docker rmi lived-in-build")

    def wait(self, command, seconds):
        end = time.monotonic() + seconds
        while self.root(command)[0]:
            if docker("inspect", "--format", "{{.State.Running}}", self.name).stdout.strip() != "true" or time.monotonic() > end:
                shown = docker("logs", "--tail", "60", self.name)
                sys.exit(f"The machine did not start.\n{(shown.stdout + shown.stderr)[-3000:]}")
            time.sleep(1)

    def enter(self, user, interactive=False):
        """The start of a command that runs in the machine. The shell line for it comes after."""
        inside = ["docker", "exec", *(["--interactive"] if interactive else [])]
        if self.vm:
            return [*inside, self.name, *self.door, f"{user}@127.0.0.1"]
        return [*inside, "--user", user, "--workdir", "/", self.name, "bash", "-c"]

    def ready(self):
        self.facts = json.loads(self.root("cat /disk/facts.json")[1])

    def stop(self):
        docker("rm", "--force", self.name, f"{self.name}-office")
        docker("volume", "rm", "--force", f"{self.name}-docker", f"{self.name}-disk")
        docker("network", "rm", f"{self.name}-office")

    def root(self, command):
        done = subprocess.run([*self.enter("root"), command], text=True, capture_output=True)
        return done.returncode, done.stdout + done.stderr

    def person(self, command, limit=1800, user=USER, home=None):
        """What the person types, in a new login shell. Returns the exit code and what the terminal shows."""
        home = home or self.home
        begin = time.monotonic()
        line = (f"cd /; exec env HOME={home} USER={user} LANG=C.UTF-8 timeout --kill-after=20 {limit} bash -lc "
                + shlex.quote(f"exec 2>&1; cd ~; {command}"))
        done = subprocess.run([*self.enter(user), line], text=True, capture_output=True)
        said = done.stdout + done.stderr
        self.log.append({"command": command, "home": home, "exit": done.returncode, "seconds": round(time.monotonic() - begin), "said": said[-20000:]})
        return done.returncode, said

    def must(self, command, **more):
        """A step of the test itself. If this fails, it says nothing about SPT."""
        code, said = self.person(command, **more)
        if code:
            raise RuntimeError(f"{command}\n{said[-2000:]}")
        return said

    def spt(self):
        """The launcher, wherever the setup has put it."""
        for place in (f"{self.home}/spt", f"{WORK}/spt/spt", f"{HOME}/Downloads/source"):
            if self.person(f"test -x {place}/scripts/spt")[0] == 0:
                return f"{place}/scripts/spt"
        raise RuntimeError("There is no spt anywhere")

    def ask(self, client, calls=(), folder=CODE, question="What makes the number of rejected frames grow?"):
        """Start a real client with a stand-in for its model. Returns what the model was told, and what the tools answered."""
        port, log = 9911, f"{WORK}/model.jsonl"
        if client.endswith("claude"):
            # No CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC here: with it, Claude Code repairs forms of tools that it otherwise leaves out.
            # Claude Code gives the tools of a server to the model only after the model has looked for them.
            if calls:
                calls = [{"tool": "ToolSearch", "input": {"query": "select:" + ",".join(sorted({call["tool"] for call in calls}))}}, *calls]
            start = (f"env ANTHROPIC_BASE_URL=http://127.0.0.1:{port} ANTHROPIC_API_KEY=none {client} "
                     f"-p {shlex.quote(question)} --allowedTools mcp__spt-source mcp__spt-search")
        else:
            provider = f'{{name="standin",base_url="http://127.0.0.1:{port}/v1",wire_api="responses",env_key="NO_KEY"}}'
            start = (f"env NO_KEY=none {client} exec --skip-git-repo-check -c 'model_provider=\"standin\"' -c model=stand-in "
                     f"-c 'model_providers.standin={provider}' {shlex.quote(question)}")
        code, said = self.person(f"cd {folder}; rm -f {log}; python3.12 /lived-in/model.py {port} {log} {shlex.quote(json.dumps(list(calls)))} & "
                                 f"trap 'kill %1' EXIT; sleep 1; timeout 170 {start} < /dev/null")
        lines = [json.loads(line)["body"] for line in self.root(f"cat {log} 2> /dev/null")[1].splitlines() if line.startswith("{")]
        lines = [body for body in lines if body.get("tools")]
        if not lines:
            raise RuntimeError(f"{client} did not get as far as asking its model: {said.strip()[-300:]}")
        answers = [part["content"] if isinstance(part["content"], str) else "\n".join(item.get("text", "") for item in part["content"])
                   for message in lines[-1].get("messages", []) if isinstance(message["content"], list)
                   for part in message["content"] if part.get("type") == "tool_result"]
        return json.dumps(lines[0], ensure_ascii=False), answers[1:] if calls else []
