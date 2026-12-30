"""Find the setup whose servers really run, and check the connection that a client has to them.

A setup keeps its settings and its token in one folder. With another HOME, a second one gets a folder and a token of its
own, and then nothing of the second fits the servers of the first. Docker knows the folder of the ones that run."""

import json
import os
import subprocess
import threading
from pathlib import Path

NAMES = ("spt-mcp", "servers")   # What a setup calls its folder. An example has another name.
SECONDS = 20


def account_home():
    """The home folder of your account, whatever HOME says."""
    try:
        import pwd
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError):
        return Path.home()


def folders():
    """The folders of the setups of yours whose servers run, or None when Docker does not say."""
    try:
        done = subprocess.run(["docker", "ps", "--filter", "label=com.docker.compose.service=source", "--filter", "label=spt.token-id",
                               "--format", '{{.Label "com.docker.compose.project.working_dir"}}'],
                              capture_output=True, text=True, timeout=SECONDS)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode:
        return None
    # Nobody can write to those of another person.
    return sorted({Path(line) for line in done.stdout.splitlines()
                   if Path(line).name in NAMES and os.access(Path(line) / ".env", os.W_OK)})


def instead(usual):
    """The folder of your servers that run, when it is not the usual one, or None."""
    found = folders() or []
    if any(folder.resolve() == usual.resolve() for folder in found):
        return None
    # With a HOME for a trial, the servers of the real one are not to be touched.
    real = (account_home() / ".config" / usual.name).resolve()
    found = [folder for folder in found if folder.resolve() != real]
    return found[0] if len(found) == 1 else None


def tools(command, arguments):
    """Start an entry of a client as the client does, and return the names of the tools that it gets.

    ValueError says why there are none."""
    hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "spt-check", "version": "1"}}
    try:
        child = subprocess.Popen([command, *arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as exc:
        raise ValueError(f"{command} cannot be started: {exc.strerror}") from None
    clock = threading.Timer(SECONDS, child.kill)
    clock.start()
    try:
        with child:
            def ask(number, method, params):
                child.stdin.write(json.dumps({"jsonrpc": "2.0", "id": number, "method": method, "params": params}).encode() + b"\n")
                child.stdin.flush()
                return json.loads(child.stdout.readline())["result"]
            try:
                ask(1, "initialize", hello)
                found = ask(2, "tools/list", {})["tools"]
            finally:
                child.kill()
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("it gives no answer") from None
    finally:
        clock.cancel()
    if len(found) == 1 and found[0]["name"] == "spt_connection_problem":
        raise ValueError(found[0]["description"])
    return [tool["name"] for tool in found]
