"""Find the setup whose servers really run, and check the connection that a client has to them.

A setup keeps its settings and its token in one folder. With another HOME, a second one gets a folder and a token of its
own, and then nothing of the second fits the servers of the first. Docker knows the folder of the ones that run."""

import json
import os
import re
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import clients

NAMES = ("spt-mcp", "servers")   # What a setup calls its folder. An example has another name.
SECONDS = 45
FOLDER = "com.docker.compose.project.working_dir"
# A question to each server that needs all behind it, such as the login of the Ghidra Server.
QUESTIONS = {"spt-source": "list_repositories", "spt-search": "collection_status", "spt-ghidra": "repositories"}


class Wrong(ValueError):
    """What a server or connect.py says is wrong."""


def account_home():
    """The home folder of your account, whatever HOME says."""
    try:
        import pwd
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError):
        return Path.home()


def containers(*options, every=False):
    """What `docker ps` prints for each setup, or for every server, line by line, or None when Docker does not say."""
    try:
        done = subprocess.run(["docker", "ps", *([] if every else ["--filter", "label=com.docker.compose.service=source"]), "--filter", "label=spt.token-id",
                               *options], capture_output=True, text=True, timeout=SECONDS)
    except (OSError, subprocess.SubprocessError):
        return None
    return None if done.returncode else done.stdout.splitlines()


def mine(folder):
    """Whether a settings folder is yours. Being able to write is not enough: root can, and what is in it gets started."""
    try:
        return os.name != "posix" or all(path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o002
                                         for path in (folder, folder / ".env"))
    except OSError:
        return False


def folders():
    """The folders of the setups of yours whose servers run."""
    lines = containers("--format", '{{.Label "' + FOLDER + '"}}') or []
    return sorted({Path(line) for line in lines if Path(line).name in NAMES and mine(Path(line))})


def setups():
    """Every setup of yours whose servers run, the newest first, as {folder, project, containers, ports, made}.

    Also one whose folder is gone, because its servers go on and hold their ports."""
    if not (numbers := containers("--quiet", "--no-trunc", every=True)):
        return []
    try:
        told = json.loads(subprocess.run(["docker", "inspect", *numbers], capture_output=True, text=True, timeout=SECONDS).stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    found = {}
    for one in told:
        labels = one["Config"]["Labels"]
        folder, project = Path(labels.get(FOLDER, "/")), labels.get("com.docker.compose.project", "")
        # The servers run as the user who set them up. Rootless Docker calls you root, and then the folder tells.
        user = one["Config"]["User"].partition(":")[0]
        if os.name == "posix" and user != str(os.getuid()) and not (user == "0" and mine(folder)):
            continue
        setup = found.setdefault(project, {"folder": folder, "project": project, "containers": [], "ports": {}, "made": ""})
        setup["containers"].append(one["Id"])
        setup["made"] = max(setup["made"], one["Created"][:19])
        for ports in (one["HostConfig"].get("PortBindings") or {}).values():
            setup["ports"]["spt-" + labels.get("com.docker.compose.service", "")] = int(ports[0]["HostPort"])
    return sorted(found.values(), key=lambda setup: setup["made"], reverse=True)


def users(setup, files):
    """The settings files, of (client, file), with an entry that leads to this setup."""
    found, ports = [], set(setup["ports"].values())
    for client, file in files:
        try:
            entries = clients.servers_in(client, file)
        except ValueError:
            continue
        for name, entry in entries.items():
            if name not in QUESTIONS or not isinstance(entry, dict):
                continue
            arguments = entry.get("args")
            port = re.match(r"http://(?:127\.0\.0\.1|localhost):(\d+)/", str(entry.get("url")))
            if (port and int(port[1]) in ports or isinstance(arguments, list) and arguments and str(arguments[0]).endswith("/connect.py")
                    and Path(arguments[0]).parent.resolve() == setup["folder"].resolve()):
                found.append((client, file))
                break
    return found


def described(setup, files):
    """One setup in a line, for a person who has to tell two apart."""
    servers = ", ".join(f"{name} on {port}" for name, port in sorted(setup["ports"].items()))
    by = ", ".join(f"{clients.TITLES[client]} ({file})" for client, file in users(setup, files))
    gone = "" if (setup["folder"] / ".env").is_file() else " (this folder is gone)"
    return f"{setup['folder']}{gone}: {servers}. Made {setup['made'].replace('T', ' ')} UTC. " + (f"Used by {by}" if by else "No client that SPT knows uses it")


def left_over(setup):
    """Whether these are the servers of the search example, which takes them away itself after a minute unless it was killed."""
    made = datetime.fromisoformat(setup["made"]).replace(tzinfo=timezone.utc)
    return setup["folder"].parts[-3:] == ("examples", "search", "settings") and datetime.now(timezone.utc) - made > timedelta(minutes=10)


def pause(setup, on=False):
    """Stop the servers of a setup for now, or start them again."""
    done = subprocess.run(["docker", "start" if on else "stop", *setup["containers"]], capture_output=True, text=True)
    if done.returncode:
        raise ValueError(done.stderr.strip())


def stop_folder(folder):
    """Stop what runs of the setup in this folder."""
    for setup in setups():
        if setup["folder"].resolve() == folder.resolve():
            pause(setup)


def stop(setup):
    """Take away the containers of a setup, so that they do not come back after a restart. Its folder stays."""
    done = subprocess.run(["docker", "rm", "--force", *setup["containers"]], capture_output=True, text=True)
    if done.returncode:
        raise ValueError(done.stderr.strip())
    subprocess.run(["docker", "network", "rm", f"{setup['project']}_default"], capture_output=True)


def used(folder):
    """Whether a folder has a setup whose servers ran once. One that found the ports taken only made its containers, and
    has no index. New containers of a used one can be in that state too."""
    if not (folder / ".env").is_file():
        return False
    try:
        if any((folder / "index").iterdir()):
            return True
    except FileNotFoundError:
        pass
    except OSError:
        return True
    states = containers("--all", "--filter", f"label={FOLDER}={folder.resolve()}", "--format", "{{.State}}")
    return not states or any(state != "created" for state in states)


def instead(usual):
    """The folder of your servers that run, when the usual one has no servers of its own, or None."""
    found = folders()
    if not found or used(usual):
        return None
    # With a HOME for a trial, the servers of the real one are not to be touched.
    real = (account_home() / ".config" / usual.name).resolve()
    found = [folder for folder in found if folder.resolve() != real]
    if len(found) > 1:
        # The one that the clients of this shell use, then one that any client uses, then the one made last. A person is shown all.
        ours, all_files = clients.known_files(), clients.known_files(*found)
        ranked = sorted((setup for setup in setups() if setup["folder"] in found), reverse=True,
                        key=lambda setup: (bool(users(setup, ours)), bool(users(setup, all_files)), setup["made"]))
        return ranked[0]["folder"] if ranked else None
    return found[0] if found else None


def tools(command, arguments, server=None):
    """Start an entry of a client as the client does, and return the names of the tools that it gets, and "" or a note.

    With the name of the server, one tool is called too: a server can offer its tools and refuse every question.
    ValueError says what does not work."""
    note = ""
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
                told = ask(2, "tools/list", {})["tools"]
                found = [tool["name"] for tool in told]
                if found == ["spt_connection_problem"]:
                    raise Wrong(told[0]["description"])
                if server:
                    reply = ask(3, "tools/call", {"name": QUESTIONS[server], "arguments": {}})
                    text = reply["content"][0]["text"]
                    try:
                        error = json.loads(text)["error"] or {}
                    except (ValueError, KeyError, TypeError):
                        error = {}
                    if not isinstance(error, dict):
                        error = {"message": str(error)}
                    if error.get("code") in ("STARTING", "BUSY", "STILL_WORKING", "SEARCH_BUSY", "INDEX_UPGRADING", "INDEX_BUSY",
                                             "SERVER_RESTARTING", "INDEX_DAMAGED"):
                        note = "it is still starting or busy, so no question was answered yet"
                    elif reply.get("isError") or error:
                        raise Wrong(f"The connection works, but the server cannot answer: {error.get('code', 'ERROR')}: {error.get('message', text[:300])}")
            finally:
                child.kill()
    except Wrong:
        raise
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        raise ValueError("it gives no answer") from None
    finally:
        clock.cancel()
    return found, note
