#!/usr/bin/env python3
"""Set up SPT's always-running MCP servers once: token, containers, Codex and Claude Code."""

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
IMAGE = "registry.internal/security-platform/spt-mcp-server:latest"
# Name in the clients: port setting and default port.
SERVERS = {"spt-source": ("SPT_SOURCE_PORT", 8801)}
TARGET = "/projects"
# Folders the image needs. A projects folder under one of them is mounted at TARGET.
SYSTEM = ("artifacts", "bin", "dev", "etc", "lib", "lib64", "opt", "proc", "run", "sbin", "sys", "tmp", "usr", "var")
BEGIN, END = "# BEGIN SPT MCP servers (written by setup.py)", "# END SPT MCP servers"
TIMEOUT = 120


class Failure(Exception):
    """A message for the person who runs the setup."""


def write(path, text, mode=0o600):
    """Replace a file in one step. It never exists with wider permissions."""
    temporary = path.with_name(path.name + ".new")
    temporary.unlink(missing_ok=True)
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "w", encoding="utf-8",
              newline="\n") as stream:
        stream.write(text)
    os.replace(temporary, path)


def projects_folder(value):
    folder = Path(value).expanduser().resolve()
    if not folder.is_dir():
        raise Failure(f"There is no folder {folder}.")
    if (folder / ".git").exists():
        raise Failure(f"{folder} is a checkout. Give the folder that contains your checkouts, such as {folder.parent}.")
    if not any((child / ".git").exists() for child in folder.iterdir()):
        raise Failure(f"No folder directly in {folder} is a Git checkout. Give the folder that contains your checkouts.")
    if any(character in str(folder) for character in "\n\r'"):
        raise Failure("The path of the projects folder cannot contain a quote or a line break.")
    return folder


def target(folder):
    # The same path as on the host keeps linked worktrees working: Git records their full path.
    parts = folder.parts
    return str(folder) if os.name == "posix" and len(parts) > 2 and parts[1] not in SYSTEM else TARGET


def owner():
    """The user of the container: yours, so that it can read your checkouts and nothing else."""
    if os.name != "posix":
        return 1001, 1001
    options = subprocess.run(["docker", "info", "--format", "{{.SecurityOptions}}"], capture_output=True, text=True)
    if options.returncode:
        raise Failure("Docker does not answer. Start Docker, or ask for access to it, then run this again.")
    # Rootless Docker shows your user as root inside the container.
    return (0, 0) if "name=rootless" in options.stdout else (os.getuid(), os.getgid())


def configure(home, args):
    """Write the settings. Return whether running servers must be created again to see them."""
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    token = home / "token"
    fresh = args.new_token or not token.exists()
    if fresh:
        write(token, secrets.token_urlsafe(32) + "\n")
    write(home / "headers.json", json.dumps({"Authorization": f"Bearer {token.read_text().strip()}"}) + "\n")
    folder = projects_folder(args.projects)
    uid, gid = owner()
    settings = {"SPT_PROJECTS": folder, "SPT_PROJECTS_TARGET": target(folder), "SPT_UID": uid, "SPT_GID": gid,
                "SPT_MCP_IMAGE": args.image, "SPT_SOURCE_PORT": args.source_port}
    # Single quotes: Compose takes the value as it is, without looking for variables.
    write(home / ".env", "".join(f"{name}='{value}'\n" for name, value in settings.items()))
    write(home / "compose.yml", (HERE / "compose.yml").read_text(encoding="utf-8"))
    return fresh


def start(home, fresh):
    command = ["docker", "compose", "--project-directory", str(home), "-f", str(home / "compose.yml"), "up",
               "--detach", "--wait", "--remove-orphans", *["--force-recreate"] * fresh]
    if subprocess.run(command).returncode:
        raise Failure("The servers did not start. Docker's message is above. Then run this again.")


def helper(home):
    path = str(home / "headers.json")
    return f'type "{path}"' if os.name == "nt" else "cat " + "'" + path.replace("'", "'\\''") + "'"


def claude(home, urls):
    """Register the servers for this user. The token stays in its file, which Claude Code reads when it connects."""
    program = shutil.which("claude")
    if not program:
        return False
    for name, url in urls.items():
        config = {"type": "http", "url": url, "headersHelper": helper(home)}
        subprocess.run([program, "mcp", "remove", "--scope", "user", name], capture_output=True)
        done = subprocess.run([program, "mcp", "add-json", "--scope", "user", name, json.dumps(config)],
                              capture_output=True, text=True)
        if done.returncode:
            raise Failure(f"Claude Code did not accept {name}: {done.stderr.strip() or done.stdout.strip()}")
    return True


def codex(home, urls):
    """Write one marked block in Codex's settings. Everything else in the file stays as it is."""
    folder = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    if not folder.is_dir() and not shutil.which("codex"):
        return False
    path = folder / "config.toml"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    text = re.sub(rf"\n*{re.escape(BEGIN)}\n.*?{re.escape(END)}\n?", "\n", text, flags=re.DOTALL)
    for name in urls:
        if re.search(rf"^\s*\[\s*mcp_servers\s*\.\s*[\"']?{re.escape(name)}[\"']?\s*[.\]]", text, re.MULTILINE):
            raise Failure(f"{path} already has its own entry for {name}. Remove it, then run this again.")
    token = (home / "token").read_text().strip()
    block = [BEGIN]
    for name, url in urls.items():
        block += [f"[mcp_servers.{name}]", f'url = "{url}"', f'http_headers = {{ Authorization = "Bearer {token}" }}',
                  f"tool_timeout_sec = {TIMEOUT}"]
    folder.mkdir(mode=0o700, exist_ok=True)
    # Follow a link, so that a config file kept elsewhere is updated and not replaced.
    write(path.resolve(), (text.rstrip("\n") + "\n\n").lstrip("\n") + "\n".join([*block, END]) + "\n")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--projects", required=True, help="folder that contains your Git checkouts; agents can read "
                        "every committed file in all of them, including old commits")
    parser.add_argument("--image", default=IMAGE, help="default: %(default)s")
    parser.add_argument("--source-port", type=int, default=SERVERS["spt-source"][1], help="default: %(default)s")
    parser.add_argument("--home", type=Path, default=Path.home() / ".config" / "spt-mcp",
                        help="folder for the token and settings, default: %(default)s")
    parser.add_argument("--new-token", action="store_true", help="replace the token")
    parser.add_argument("--no-clients", action="store_true", help="do not change the Codex and Claude Code settings")
    args = parser.parse_args(argv)
    urls = {"spt-source": f"http://127.0.0.1:{args.source_port}/mcp"}
    home = args.home.expanduser().resolve()
    try:
        if not shutil.which("docker"):
            raise Failure("Docker is not installed, or not on your PATH.")
        start(home, configure(home, args))
        print("Running, and started again by Docker when needed:")
        for name, url in urls.items():
            print(f"  {name}  {url}")
        if args.no_clients:
            print(f"Clients were not changed. They send the header in {home / 'headers.json'}.")
            return 0
        for title, register in (("Claude Code", claude), ("Codex", codex)):
            print(f"{title}: " + ("set up. Start a new session to use the servers." if register(home, urls)
                                 else "not found on this machine, so not set up."))
    except (Failure, OSError) as exc:
        print(f"Setup stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
