#!/usr/bin/env python3
"""Show what SPT's always-running servers are doing now, and whether they are well."""

import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "common"), str(HERE.parent / "scripts")]
sys.path.append(str(HERE.parent))
import terminal_ui as ui  # noqa: E402
from commands import answer  # noqa: E402
from setup import SERVERS  # noqa: E402


WAIT = 10
STARTING = "NO_ANSWER", "The server took no question. It can still be starting: ask again in some seconds."
GOOD = ("ready", "starting")
HEALTH, SERVERS_TOLD = "spt.server-health/2", "spt.servers/1"
OLDER = "This server is of an older version, which this command cannot read. Run setup.py again with a new image."
NEEDED = {"state", "problem", "resources", "calls", "work", "details", "running", "waiting", "uptime_seconds", "details_problem"}
ROLES = {"ready": "good", "starting": "warn"}


class NoSetup(Exception):
    """A message for the person who asks."""


def settings(home):
    """Return the token and the port of each server of this setup."""
    try:
        values = dict(re.findall(r"^(\w+)='(.*)'$", (home / ".env").read_text(encoding="utf-8"), re.MULTILINE))
        token = (home / "token").read_text(encoding="ascii").strip()
    except FileNotFoundError:
        raise NoSetup(f"There are no servers set up in {home}. mcp-servers/setup.py sets them up, and --home names "
                      "another folder.") from None
    except (OSError, ValueError) as exc:
        raise NoSetup(f"The settings in {home} cannot be read: {type(exc).__name__}.") from None
    ports = {name: int(values.get(variable, default)) for name, (variable, default) in SERVERS.items()
             if name != "spt-ghidra" or "ghidra" in values.get("COMPOSE_PROFILES", "")}
    return token, ports


def ask(port, token):
    """Return the health of one server, or in the same form why there is none."""
    request = urllib.request.Request(f"http://127.0.0.1:{port}/v1/health", headers={"Authorization": f"Bearer {token}"})
    # This address is on this machine, so no proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=WAIT) as reply:
            told = json.load(reply)
        if type(told) is dict and told.get("schema") == "spt.server-health/1":
            return {"state": "down", "problem": {"code": "OLDER_SERVER", "message": OLDER}}
        if type(told) is dict and told.get("data_schema") == HEALTH and type(told.get("data")) is dict and NEEDED <= told["data"].keys():
            return told["data"]
        code, message = "NOT_SPT", f"Something else than an SPT server answers on port {port}."
    except urllib.error.HTTPError as exc:
        code, message = {
            401: ("WRONG_TOKEN", "The server has another token. Run setup.py again."),
            404: ("OLDER_SERVER", OLDER),
        }.get(exc.code, ("NO_ANSWER", f"The server answered with HTTP status {exc.code}."))
    except TimeoutError:
        code, message = "NO_ANSWER", f"No answer within {WAIT} seconds. If it hangs, Docker starts it again within a minute."
    except ConnectionResetError:
        # Docker holds the port of a server that does not listen yet. http.client.RemoteDisconnected is one of these too.
        code, message = STARTING
    except http.client.IncompleteRead:
        code, message = "NO_ANSWER", "The answer was cut off. The server can be stopping: ask again in some seconds."
    except http.client.HTTPException:
        code, message = "NOT_SPT", f"Something else than an SPT server answers on port {port}."
    except (OSError, ValueError) as exc:
        code, message = "NOT_RUNNING", "Nothing answers. In the settings folder, docker compose ps says why, and docker compose up -d starts it."
        if isinstance(getattr(exc, "reason", None), (ConnectionResetError, BrokenPipeError)):
            code, message = STARTING
    return {"state": "down", "problem": {"code": code, "message": message}}


def look(home):
    token, ports = settings(home)
    return {name: ask(port, token) for name, port in ports.items()}


def told(found):
    """The answer for a program: the health of each server, or why it has none."""
    down = [name for name, health in found.items() if health["state"] == "down"]
    gaps = [answer.gap("SERVER_DOWN", "These servers gave no usable answer. The problem of each one says why.", count=len(down), at=down)]
    gaps = gaps if down else []
    for name, health in found.items():
        if unsure := health.get("details_problem"):
            gaps.append(answer.gap(unsure["code"], unsure["message"], at=[name]))
    return answer.found(SERVERS_TOLD, {"servers": found}, gaps=gaps, anything=len(down) < len(found))


# For a person

def clean(text):
    """Names of programs come from other people. No control character of theirs reaches the terminal."""
    return "".join(letter if letter.isprintable() else "?" for letter in str(text))


def span(seconds):
    seconds = int(seconds)
    for size, unit, small, below in ((86400, "d", 3600, "h"), (3600, "h", 60, "min")):
        if seconds >= size:
            return f"{seconds // size} {unit} {seconds % size // small} {below}"
    return f"{seconds // 60} min" if seconds >= 120 else f"{seconds} s"


def size(count):
    return f"{count / 2**30:.1f} GB" if count >= 2**27 else f"{count / 2**20:.0f} MB"


def facts(name, health):
    """The lines about one server that only this server has."""
    more = health["details"]
    if name == "spt-source" and more.get("repositories") is not None:
        count, skipped = more["repositories"], more.get("skipped")
        yield (f"{count} {'repository' if count == 1 else 'repositories'} to search"
               + (f", {skipped} that cannot be searched: list_repositories says why" if skipped else ""))
    if name == "spt-search" and "collections" in more:
        text = f"{more['collections']} collections in the index"
        if more.get("last_added"):
            text += f", the last one added {more['last_added']}"
        if (job := more.get("indexing")):
            text += f". Indexing a {job['type']} now" + (f": {100 * job['done'] // job['total']}%" if job["total"] else "")
        if more.get("checked_seconds_ago") is None:
            text += ". The first look through all folders is not finished"
        yield text + (f", {more['queued']} waiting" if more.get("queued") else "") + (f", {more['failed']} FAILED" if more.get("failed") else "")
    if name == "spt-ghidra" and "ghidra_server" in more:
        server = more["ghidra_server"]
        if server["signed_in"]:
            yield f"Signed in to the Ghidra Server, which last answered {span(server['last_answer_seconds_ago'] or 0)} ago"
        elif server["next_try_seconds"] is not None:
            yield f"Not signed in. Next try in {span(server['next_try_seconds'])}"
        for program in more["programs"]:
            yield f"Open: {program['repository']}{program['program_path']}, revision {program['revision']}"


def lines(found):
    for name, health in found.items():
        state, problem = clean(health["state"]), health["problem"]
        role = ROLES.get(state, "bad")
        head = f"{ui.paint(ui.sign(role), role)} {ui.paint(f'{name:<11}', 'bold')} {ui.paint(f'{state:<9}', role)}"
        if state != "down":
            use = health["resources"]
            memory = "" if use["memory_bytes"] is None else f"   {size(use['memory_bytes'])}" + (
                f" of {size(use['memory_limit_bytes'])}" if use["memory_limit_bytes"] else "") + " memory"
            calls = health["calls"]
            head += (f" up {span(health['uptime_seconds'])}   {health['running']} running, {health['waiting']} waiting"
                     f"   {calls['ok']:,} answered, {calls['failed']:,} refused or failed{memory}")
        yield head
        if problem:
            yield "    " + ui.paint(clean(f"{problem['code']}: {problem['message']}"), role)
        if state == "down":
            continue
        for work in health["work"]:
            step = clean(work["step"])
            if work["done"] is not None:
                step += f": {work['done']:,}" + (f" of {work['total']:,} ({min(100, 100 * work['done'] // work['total'])}%)" if work["total"] else "")
            yield f"    {ui.sign('point')} {clean(work['tool'])} for {clean(work['client'])}, {span(work['seconds'])}: {step}"
        if killed := health["resources"].get("killed_for_memory"):
            yield "    " + ui.paint(f"Out of memory {killed:,} {'time' if killed == 1 else 'times'} since the start: a program of this server was stopped. "
                                    "If that goes on, give it more memory", "warn")
        for fact in facts(name, health):
            yield "    " + ui.paint(clean(fact), "dim")
        if (last := health["calls"]["last_error"]):
            yield "    " + ui.paint(clean(f"Last refused or failed call: {last['tool']}, {last['code']}, {last['time']}"), "dim")


def main(argv=None):
    parser = answer.parser(argv, prog="spt servers", description=__doc__, allow_abbrev=False)
    parser.add_argument("--home", type=Path, default=Path.home() / ".config" / "spt-mcp",
                        help="settings folder of the servers, default: %(default)s")
    parser.add_argument("--json", action="store_true", help="print everything that the servers say, for a program")
    parser.add_argument("--watch", type=float, metavar="SECONDS", nargs="?", const=2, help="show it again every so many "
                        "seconds until Ctrl+C; without a number every 2")
    args = parser.parse_args(argv)
    if args.watch is not None and not 0.5 <= args.watch <= 3600:
        parser.error("--watch takes 0.5 to 3600 seconds")
    try:
        while True:
            found = look(args.home.expanduser())
            if args.json:
                print(json.dumps(told(found)), flush=True)
            else:
                text = "\n".join(lines(found))
                if args.watch and ui.styled():
                    text = f"\x1b[H\x1b[2J{ui.paint(time.strftime('%H:%M:%S'), 'dim')}  Ctrl+C ends this, not the servers\n{text}"
                print(text, flush=True)
            if not args.watch:
                return 0 if all(health["state"] in GOOD for health in found.values()) else 1
            time.sleep(args.watch)
    except NoSetup as exc:
        if args.json:
            print(json.dumps(answer.failed(SERVERS_TOLD, "NO_SETUP", str(exc))))
        print(exc, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
