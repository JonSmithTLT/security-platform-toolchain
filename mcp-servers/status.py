#!/usr/bin/env python3
"""Show what SPT's always-running servers are doing now, and whether they are well."""

import contextlib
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
import clients  # noqa: E402
import live  # noqa: E402
from setup import SERVERS, ours  # noqa: E402


WAIT = 10
# An import that says nothing for so many seconds may hang, or does something that takes long.
QUIET = 60
STARTING = "NO_ANSWER", "The server took no question. It can still be starting: ask again in some seconds."
GOOD = ("ready", "starting")
NO_ENTRY = "It has no entry for this server."
HEALTH, SERVERS_TOLD = "spt.server-health/2", "spt.servers/1"
REPAIR = f"python3.12 {HERE / 'setup.py'}"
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
        raise NoSetup(f"There are no servers set up in {home}. {REPAIR} --projects FOLDER sets them up, "
                      "and --home names another folder.") from None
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
            401: ("WRONG_TOKEN", "The server on this port belongs to another setup, with another token."),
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
    found = {name: ask(port, token) for name, port in ports.items()}
    for name, health in found.items():
        problem = health["problem"] or {}
        if problem.get("code") == "NOT_RUNNING" and (why := live.reason(home, name)):
            problem["message"] = why
        elif problem.get("code") in (STARTING[0], "NOT_SPT", "OLDER_SERVER"):
            # Something answers on the port, or Docker holds it for a server that ends again and again.
            why = live.why(home, name)
            if why == live.OTHER_PROGRAM:
                problem |= {"code": "NOT_SPT", "message": why}
            elif why:
                problem["message"] += f" {why}"
    return found


def places(home):
    """The settings files to look at: those that a setup wrote into, and those that a client started from this shell reads."""
    found = {(name, path) for name, paths in clients.set_up(home).items() for path in paths}
    for name in clients.TITLES:
        place = clients.find(name)
        if place.program or clients.settings_file(place).exists():
            found.add((name, str(clients.settings_file(place))))
    return sorted(found)


def tried(entry, server, done):
    """What is wrong with an entry that starts connect.py, or None. Several clients have the same one, which is tried once:
    `done` keeps what came out."""
    key = entry["command"], *entry["args"]
    if key not in done:
        try:
            live.tools(entry["command"], entry["args"], server)
            done[key] = None
        except ValueError as exc:
            done[key] = str(exc)
    return done[key]


def strays(name, path, entries, ports):
    """Entries that can lead an agent to a wrong server: {name of the entry: what is wrong}."""
    found, addresses = {}, {f"http://{host}:{port}/mcp" for port in ports.values() for host in ("127.0.0.1", "localhost")}
    for entry, value in entries.items():
        if not isinstance(value, dict) or entry in ports:
            continue
        url = str(value.get("url"))
        if entry in SERVERS:
            found[entry] = "This setup is without that server. Remove the entry, or add the server with --ghidra."
        elif url in addresses or "spt" in entry.lower() and re.fullmatch(r"http://(127\.0\.0\.1|localhost)(:\d+)?(/.*)?", url):
            found[entry] = f"An entry that SPT did not write leads to {clients.address(url)}. Remove it, so that an agent does not ask there."
    if name == "claude":
        # Claude Code prefers these to the entries of the user.
        with contextlib.suppress(OSError, ValueError, AttributeError):
            projects = json.loads(Path(path).read_text(encoding="utf-8-sig")).get("projects", {})
            for project, value in projects.items():
                for entry in value.get("mcpServers", {}):
                    if entry in SERVERS:
                        found[f"{entry} in {project}"] = ("In this project an entry of its own takes the place of SPT's. In that folder, run: "
                                                          f"claude mcp remove --scope local {entry}")
        with contextlib.suppress(OSError, ValueError, AttributeError):
            for entry in json.loads(Path(".mcp.json").read_text(encoding="utf-8-sig")).get("mcpServers", {}):
                if entry in SERVERS:
                    found[f"{entry} in {Path('.mcp.json').resolve()}"] = "In this folder this entry takes the place of SPT's. Remove it from the file."
    return found


def client(home, name, path, ports, token, done):
    """What one settings file of a client has for these servers: a problem, or None for each."""
    try:
        entries = clients.servers_in(name, path)
    except ValueError as exc:
        return {server: str(exc) for server in ports}
    found = {}
    for server, port in ports.items():
        entry, url = entries.get(server), f"http://127.0.0.1:{port}/mcp"
        if entry is None:
            found[server] = NO_ENTRY
        elif not isinstance(entry, dict):
            found[server] = "Its entry cannot be read."
        elif isinstance(entry.get("command"), str) and isinstance(entry.get("args"), list) and ours(entry, server, url):
            found[server] = tried(entry, server, done)
        elif entry.get("url") != url:
            found[server] = (f"Its entry leads to {clients.address(entry['url'])}, and the server is at {url}." if isinstance(entry.get("url"), str) else
                             f"Its entry is not one of SPT, and does not lead to {url}.")
        else:
            sent = entry.get("http_headers") if name == "codex" else entry.get("headers")
            if isinstance(entry.get("headersHelper"), str) and (file := re.search(r"['\"](.*headers\.json)['\"]$", entry["headersHelper"])):
                try:
                    sent = json.loads(Path(file[1]).read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    sent = None
            values = [value for key, value in sent.items() if key.lower() == "authorization"] if isinstance(sent, dict) else []
            found[server] = (None if values == [f"Bearer {token}"] else
                             "Its entry has no token." if not values else "Its entry has the token of another setup, or one that was replaced.")
    return found | strays(name, path, entries, ports)


def look_at_clients(home):
    (token, ports), done = settings(home), {}
    return [{"client": name, "file": path, "servers": client(home, name, path, ports, token, done)} for name, path in places(home)]


def files(connected):
    return [(one["client"], one["file"]) for one in connected]


def client_lines(found):
    for one in found:
        bad = {server: problem for server, problem in one["servers"].items() if problem}
        role = "warn" if bad else "good"
        yield f"{ui.paint(ui.sign(role), role)} {ui.paint(clients.TITLES[one['client']], 'bold')} {ui.paint(clean(one['file']), 'dim')}"
        for server, problem in bad.items():
            yield "    " + ui.paint(clean(f"{server}: {problem}"), role)


def told(found, connected, others=()):
    """The answer for a program: the health of each server, or why it has none."""
    down = [name for name, health in found.items() if health["state"] == "down"]
    gaps = [answer.gap("SERVER_DOWN", "These servers gave no usable answer. The problem of each one says why.", count=len(down), at=down)]
    gaps = gaps if down else []
    for name, health in found.items():
        if unsure := health.get("details_problem"):
            gaps.append(answer.gap(unsure["code"], unsure["message"], at=[name]))
    return answer.found(SERVERS_TOLD, {"servers": found, "clients": connected, "other_setups": [
        {"folder": str(one["folder"]), "ports": one["ports"], "made": one["made"] + "Z", "clients": [file for _, file in live.users(one, files(connected))]} for one in others]}, gaps=gaps, anything=len(down) < len(found))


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
        if more.get("checked_seconds_ago") is None:
            text += ". The first look through all folders is not finished"
        yield text + (f", {more['queued']} waiting" if more.get("queued") else "") + (f", {more['failed']} FAILED" if more.get("failed") else "")
        if job := more.get("indexing"):
            text = f"Indexing {job.get('collection') or 'a ' + job['type']}: {job.get('step') or 'working'}"
            if job["total"]:
                text += f", {job['done']:,} of {job['total']:,} ({min(100, 100 * job['done'] // job['total'])}%)"
            if job.get("began"):
                text += f". It runs since {job['began']}"
            if job.get("moved_seconds_ago", 0) >= QUIET:
                text += f", and has said nothing for {span(job['moved_seconds_ago'])}"
            if cut := job.get("interrupted"):
                text += f". A restart cut it off {cut['times']} {'time' if cut['times'] == 1 else 'times'}, the last one at {cut['last']}"
            yield text
        if last := more.get("last_restart"):
            yield f"It was started again at {last['at']}, because {last['reason']}"
        if more.get("index_made_again"):
            yield f"The index was damaged, and a new one was begun at {more['index_made_again']}. The old one stays in the folder of the index, in a file whose name begins with damaged"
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
    parser = answer.parser(argv, prog="spt servers", description=__doc__, allow_abbrev=False, guide="docs/tasks/server-status.md",
                           calls=[("spt servers", "How each server is, and which client has it"), ("spt servers --watch", "Show it again every 2 seconds")],
                           then="If one is not well, spt in a terminal offers the repair. A server that is not there comes with spt init --for search.")
    parser.add_argument("--home", type=Path, default=Path.home() / ".config" / "spt-mcp",
                        help="settings folder of the servers, default: %(default)s")
    parser.add_argument("--json", action="store_true", help="print everything that the servers say, for a program")
    parser.add_argument("--watch", type=float, metavar="SECONDS", nargs="?", const=2, help="show it again every so many "
                        "seconds until Ctrl+C; without a number every 2")
    args = parser.parse_args(argv)
    if args.watch is not None and not 0.5 <= args.watch <= 3600:
        parser.error("--watch takes 0.5 to 3600 seconds")
    home = args.home.expanduser()
    try:
        if args.home == parser.get_default("home") and (other := live.instead(home)):
            home = other
            print(f"Your servers run from {home}, which a setup with another HOME made.", file=sys.stderr)
        connected = look_at_clients(home)
        others = [one for one in live.setups() if one["folder"].resolve() != home.resolve()]
        while True:
            found = look(home)
            if args.json:
                print(json.dumps(told(found, connected, others)), flush=True)
            else:
                text = "\n".join([*lines(found), *client_lines(connected)])
                if (any(any(one["servers"].values()) for one in connected)
                        or any((health["problem"] or {}).get("code") in ("WRONG_TOKEN", "NOT_RUNNING", "NOT_SPT") for health in found.values())):
                    text += (f"\nTo repair the servers and SPT's own entries, run: {REPAIR}" + ("" if args.home == parser.get_default("home") else f" --home {home}")
                             + "\n    It keeps your settings and the token. --clients-only changes no server. For a client that you start with a wrapper, add --claude or --codex "
                             "and the command that you type."
                             f"\n    Until then, an agent can ask the servers from a shell: python3.12 {home / 'connect.py'} spt-source tools")
                for one in others:
                    text += "\n" + ui.paint(clean(f"Another setup of yours runs too, from {live.described(one, files(connected))}. One is enough: "
                                                  f"{REPAIR} --home {home} --stop-others keeps this one. To keep the other, name its folder there."), "warn")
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
