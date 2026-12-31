"""Check the always-running Ghidra server of mcp-servers/compose.yml: two clients, a crash of Ghidra and of the server.

Give the address, the token file, the name of the container, and a repository with two saved programs. The
Ghidra Server itself can be restarted with --restart-server.
"""

import argparse
import json
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import one_reader  # noqa: E402


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def read(answer):
    """The one reader of all answers has to understand it."""
    one_reader.read(answer)
    return answer


class Client:
    """One MCP client that keeps the session name of its first answer."""

    def __init__(self, url, token):
        self.url, self.name = url, None
        self.headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream"}
        # This address is on this machine, so no proxy.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "check", "version": "1"}})

    def request(self, method, params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        headers = self.headers if self.name is None else {**self.headers, "Mcp-Session-Id": self.name}
        with self.opener.open(urllib.request.Request(self.url, body, headers), timeout=150) as reply:
            self.name = self.name or reply.headers["Mcp-Session-Id"]
            return json.load(reply)["result"]

    def __call__(self, tool, **arguments):
        return read(self.request("tools/call", {"name": tool, "arguments": arguments})["structuredContent"])

    def path(self, tool, **arguments):
        """Ask the same as a program that does not speak MCP. The name of the client counts there too."""
        request = urllib.request.Request(f"{self.url.removesuffix('/mcp')}/v1/{tool}", json.dumps(arguments).encode(),
                                         {**self.headers, "Mcp-Session-Id": self.name})
        try:
            with self.opener.open(request, timeout=150) as reply:
                return reply.status, read(json.load(reply))
        except urllib.error.HTTPError as reply:
            return reply.status, read(json.load(reply))

    def open(self, repository, path, revision):
        result = self("open_program", repository=repository, program_path=path, revision=revision)
        assert result["status"] == "ok", result
        return result["data"]["rows"][0]["program_id"]


class Binary:
    """What nm, objdump and the file itself say about a program, at the addresses that Ghidra gives it."""

    def __init__(self, path, base=0):
        self.path, self.base, self.data = path, base, path.read_bytes()
        rows = [line.split() for line in run("nm", str(path)).splitlines()]
        self.symbols = {row[2]: int(row[0], 16) + base for row in rows if len(row) == 3}
        self.sections = {row[1]: [int(value, 16) for value in row[2:6]] for row in (
            line.split() for line in run("objdump", "-h", "-w", str(path)).splitlines()) if row and row[0].isdigit()}
        self.code = run("objdump", "-d", "--no-show-raw-insn", str(path)).splitlines()

    def address(self, name):
        return f"{self.symbols[name]:08x}"

    def function(self, name):
        return "function:" + self.address(name)

    def lines(self, function, text):
        """Return the addresses of the instructions of one function with this text."""
        start = next(at for at, line in enumerate(self.code) if line.endswith(f"<{function}>:"))
        body = self.code[start + 1:self.code.index("", start) if "" in self.code[start:] else None]
        return [f"{int(line.split(':')[0], 16) + self.base:08x}" for line in body if text in line]

    def text(self, text):
        """Return the address of a string constant."""
        size, start, _, offset = self.sections[".rodata"]
        return f"{self.data.index(text.encode(), offset, offset + size) - offset + start + self.base:08x}"


def every_tool(connect, repository, paths, revisions, binaries):
    """Call each tool that the server offers, and compare what it says with the source and the compiled programs.

    The two programs are station and libsensor.so of tests/fixtures/ghidra-server. Both are open all the time, so
    an answer about the wrong one shows.
    """
    client = connect()
    station, library = Binary(binaries / "station"), Binary(binaries / "libsensor.so", 0x100000)
    first, second = (client.open(repository, path, revision) for path, revision in zip(paths, revisions))
    handles = [first, second]
    one, two, both = {"program_id": first}, {"program_id": second}, {"program_ids": [first, second]}
    called = set()

    def answer(tool, **arguments):
        called.add(tool)
        result = client(tool, **arguments)
        # Some tools always say what their method cannot see.
        assert result["status"] in ("ok", "partial") + ("empty", "unknown") * (not result["data"]["rows"]), (tool, arguments, result)
        assert result["data_schema"] == f"spt.ghidra-{tool.replace('_', '-')}/1", result
        if hasattr(client, "path") and tool != "close_program":
            same(client.path(tool, **arguments), (200, result))
        data = result["data"]
        asked = arguments.get("program_ids") or [arguments[key] for key in ("program_id",) if key in arguments]
        # Every program that was asked about is named, and a research tool names others only if it went there.
        named = [data["source"]] if data.get("source") else data.get("programs", [])
        assert {paths[handles.index(handle)] for handle in asked} <= {one["program_path"] for one in named} or not named, (tool, named)
        return result

    def ask(tool, **arguments):
        return answer(tool, **arguments)["data"]["rows"]

    def rows(tool, *keys, **arguments):
        return [tuple(row.get(key) for key in keys) for row in ask(tool, **arguments)]

    def same(found, expected):
        assert found == expected, f"found    {found}\nexpected {expected}"

    def listed(tool, **arguments):
        found, following = [], {**arguments, "offset": 0, "limit": 20}
        while following is not None:
            result = answer(tool, **following)
            found, following = found + result["data"]["rows"], result["next"]
            assert following in (None, {**arguments, "offset": len(found), "limit": 20}), (tool, len(found), following)
        same(len(found), result["data"]["total"])
        return found

    folder = paths[0].rpartition("/")[0]
    same([row["repository"] for row in ask("repositories")], [repository])
    same({(row["path"], row["revision"]) for row in ask("browse", repository=repository, path=folder)},
         set(zip(paths, revisions)))
    same([(row["program_id"], row["program_path"], row["revision"]) for row in ask("programs")],
         [(first, paths[0], revisions[0]), (second, paths[1], revisions[1])])
    for handle, binary, names in ((one, station, ("main", "poll_sensor", "report_failure", "_start")),
                                  (two, library, ("in_range", "sensor_read", "_init"))):
        found = {row["name"]: row["address"] for row in listed("functions", **handle) if not row["is_thunk"]}
        same({name: found.get(name) for name in names}, {name: binary.address(name) for name in names})
    same([(row["address"], row["type"], row["size"], row["block"]) for row in listed("defined_data", **one)
          if row["label"] == "g_station"], [(station.address("g_station"), "station_config", 56, ".data")])
    assert "g_station" not in [row["label"] for row in listed("defined_data", **two)]
    same([(row["offset"], row["size"], row["name"]) for row in ask("struct_layout", **one, name="station_config")[0]["fields"]],
         [(0, 4, "magic"), (4, 24, "indoor"), (28, 24, "outdoor"), (52, 4, "interval_seconds")])
    same([(row["offset"], row["size"], row["name"]) for row in ask("struct_layout", **two, name="sensor_config")[0]["fields"]],
         [(0, 16, "name"), (16, 4, "channel"), (20, 4, "retries")])

    for handle, binary, name, base in ((one, station, "station", 0x400000), (two, library, "libsensor.so", 0x100000)):
        row, = ask("program_info", **handle)
        size, start = binary.sections[".text"][:2]
        text, = (part for part in row["segments"] if part["name"] == ".text")
        same((row["program"], row["image_base"], text["start"], text["size"]),
             (name, f"{base:08x}", f"{start + binary.base:08x}", size))
    same(rows("find_function", "program", "id", **both, query="in_range", mode="exact"),
         [("libsensor.so", library.function("in_range"))])
    same(rows("find_function", "program", "id", **both, query="_init", mode="exact"),
         [("station", station.function("_init")), ("libsensor.so", library.function("_init"))])

    # Two modules with names that say nothing, in an order that is not the one of the frames.
    modules = [{"name": "b", **two, "load_base": "0x7f0000000000"}, {"name": "a", **one}]
    inside, lines = station.lines("poll_sensor", "sensor_read")[0], library.lines("sensor_read", "0x2a7")[0]
    loaded = 0x7f0000000000 + int(lines, 16) - library.base
    frames = [{"module": "a", "address": f"0x{inside}"}, {"module": "b", "offset": f"{int(lines, 16) - library.base:x}"},
              {"module": "b", "address": f"0x{loaded:x}", "kind": "fault"}, {"module": "a", "offset": "1000", "kind": "fault"}]
    offset = f"0x{int(lines, 16) - library.symbols['sensor_read']:x}"
    same(sorted(rows("at_address", "frame", "program", "id", "function_offset", modules=modules, frames=frames)),
         [(0, "station", station.function("poll_sensor"), f"0x{int(inside, 16) - station.symbols['poll_sensor']:x}"),
          (1, "libsensor.so", library.function("sensor_read"), offset),
          (2, "libsensor.so", library.function("sensor_read"), offset),
          (3, "station", station.function("_init"), "0x0")])

    row, = ask("read_function", **one, functions=["poll_sensor"])
    same((row["id"], row["size"], row["comment"], [caller["name"] for caller in row["callers"]]),
         (station.function("poll_sensor"), station.symbols["main"] - station.symbols["poll_sensor"],
          "Reviewed on the server", ["main"]))
    assert "sensor_read(config,&celsius)" in row["c"]["text"], row
    assert "0x2a7" in ask("read_function", **two, functions=["sensor_read"])[0]["c"]["text"]
    # C that Ghidra cut short comes with a warning, and does not take the other function with it.
    odd, good = ask("read_function", **two, functions=["sensor_odd", "sensor_read"],
                    sections=["c", "disassembly"])
    assert "bytes that it could not read as instructions" in odd["c_warning"] and "c_warning" not in good, odd
    assert "halt_baddata" in odd["c"]["text"] and "0x2a7" in good["c"]["text"], (odd, good)
    same([line.split()[0] for line in odd["disassembly"]["text"].splitlines()],
         [at for at in library.lines("sensor_odd", "") if at not in library.lines("sensor_odd", "(bad)")])
    poll = station.lines("main", "<poll_sensor>")
    same(rows("calls", "caller_id", "callee_id", "site_count", **one, function="main", direction="callees"),
         [(station.function("main"), station.function("poll_sensor"), len(poll))])
    # From one program into the other.
    same(rows("calls", "program", "caller_id", "callee_id", **one, function="main", direction="callees", reach="in_range"),
         [("station", station.function("main"), station.function("poll_sensor")),
          ("station", station.function("poll_sensor"), library.function("sensor_read")),
          ("libsensor.so", library.function("sensor_read"), library.function("in_range"))])
    magic, = station.lines("main", "0x57a71011")
    used = rows("references", "from", "kind", "offset", "function", **one, target="g_station")
    same([(kind, offset, function) for _, kind, offset, function in used],
         [("read", None, "main"), ("address", 4, "main"), ("address", 28, "main")])
    same(used[0][0], magic)
    message = "station: %s sensor gave no reading (code %d)\n"
    row, = ask("find_string", **both, query="station: outdoor sensor gave no reading (code 679)", mode="line")
    same((row["program"], row["id"], row["text"], [user["name"] for user in row["users"]]),
         ("station", "string:" + station.text(message), message, ["report_failure"]))
    same(rows("find_global", "program", "id", "type", "size", **both, query="g_station"),
         [("station", "global:" + station.address("g_station"), "station_config", 56)])
    start = station.symbols["g_station"]
    same(rows("find_field", "program", "path", "offset", "address", **both, query="retries"),
         [("station", "g_station.indoor.retries", 24, f"{start + 24:08x}"),
          ("station", "g_station.outdoor.retries", 48, f"{start + 48:08x}"), ("libsensor.so", "sensor_config.retries", 20, None)])
    same(rows("find_type", "program", "name", "size", **both, query="sensor_config"),
         [("station", "sensor_config", 24), ("libsensor.so", "sensor_config", 24)])
    same(rows("find_type", "program", "name", "size", **both, query="station_config"), [("station", "station_config", 56)])
    same(rows("find_number", "address", "function", **two, value="679"), [(lines, "sensor_read")])
    same(rows("find_number", "address", "function", **one, value="679"), [])
    same(rows("read_data", "path", "value", **one, target="g_station.outdoor"),
         [("g_station.outdoor.name", "outdoor"), ("g_station.outdoor.channel", "9"), ("g_station.outdoor.retries", "5")])
    same(rows("field_accesses", "function", "kind", "sites", **one, field="g_station.magic"), [("main", "read", [magic])])
    same(rows("field_accesses", "function", "kind", **two, field="sensor_config.channel"), [("sensor_read", "read")])

    # Each way to name a program: one that does not exist, one of another client, and no name at all.
    alone = connect()
    alone.open(repository, paths[0], revisions[0])
    for tool, more, name in (
            ("functions", {"offset": 0, "limit": 5}, lambda handle: {"program_id": handle}),
            ("read_function", {"functions": ["main"]}, lambda handle: {"program_id": handle}),
            ("find_function", {"query": "main"}, lambda handle: {"program_ids": [first, handle]}),
            ("at_address", {"frames": [{"module": "a", "offset": "1000"}]},
             lambda handle: {"modules": [{"name": "a", **one}, {"name": "b", "program_id": handle}]}),
            ("close_program", {}, lambda handle: {"program_id": handle})):
        for handle, code in (("nothing", "UNKNOWN_PROGRAM"), (second, "UNKNOWN_PROGRAM"), (7, "INVALID_ARGUMENTS")):
            result = alone(tool, **more, **name(handle))
            assert result["status"] == "error" and result["error"]["code"] == code and result["data"] is None, (tool, handle, result)
    for change, code in (({"revision": 1}, "REVISION_MISMATCH"), ({"revision": 99}, "REVISION_MISMATCH"), ({"program_path": folder + "/none"}, "PATH_NOT_FOUND"),
                         ({"program_path": "/none/station"}, "PATH_NOT_FOUND"), ({"program_path": folder}, "NOT_A_PROGRAM"),
                         ({"repository": "None"}, "REPOSITORY_NOT_FOUND"), ({"revision": "2"}, "INVALID_ARGUMENTS")):
        result = connect()("open_program", **{"repository": repository, "program_path": paths[0], "revision": 2, **change})
        assert result["status"] == "error" and result["error"]["code"] == code, (change, result)

    same(ask("close_program", **one), [{"program_id": first}])
    same([row["program_id"] for row in ask("programs")], [second])
    called.add("open_program")
    offered = {tool["name"] for tool in client.request("tools/list", {})["tools"]}
    if "server_status" in offered:   # Only of a server that keeps running.
        health = client("server_status")["data"]
        called.add("server_status")
        # Its own program with the path. Of the programs of other clients only the number.
        same([(row["program_path"], row["revision"]) for row in health["details"]["programs"]], [(paths[1], revisions[1])])
        same(health["details"]["programs_of_others"], 1)
        assert health["state"] == "ready" and health["details"]["ghidra_server"]["signed_in"], health
    assert offered == called, f"no check here for {offered ^ called}"
    return sorted(called)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("url", "container", "repository", "restart-server"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--token-file", required=True, type=Path)
    parser.add_argument("--binaries", required=True, type=Path, help="folder with the two compiled programs")
    parser.add_argument("programs", nargs=2, metavar="PATH:REVISION")
    args = parser.parse_args()
    token = args.token_file.read_text().strip()
    selections = [(path, int(revision)) for path, _, revision in (one.rpartition(":") for one in args.programs)]

    def ask(client, handle):
        return client("find_function", program_ids=[handle], query="main")

    clients = [Client(args.url, token) for _ in range(2)]
    assert clients[0].name != clients[1].name and re.fullmatch("[0-9a-f]{32}", clients[0].name)
    handles = [client.open(args.repository, *selection) for client, selection in zip(clients, selections)]
    with ThreadPoolExecutor(8) as pool:
        for number, result in enumerate(pool.map(ask, clients * 6, handles * 6)):
            # Only the first program has a main.
            assert result["status"] == ("empty" if number % 2 else "ok"), result
    foreign = ask(clients[0], handles[1])
    assert "open_program" in foreign["error"].pop("message"), foreign
    assert foreign["error"] == {"code": "UNKNOWN_PROGRAM", "session": "open", "retry": "restart"}, foreign
    print("PASS two clients at once, each with its own program")
    status, foreign = clients[0].path("find_function", program_ids=[handles[1]], query="main")
    assert (status, foreign["error"]["code"]) == (404, "UNKNOWN_PROGRAM"), foreign
    assert clients[1].path("programs")[1]["data"]["rows"][0]["program_id"] == handles[1]
    names = every_tool(lambda: Client(args.url, token), args.repository, *zip(*selections), args.binaries)
    assert "server_status" in names
    print(f"PASS the content of each of the {len(names)} tools: {', '.join(names)}")

    def processes(text):
        rows = run("docker", "top", args.container, "-eo", "pid,args").splitlines()[1:]
        return [row.split()[0] for row in rows if text in row]

    def kill(text):
        pids = processes(text)
        assert len(pids) == 1, pids
        run("kill", "-KILL", *pids)

    def restarts():
        return int(run("docker", "inspect", "--format", "{{.RestartCount}}", args.container))

    def recovered(reopen=False):
        """Wait for an answer to a client that was there before. Only a new server process forgets its programs."""
        begin, last = time.monotonic(), None
        while time.monotonic() - begin < 150:
            try:
                last = ask(clients[0], clients[0].open(args.repository, *selections[0]) if reopen else handles[0])
                if last["error"] is None:
                    return f"{time.monotonic() - begin:.0f} seconds"
            except (OSError, urllib.error.URLError, AssertionError) as exc:
                last = repr(exc)
            time.sleep(1)
        raise SystemExit(f"FAIL: no answer. The last one was {last}")

    before = restarts()
    kill("-Dapplication.name=GhidraMCP")
    print("PASS crash of Ghidra: answered after", recovered())
    subprocess.run(shlex.split(args.restart_server), check=True, capture_output=True)
    print("PASS restart of the Ghidra Server: answered after", recovered())
    assert restarts() == before
    kill(" --here")
    print("PASS crash of the server: answered after", recovered(reopen=True))
    assert restarts() == before + 1
    log = subprocess.run(["docker", "logs", args.container], check=True, capture_output=True, text=True)
    log = log.stdout + log.stderr
    assert "open_program from " in log and ": UNKNOWN_PROGRAM in " in log, log[-2000:]
    leaked = [word for word in (token, args.repository, *(path for path, _ in selections), "poll_sensor", "changeme", "viewer") if word in log]
    assert not leaked, f"the log holds {leaked}"
    print("PASS log: a line for each call, without arguments, answers, the token or the login")


if __name__ == "__main__":
    main()
