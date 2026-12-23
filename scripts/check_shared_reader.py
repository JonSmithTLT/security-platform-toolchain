"""Check the always-running Ghidra server of mcp-servers/compose.yml: two clients, a crash of Ghidra and of the server.

Give the address, the token file, the name of the container, and a repository with two saved programs. The
Ghidra Server itself can be restarted with --restart-server.
"""

import argparse
import json
import re
import shlex
import subprocess
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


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
        return self.request("tools/call", {"name": tool, "arguments": arguments})["structuredContent"]

    def open(self, repository, path, revision):
        result = self("open_program", repository=repository, program_path=path, revision=revision)
        assert result["status"] == "ok", result
        return result["records"][0]["program_id"]


def every_tool(client, repository, path, revision):
    """Call each tool that the server offers at least once, on the program station of tests/fixtures/ghidra-server."""
    handle = client.open(repository, path, revision)
    one, many = {"program_id": handle}, {"program_ids": [handle]}
    main_function = client("find_function", **many, query="main", mode="exact")["records"][0]["rows"][0]
    address = "0x" + main_function["id"].removeprefix("function:")
    calls = {
        "repositories": {}, "browse": {"repository": repository, "path": path.rpartition("/")[0] or "/"}, "programs": {},
        "open_program": {"repository": repository, "program_path": path, "revision": revision},
        "functions": {**one, "offset": 0, "limit": 5}, "defined_data": {**one, "offset": 0, "limit": 5},
        "struct_layout": {**one, "name": "station_config"},
        "program_info": one, "find_function": {**many, "query": "main"},
        "at_address": {"modules": [{"name": "station", **one}], "frames": [{"module": "station", "address": address}]},
        "read_function": {**one, "functions": ["main"]}, "calls": {**one, "function": "main", "direction": "callees"},
        "references": {**one, "target": "g_station"}, "find_string": {**many, "query": "gave no reading"},
        "find_global": {**many, "query": "g_station"}, "find_field": {**many, "query": "interval_seconds"},
        "find_type": {**many, "query": "station_config"}, "find_number": {**one, "value": "0x57a71011"},
        "read_data": {**one, "target": "g_station.interval_seconds"}, "field_accesses": {**one, "field": "g_station.magic"},
        "close_program": one}
    offered = [tool["name"] for tool in client.request("tools/list", {})["tools"]]
    assert sorted(offered) == sorted(calls), f"no call here for {set(offered) ^ set(calls)}"
    for name, arguments in calls.items():
        result = client(name, **arguments)
        assert result["status"] == "ok" and result["records"], (name, result)
        # A research tool answers with one record, also when it found nothing.
        assert result["records"][0].get("rows", True), (name, result)
    return list(calls)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("url", "container", "repository", "restart-server"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--token-file", required=True, type=Path)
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
        for result in pool.map(ask, clients * 6, handles * 6):
            assert result["status"] == "ok", result
    foreign = ask(clients[0], handles[1])
    assert foreign["error"] == {"code": "UNKNOWN_PROGRAM", "session": "open"}, foreign
    print("PASS two clients at once, each with its own program")
    names = every_tool(Client(args.url, token), args.repository, *selections[0])
    print(f"PASS each of the {len(names)} tools: {', '.join(names)}")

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
                if last["status"] == "ok":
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


if __name__ == "__main__":
    main()
