"""Compare what each tool says to one agent that starts the reader itself, with a Ghidra Server behind it.

This is the plain `mcp` command: one container for each agent, over standard input and output. The answers are the
ones that check_shared_reader.py expects of the always-running server. Give the command that starts one reader.
"""

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_shared_reader import every_tool, read  # noqa: E402


class Client:
    """One reader process, and one MCP client that talks to it."""

    def __init__(self, command):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.number = 0
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "check", "version": "1"}})
        self.send(method="notifications/initialized")

    def send(self, **message):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def request(self, method, params):
        self.number += 1
        self.send(id=self.number, method=method, params=params)
        for line in self.process.stdout:
            reply = json.loads(line)
            if reply.get("id") == self.number:
                if "result" not in reply:
                    raise SystemExit(f"FAIL: the reader answered {method} {json.dumps(params)} with {line}")
                return reply["result"]
        raise SystemExit(f"FAIL: the reader ended during {method}, exit {self.process.wait()}")

    def __call__(self, tool, **arguments):
        return read(self.request("tools/call", {"name": tool, "arguments": arguments})["structuredContent"])

    def open(self, repository, path, revision):
        result = self("open_program", repository=repository, program_path=path, revision=revision)
        assert result["status"] == "ok", result
        return result["data"]["rows"][0]["program_id"]

    def close(self):
        """An agent that ends closes the input, and its reader must end by itself."""
        self.process.stdin.close()
        try:
            code = self.process.wait(60)
        except subprocess.TimeoutExpired:
            self.process.kill()
            raise SystemExit("FAIL: the reader was still running 60 seconds after its agent ended") from None
        if code:
            raise SystemExit(f"FAIL: the reader ended with exit {code} after its agent ended")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", required=True, type=shlex.split, help="command that starts one reader")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--binaries", required=True, type=Path, help="folder with the two compiled programs")
    parser.add_argument("programs", nargs=2, metavar="PATH:REVISION")
    args = parser.parse_args()
    selections = [(path, int(revision)) for path, _, revision in (one.rpartition(":") for one in args.programs)]
    clients = []

    def connect():
        clients.append(Client(args.reader))
        return clients[-1]

    names = every_tool(connect, args.repository, *zip(*selections), args.binaries)
    for client in clients:
        client.close()
    print(f"PASS the content of each of the {len(names)} tools of an agent's own reader")


if __name__ == "__main__":
    main()
