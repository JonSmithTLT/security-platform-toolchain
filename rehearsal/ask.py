"""Ask the servers the same questions again and again until a file appears, and write one line for each answer.

ask.py HOME STOP_FILE OUTPUT SOURCE_CHECKOUT [GHIDRA_PROGRAM_PATH]
"""
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

home, stop, output, checkout = map(Path, sys.argv[1:5])
program_path = sys.argv[5] if len(sys.argv) > 5 else None
token = (home / "token").read_text().strip()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PORTS = {"source": 8801, "ghidra": 8802, "search": 8803}


class Client:
    def __init__(self, port):
        self.url, self.name = f"http://127.0.0.1:{port}/mcp", None
        self.headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream"}
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "rehearsal", "version": "1"}})

    def request(self, method, params):
        headers = self.headers if self.name is None else {**self.headers, "Mcp-Session-Id": self.name}
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        with opener.open(urllib.request.Request(self.url, body, headers), timeout=180) as reply:
            self.name = self.name or reply.headers["Mcp-Session-Id"]
            text = reply.read().decode()
        if not text.startswith("{"):
            text = [line[5:] for line in text.splitlines() if line.startswith("data:")][-1]
        return json.loads(text)

    def ask(self, tool, **arguments):
        answer = self.request("tools/call", {"name": tool, "arguments": arguments})
        result = answer.get("result", answer)
        return result, "\n".join(part.get("text", "") for part in result.get("content", [])) or json.dumps(answer)


def git_lines(text):
    out = subprocess.run(["git", "-C", checkout, "grep", "-nIF", text, "HEAD"], capture_output=True, text=True).stdout
    return {line.split(":", 1)[1] for line in out.splitlines()}


FACT = "av_probe_input_format3"
TRUTH = git_lines(FACT)


def search(text):
    """Every line of git grep must be there, with the same path and number."""
    found = {line for line in text.splitlines() if line.split(":")[0] in {item.split(":")[0] for item in TRUTH}}
    missing = [item for item in TRUTH if not any(line.startswith(":".join(item.split(":")[:2]) + ":") for line in found)]
    return "right" if TRUTH and not missing else f"WRONG, {len(missing)} of {len(TRUTH)} lines missing"


def has(*words):
    return lambda text: "right" if all(word in text for word in words) else "WRONG: " + text[:300]


def questions():
    yield "source", "search_source", {"repository": checkout.name, "query": FACT}, search
    yield "source", "trace_source", {"repository": checkout.name, "function": FACT}, has("av_probe_input_format2")
    yield "source", "trace_source", {"repository": checkout.name, "name": "struct AVFormatContext.probe_score"}, has("probe_score")
    yield "search", "search", {"query": FACT, "kind": "source_function"}, has("libavformat/format.c")
    yield "search", "collection_status", {}, has(checkout.name)
    if program_path:
        yield "ghidra", "browse", {"repository": "Media", "path": "/products/v1"}, has(program_path.rsplit("/", 1)[1])
        yield "ghidra", "server_status", {}, has("Media")


clients = {}
with output.open("a", buffering=1) as log:
    def write(**row):
        log.write(json.dumps({"time": time.strftime("%H:%M:%S", time.gmtime()), **row}) + "\n")

    program = None
    while not stop.exists():
        for server, tool, arguments, check in list(questions()):
            begin = time.time()
            try:
                client = clients.get(server) or clients.setdefault(server, Client(PORTS[server]))
                result, text = client.ask(tool, **arguments)
                code = next((c for c in ("TRACE_NOT_READY", "STILL_WORKING", "STARTING", "BUSY", "TRACE_LIMIT") if c in text), None)
                write(server=server, tool=tool, seconds=round(time.time() - begin, 2), answer=code or check(text))
            except Exception as exc:
                clients.pop(server, None)
                write(server=server, tool=tool, seconds=round(time.time() - begin, 2), answer=f"FAILED {type(exc).__name__}: {exc}"[:300])
        if program_path:
            begin = time.time()
            try:
                client = clients["ghidra"]
                if program is None:
                    result, text = client.ask("open_program", repository="Media", program_path=program_path, revision=2)
                    program = (result.get("structuredContent") or {}).get("records", [{}])[0].get("program_id")
                    write(server="ghidra", tool="open_program", seconds=round(time.time() - begin, 2),
                          answer="right" if program else text[:300])
                if program:
                    begin = time.time()
                    result, text = client.ask("calls", program_id=program, function=FACT, direction="callers", max_depth=2)
                    write(server="ghidra", tool="calls", seconds=round(time.time() - begin, 2), answer=has("av_probe_input_format2")(text))
                    if "UNKNOWN_PROGRAM" in text:
                        program = None
            except Exception as exc:
                program = None
                write(server="ghidra", tool="calls", seconds=round(time.time() - begin, 2), answer=f"FAILED {type(exc).__name__}: {exc}"[:300])
        for server, port in PORTS.items():
            if server == "ghidra" and not program_path:
                continue
            try:
                request = urllib.request.Request(f"http://127.0.0.1:{port}/v1/health", headers={"Authorization": f"Bearer {token}"})
                health = json.load(opener.open(request, timeout=30))
                write(server=server, health=health["state"], problem=health.get("problem"), calls=health.get("calls"),
                      resources=health.get("resources"), uptime=health.get("uptime_seconds"))
            except Exception as exc:
                write(server=server, health=f"FAILED {type(exc).__name__}: {exc}"[:300])
        for _ in range(60):
            if stop.exists():
                break
            time.sleep(1)
