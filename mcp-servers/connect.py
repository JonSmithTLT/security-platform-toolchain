#!/usr/bin/env python3
"""Connect Claude Code or Codex to one of SPT's servers, and say what is wrong when that fails.

The client starts this as a local MCP server: connect.py spt-source. It passes every message on to the server that Docker
keeps running, and reads the token and the port from the folder it lies in, each time. So no client holds a token, a new
token or port needs no change in a client, and a proxy is never asked. When the server cannot be reached, the client
still connects, and gets one tool that says why and how to repair it."""

import contextlib
import http.client
import json
import re
import socket
import sys
import threading
import time
from pathlib import Path

HOME = Path(__file__).resolve().parent
PORTS = {"spt-source": ("SPT_SOURCE_PORT", 8801), "spt-ghidra": ("SPT_GHIDRA_PORT", 8802), "spt-search": ("SPT_SEARCH_PORT", 8803)}
TOOL = "spt_connection_problem"
# How long a server that does not listen gets, because Docker may be starting it. A client that starts goes on without a slow one.
PATIENCE = 1
# How long the first questions may take, together less than the 10 seconds that Codex waits. Calls of tools have no limit here.
FIRST = {"initialize": 4, "tools/list": 4}


class Trouble(Exception):
    """Why the server cannot be used, and what repairs it."""


def settings(name):
    try:
        values = dict(re.findall(r"^(\w+)='(.*)'$", (HOME / ".env").read_text(encoding="utf-8"), re.MULTILINE))
        token = (HOME / "token").read_text(encoding="ascii").strip()
        port = int(values.get(PORTS[name][0], PORTS[name][1]))
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", token):
            raise ValueError
    except (OSError, ValueError) as exc:
        raise Trouble(f"The settings of SPT's servers in {HOME} cannot be read ({type(exc).__name__}).") from None
    if name == "spt-ghidra" and "ghidra" not in values.get("COMPOSE_PROFILES", ""):
        raise Trouble("This setup of SPT is without spt-ghidra.")
    return token, port


class Away(Trouble):
    """Nothing listens, which can be over in a moment."""


class Bridge:
    def __init__(self, name, out):
        self.name, self.out, self.lock = name, out, threading.Lock()
        self.session = self.version = None
        self.running, self.cancelled = {}, set()

    def tell(self, message):
        with self.lock, contextlib.suppress(BrokenPipeError):   # The client has gone, and this ends too.
            self.out.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
            self.out.flush()

    def post(self, message):
        """Send one message to the server and pass on what it answers. Trouble if the server cannot be used."""
        token, port = settings(self.name)
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "User-Agent": "spt-connect",
                   "Accept": "application/json, text/event-stream"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if self.version:
            headers["MCP-Protocol-Version"] = self.version
        # http.client asks no proxy.
        link = http.client.HTTPConnection("127.0.0.1", port, timeout=FIRST.get(message.get("method")))
        key = message.get("id")
        try:
            link.connect()
            if key is not None:
                self.running[key] = link
            if key in self.cancelled:
                return
            link.request("POST", "/mcp", json.dumps(message, ensure_ascii=False).encode(), headers)
            reply = link.getresponse()
            if reply.status == 401:
                raise Trouble(f"The server on port {port} belongs to another setup than the one in {HOME}.")
            self.session = reply.getheader("Mcp-Session-Id") or self.session
            if key is None:
                reply.read()
                return
            if (reply.getheader("Content-Type") or "").startswith("text/event-stream"):
                answered = False
                for line in reply:
                    if line.startswith(b"data:") and line[5:].strip():
                        told = json.loads(line[5:])
                        answered = answered or told.get("id") == key and "method" not in told
                        self.tell(told)
                if answered or key in self.cancelled:
                    return
                raise Trouble("The server went away in the middle of the call.")
            try:
                told = json.loads(reply.read())
            except ValueError:
                raise Trouble(f"Something else than an SPT server answers on port {port}.") from None
            if reply.status == 413:
                return self.tell({"jsonrpc": "2.0", "id": key, "error": {"code": -32600, "message": "The request is too long. Ask for less at once."}})
            if not isinstance(told, dict) or told.get("jsonrpc") != "2.0":
                raise Trouble(f"The server answered with HTTP status {reply.status}.")
            told["id"] = key
            if message["method"] == "initialize" and "result" in told:
                self.version = told["result"]["protocolVersion"]
            self.tell(told)
        except (OSError, http.client.HTTPException) as exc:
            if key in self.cancelled:
                return   # The client cancelled it.
            if isinstance(exc, TimeoutError):
                raise Trouble(f"The server on port {port} hangs. Docker starts it again within a minute.") from None
            raise Away(f"Nothing usable answers on port {port} ({type(exc).__name__}). The server is not running.") from None
        finally:
            self.running.pop(key, None)
            self.cancelled.discard(key)
            link.close()

    def explain(self, trouble):
        try:
            look = f"python3.12 '{(HOME / 'program').read_text(encoding='utf-8').strip()}/status.py' --home '{HOME}'"
        except OSError:
            look = "spt servers"
        return (f"{self.name} is not connected. {trouble} This command says what is wrong and which command repairs it: {look} . "
                "Do not look for a token and do not edit the settings of this client: it needs none.")

    def instead(self, message, trouble):
        """Answer for a server that cannot be reached."""
        method, text = message.get("method"), self.explain(trouble)
        if method == "initialize":
            result = {"protocolVersion": message["params"]["protocolVersion"], "capabilities": {"tools": {"listChanged": True}},
                      "serverInfo": {"name": self.name, "version": "0"}, "instructions": text}
        elif method == "tools/list":
            result = {"tools": [{"name": TOOL, "description": text + " Call this to try again.", "inputSchema": {"type": "object", "properties": {}}}]}
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": text}], "isError": True}
        else:
            return self.tell({"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32000, "message": text}})
        self.tell({"jsonrpc": "2.0", "id": message["id"], "result": result})

    def again(self, message):
        """The one tool of a broken connection: try once more."""
        link = None
        try:
            token, port = settings(self.name)
            link = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            link.request("GET", "/v1/health", headers={"Authorization": f"Bearer {token}"})
            if (status := link.getresponse().status) != 200:
                raise Trouble(f"The server answers with HTTP status {status}.")
        except Trouble as exc:
            return self.instead(message, exc)
        except (OSError, http.client.HTTPException) as exc:
            return self.instead(message, f"Nothing usable answers ({type(exc).__name__}). The server is not running.")
        finally:
            if link:
                link.close()
        self.tell({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        self.tell({"jsonrpc": "2.0", "id": message["id"], "result": {"content": [{"type": "text", "text":
                   f"{self.name} works again. If its tools do not show up, start a new session."}]}})

    def handle(self, message):
        if message.get("method") == "tools/call" and message["params"].get("name") == TOOL:
            return self.again(message)
        until = time.monotonic() + (PATIENCE if message.get("method") == "initialize" else 0)
        while True:
            try:
                return self.post(message)
            except Trouble as exc:
                if time.monotonic() < until and isinstance(exc, Away):
                    time.sleep(.2)
                    continue
                if message.get("id") is not None:
                    self.instead(message, exc)
                return
            except Exception as exc:   # Whatever it is, the client must not wait forever. Its text could hold the token.
                if message.get("id") is not None:
                    self.instead(message, f"Its answer could not be passed on ({type(exc).__name__}).")
                return

    def run(self, source):
        for line in source:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if not isinstance(message, dict) or "method" not in message:
                continue   # The servers ask the client nothing, so an answer of it is for nobody.
            key = message.get("id")
            if message["method"] == "notifications/cancelled":
                key = message.get("params", {}).get("requestId")
                if key in self.running:
                    self.cancelled.add(key)
                    link = self.running.get(key)
                    with contextlib.suppress(OSError, AttributeError):   # It may not be connected yet, and looks itself then.
                        link.sock.shutdown(socket.SHUT_RDWR)   # The server drops a call whose client has gone.
                continue
            if key is not None:
                self.running[key] = None
            if message["method"] == "initialize":
                self.handle(message)   # The next messages need what it says.
            else:
                threading.Thread(target=self.handle, args=(message,), daemon=True).start()


if __name__ == "__main__":
    Bridge(sys.argv[1], sys.stdout.buffer).run(sys.stdin.buffer)
