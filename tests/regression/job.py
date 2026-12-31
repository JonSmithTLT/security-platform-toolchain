"""Run one container and measure it, and read the answers of any SPT version. Standard library only."""

import hashlib
import json
import os
import queue
import re
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HARDENED = ["--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pull=never", "--init"]


class Failed(Exception):
    """The job itself did not work, so there is no fact to store."""


def _cgroup_files(container):
    """The files with the memory of a container, for cgroup v1 and v2, with either driver."""
    names = (f"docker/{container}", f"system.slice/docker-{container}.scope")
    v1 = [f"/sys/fs/cgroup/memory/{name}/memory.stat" for name in names]
    v2 = [f"/sys/fs/cgroup/{name}/memory.stat" for name in names]
    return next((Path(path) for path in v1 + v2 if os.path.exists(path)), None)


class Memory(threading.Thread):
    """The most memory that the programs of a container held, without the page cache. A sample each 0.1 s."""

    def __init__(self, container):
        super().__init__(daemon=True)
        self.container, self.peak, self.ended = container, None, threading.Event()

    def run(self):
        path = None
        while not self.ended.wait(0.1):
            path = path or _cgroup_files(self.container)
            if path is None:
                continue
            try:
                found = re.search(r"^(?:total_rss|anon) (\d+)$", path.read_text(), re.MULTILINE)
            except OSError:
                return
            if found:
                self.peak = max(self.peak or 0, int(found[1]))


def docker(*command, **options):
    return subprocess.run(["docker", *map(str, command)], capture_output=True, text=True, errors="replace", **options)


def run(image, *command, mounts=(), options=(), user=True, codes=(0,), timeout=7200, hardened=True):
    """Run a job to its end. Return its output, exit code, seconds and peak memory."""
    line = ["create", *(HARDENED if hardened else ["--init", "--pull=never"])]
    if user:
        line += ["--user", f"{os.getuid()}:{os.getgid()}"]
    for source, target in mounts:
        line += ["-v", f"{source}:{target}"]
    made = docker(*line, *options, image, *command)
    if made.returncode:
        raise Failed(made.stderr.strip())
    name = made.stdout.strip().splitlines()[-1]
    memory = Memory(name)
    try:
        memory.start()
        begin = time.monotonic()
        with tempfile.TemporaryFile("w+", errors="replace") as out, tempfile.TemporaryFile("w+", errors="replace") as err:
            try:
                code = subprocess.run(["docker", "start", "-a", name], stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=timeout).returncode
            except subprocess.TimeoutExpired:
                raise Failed(f"no end after {timeout} s: {' '.join(map(str, command))[:200]}") from None
            seconds = time.monotonic() - begin
            out.seek(0)
            err.seek(0)
            done = {"out": out.read(), "err": err.read(), "code": code, "seconds": round(seconds, 2)}
        memory.ended.set()
        memory.join()
        done["peak_mb"] = memory.peak and round(memory.peak / 2**20)
        if codes is not None and code not in codes:
            raise Failed(f"exit code {code}: {' '.join(map(str, command))[:300]}\n{done['out'][-1500:]}\n{done['err'][-1500:]}")
        return done
    finally:
        memory.ended.set()
        docker("rm", "--force", name)


def bash(image, script, *words, **options):
    """A script in the image, past its entry point. The first of the words is $0."""
    options["options"] = ["--entrypoint", "bash", *options.get("options", ())]
    return run(image, "-c", script, *words, **options)


def answer(value):
    """One form for the answers of every version: {status, data, gaps, next, error, codes}.

    Version 1.0 has three older forms, and version 2.0 has the seven keys. `codes` says whether the form has a code for
    everything that may be missing. 1.0 says that in sentences, in some tools, so nothing in `gaps` is no promise there.
    """
    if isinstance(value, str):
        value = json.loads(value)
    if value.get("schema") == "spt.answer/1":
        return {"status": value["status"], "data": value["data"] or {}, "gaps": [gap["code"] for gap in value["gaps"]],
                "next": value["next"], "error": (value["error"] or {}).get("code"), "codes": True,
                "said": [gap["message"] for gap in value["gaps"]]}
    if value.get("schema") == "spt.tool-result/2" or "records" in value:
        form = ("records", "page", "unknown", "more", "error", "status")
        page = value.get("page") or {}
        rows = value.get("records") or []
        data = {key: item for key, item in value.items() if key not in form}
        # A research tool of 1.0 puts its answer into one record, also what is missing and how to go on.
        inner = rows[0] if len(rows) == 1 and isinstance(rows[0], dict) and "rows" in rows[0] else {}
        data.update({key: item for key, item in inner.items() if key not in form} if inner else {"rows": rows})
        more = value.get("more") or inner.get("more") or {}
        unknown = (value.get("unknown") or []) + (inner.get("unknown") or [])
        after = (more.get("next") or {}).get("arguments")
        if after is None and page.get("next_cursor"):
            after = {"cursor": page["next_cursor"]}
        if after is None and page.get("next_offset") is not None:
            after = {"offset": page["next_offset"]}
        return {"status": value.get("status"), "data": data, "gaps": [str(row.get("reason", "")).upper() for row in unknown],
                "next": after, "error": _code(value.get("error")), "codes": False}
    if "result" in value:
        data = value["result"] or {}
        after = {"cursor": data["next_cursor"]} if isinstance(data, dict) and data.get("next_cursor") else None
        page = data.get("page") if isinstance(data, dict) else None
        if after is None and isinstance(page, dict) and page.get("next_cursor"):
            after = {"cursor": page["next_cursor"]}
        return {"status": value.get("status"), "data": data, "gaps": [], "next": after, "error": _code(value.get("error")), "codes": False}
    # A report of a job of 1.0: the facts are at the top.
    return {"status": value.get("status"), "data": value, "gaps": [], "next": None, "error": value.get("error_code") or None, "codes": False}


def _code(error):
    return error.get("code") if isinstance(error, dict) else error


def counted(image, *command, options=(), **more):
    """Like run, with the bytes that the job and all its programs read. The kernel counts them, also those that come from memory."""
    start = json.loads(docker("inspect", "--format", "{{json .Config.Entrypoint}}", image).stdout) or []
    done = run(image, "-c", '"$@"; code=$?; grep rchar "/proc/$$/io" >&2; exit "$code"', "count", *start, *command, options=[*options, "--entrypoint", "bash"], **more)
    return {**done, "read": int(re.findall(r"^rchar: (\d+)$", done["err"], re.MULTILINE)[-1])}


def last_json(text):
    """The answer of a job, among other lines."""
    for line in reversed(text.splitlines()):
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    raise Failed(f"no JSON in the output: {text[-600:]}")


def size_of(folder):
    """What a folder holds, each file once also with hard links."""
    seen, total = set(), 0
    for path in Path(folder).rglob("*"):
        about = path.lstat()
        if path.is_file() and not path.is_symlink() and (about.st_dev, about.st_ino) not in seen:
            seen.add((about.st_dev, about.st_ino))
            total += about.st_size
    return total


class Session:
    """A client for a server that speaks MCP over its standard input and output."""

    def __init__(self, image, *command, mounts=(), options=()):
        self.name = f"spt-regress-{uuid.uuid4().hex}"
        line = ["docker", "run", "--rm", "-i", "--name", self.name, *HARDENED, "--user", f"{os.getuid()}:{os.getgid()}"]
        for source, target in mounts:
            line += ["-v", f"{source}:{target}"]
        self.errors = tempfile.TemporaryFile("w+", errors="replace")
        self.process = subprocess.Popen([*line, *options, image, *command], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errors, text=True, bufsize=1)
        self.lines, self.number = queue.Queue(), 0
        threading.Thread(target=self._read, daemon=True).start()
        try:
            self._ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "regression", "version": "1"}}, 180)
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except Exception:
            self.close()
            raise

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _send(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def _ask(self, method, params, timeout):
        self.number += 1
        self._send({"jsonrpc": "2.0", "id": self.number, "method": method, "params": params})
        end = time.monotonic() + timeout
        while True:
            try:
                line = self.lines.get(timeout=max(0.1, end - time.monotonic()))
            except queue.Empty:
                raise Failed(f"no answer to {method} in {timeout} s") from None
            if line is None:
                self.errors.seek(0)
                raise Failed(f"the server ended: {self.errors.read()[-1500:]}")
            reply = json.loads(line)
            if reply.get("id") == self.number and "method" not in reply:
                return reply

    def tools(self):
        return sorted(tool["name"] for tool in self._ask("tools/list", {}, 60)["result"]["tools"])

    def call(self, tool, arguments, timeout=600):
        reply = self._ask("tools/call", {"name": tool, "arguments": arguments}, timeout)
        if "result" not in reply:
            raise Failed(f"{tool}: {json.dumps(reply)[:600]}")
        return tool_result(reply["result"], tool)

    def close(self):
        try:
            self.process.stdin.close()
            self.process.wait(30)
        except (OSError, subprocess.TimeoutExpired):
            # Ending the client would leave the container behind.
            docker("rm", "--force", self.name)
            self.process.kill()
            self.process.wait()
        self.errors.close()


def tool_result(result, tool):
    """The answer inside a reply of MCP. Some tools answer agents in plain text, which is kept as text."""
    if result.get("structuredContent"):
        return result["structuredContent"]
    text = "\n".join(part.get("text", "") for part in result.get("content", []))
    try:
        return json.loads(text)
    except ValueError:
        return {"text": text, "failed": bool(result.get("isError")), "tool": tool}


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class Server:
    """One of SPT's always-running servers, started as its Compose file does, and asked over HTTP or MCP."""

    def __init__(self, image, work, *command, mounts=(), memory="8g"):
        token = Path(work) / f"token-{len(list(Path(work).glob('token-*')))}"
        token.write_text("regression-token-regression-token\n")
        line = ["run", "-d", "--pull=never", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only", "-p", "127.0.0.1::8000",
                "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:mode=1777,size=512m", "--tmpfs", "/artifacts:mode=0755,size=1m", "--memory", memory,
                "-v", f"{token}:/run/secrets/spt_mcp_token:ro", "--entrypoint", "/usr/bin/tini"]
        for source, target in mounts:
            line += ["-v", f"{source}:{target}"]
        made = docker(*line, image, "--", "/opt/spt/python/bin/python3", "-E", "-s", "-B", "-m", *command)
        if made.returncode:
            raise Failed(made.stderr)
        self.name = made.stdout.strip()
        self.memory = Memory(self.name)
        self.memory.start()
        port = docker("port", self.name, "8000").stdout.split(":")[-1].strip()
        self.address = f"http://127.0.0.1:{port}"
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
        self.session, self.number = None, 0
        end = time.monotonic() + 120
        while True:
            try:
                self.open(f"{self.address}/healthz", timeout=5).read()
                return
            except OSError:
                if time.monotonic() > end:
                    logs = docker("logs", self.name)
                    self.close()
                    raise Failed(f"the server does not answer: {logs.stdout[-800:]}{logs.stderr[-800:]}") from None
                time.sleep(0.3)

    def _post(self, path, body, timeout):
        headers = {"Authorization": "Bearer regression-token-regression-token", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        request = urllib.request.Request(self.address + path, json.dumps(body).encode(), headers)
        try:
            with self.open(request, timeout=timeout) as reply:
                self.session = self.session or (reply.headers.get("Mcp-Session-Id") if path == "/mcp" else None)
                return reply.read().decode()
        except urllib.error.HTTPError as error:
            text = error.read().decode()
            if text.startswith("{"):
                return text   # An answer that says what is wrong.
            raise Failed(f"{path}: HTTP {error.code} {text[:500]}") from None

    def ask(self, path, timeout=300, **body):
        return json.loads(self._post(f"/v1/{path}", body, timeout))

    def _mcp(self, method, params, timeout, number=True):
        self.number += 1
        text = self._post("/mcp", {"jsonrpc": "2.0", "method": method, "params": params, **({"id": self.number} if number else {})}, timeout)
        if not number:
            return None
        for line in text.splitlines():
            line = line.removeprefix("data:").strip()
            if line.startswith("{") and json.loads(line).get("id") == self.number:
                return json.loads(line)
        raise Failed(f"{method}: {text[:500]}")

    def start_session(self):
        self._mcp("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "regression", "version": "1"}}, 60)
        self._mcp("notifications/initialized", {}, 60, number=False)
        return sorted(tool["name"] for tool in self._mcp("tools/list", {}, 60)["result"]["tools"])

    def call(self, tool, arguments, timeout=300):
        reply = self._mcp("tools/call", {"name": tool, "arguments": arguments}, timeout)
        if "result" not in reply:
            raise Failed(f"{tool}: {json.dumps(reply)[:600]}")
        return tool_result(reply["result"], tool)

    def close(self):
        self.memory.ended.set()
        docker("rm", "--force", "--volumes", self.name)
