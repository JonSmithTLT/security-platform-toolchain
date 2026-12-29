"""Supervise one local headless backend and talk to it through its pinned stdio bridge."""

import asyncio
import os
import re
import secrets
import shutil
import socket
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from urllib.parse import quote

from commands import server_state
from commands.server_state import step

from . import checkpoint, cores, diagnostics, local_batch, profile, research_routes, runtime, waiting, wire
from .config import ReaderError, require


LOOPBACK = "127.0.0.1"
# How long a call may go on while nothing works on it, see waiting.py.
CALL_SECONDS = 180
READY_SECONDS = 90
DISCOVERY_SECONDS = 60
HEAP_MB = 768
ROUTES = {
    "server_status": set(), "server_connect": set(), "server_disconnect": set(),
    "server_repositories": set(), "server_repository_files": {"repo", "path"},
    "server_repository_file": {"repo", "path"}, "open_project": {"path"},
    "list_project_files": {"folder"}, "close_project": set(),
    "list_open_programs": set(), "open_program": {"path", "auto_analyze"},
    "close_program": {"name", "save"}, "get_metadata": {"program"},
    "find_functions": {"program", "offset", "limit", "sort_by"},
    "get_functions": {"program", "functions", "fields"},
    "list_program_items": {"program", "kind", "offset", "limit"},
}


DATA_ROUTES = {
    "find_data_types": {"program", "pattern", "kind", "offset", "limit"},
    "get_struct_layout": {"program", "struct_name"},
}


# What Ghidra does during a call, for the person or agent that waits. No names of programs or functions.
STEPS = {
    "server_connect": "Signing in to the Ghidra Server", "server_disconnect": "Signing out of the Ghidra Server",
    "server_repositories": "Asking the Ghidra Server for its repositories",
    "server_repository_files": "Listing a folder of the Ghidra Server",
    "server_repository_file": "Looking for the program on the Ghidra Server",
    "open_project": "Opening the repository", "list_project_files": "Listing a folder of the open repository",
    "close_project": "Closing the repository",
    "open_program": "Ghidra gets the program from the server and opens it", "close_program": "Closing a program",
    "list_open_programs": "Checking which programs are open", "get_metadata": "Reading the facts about the program",
    "get_program_options": "Reading the facts about the program", "get_change_token": "Checking that the program is unchanged",
    "find_functions": "Listing functions", "get_functions": "Reading functions, decompiled where asked",
    "get_function_pcode": "Decompiling functions to follow their data", "disassemble_function": "Reading instructions",
    "get_xrefs_to": "Reading references", "get_xrefs_from": "Reading references",
    "search_strings": "Searching the strings", "search_instructions": "Searching the instructions",
    "search_byte_patterns": "Searching the bytes", "list_program_items": "Listing imports, segments or data",
    "find_type_users": "Finding what uses a type", "read_memory": "Reading data", "get_enum_values": "Reading types",
    "get_type_size": "Reading types", "get_struct_layout": "Reading types", "find_data_types": "Searching the types",
}


class PrivateLog:
    """Raw backend and bridge output in one new private local file. Off by default.

    The output can hold paths, names, account and request details, so it
    never reaches a reply, the progress stream or a diagnostic report. The
    file is created new with mode 0600 and stops growing at MAX_BYTES. A
    last line counts the bytes it did not keep.
    """

    MAX_BYTES = 8 * 1024 * 1024

    def __init__(self, path):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            descriptor = os.open(path, flags, 0o600)
        except FileExistsError:
            raise ReaderError("TARGET_EXISTS") from None
        except OSError:
            raise ReaderError("OUTPUT_UNWRITABLE") from None
        self.file = os.fdopen(descriptor, "wb", buffering=0)
        self.written = self.dropped = 0
        self.broken = False

    def write(self, data):
        """Never raise. After a failed write, stop writing and count the rest as dropped."""
        keep = b"" if self.broken else data[:max(0, self.MAX_BYTES - self.written)]
        if keep:
            try:
                self.file.write(keep)
            except (OSError, ValueError):
                self.broken, keep = True, b""
            else:
                self.written += len(keep)
        self.dropped += len(data) - len(keep)

    async def pump(self, source, stream):
        # Mark the start of each line with its source. A broken log must not
        # change the read, so keep reading to the end even when writes fail:
        # a pipe nobody reads fills up and blocks the backend or the bridge.
        prefix, start = source.encode() + b": ", True
        with suppress(OSError, ValueError):
            while chunk := await stream.read(65536):
                out = bytearray()
                for line in chunk.splitlines(keepends=True):
                    out += prefix + line if start else line
                    start = line.endswith(b"\n")
                self.write(bytes(out))

    def close(self):
        with suppress(OSError, ValueError):
            if self.dropped and not self.broken:
                self.file.write(b"\nspt: %d bytes not kept, the log reached its limit\n" % self.dropped)
            self.file.close()


class LoginWatch:
    """The backend's own output, read for the reason why it could not log in. The bridge does not say.

    It looks only for these fixed texts of Ghidra and Java and keeps nothing else. When Ghidra words a
    reason in another way, the code stays CONNECTION_FAILED.
    """

    REASONS = {
        b"Server access denied (": "LOGIN_REFUSED",
        b"Server authentication failed: ": "CERTIFICATE_NOT_TRUSTED",
        # Java's own words, with a Ghidra before 12.2: another host name, or an issuer that ca.crt does not have.
        b"(certificate_unknown) ": "CERTIFICATE_NOT_TRUSTED",
        b"Server Not Found (": "SERVER_NOT_FOUND",
        b"Incompatible Ghidra Server": "SERVER_VERSION_UNSUPPORTED",
    }
    # Enough of the last output to find a text that two reads split.
    KEEP = 64
    # What Ghidra says while it converts a program of an older version. Only these, so that no name of a program gets out.
    SAYS = re.compile(rb"^INFO +(Upgrading [A-Z][A-Za-z ]{2,30}|Processing Old [A-Z][A-Za-z ]{2,30}|Translating Old Bookmarks|"
                      rb"Fixing Properties|Updating symbols|Translate External Addresses|Updating language|Preparing for Re-Disassembly|Clearing Old Instructions|Performing Re-Disassembly)"
                      rb"\.\.\. +\(ConsoleTaskMonitor\)", re.MULTILINE)
    COUNTS = re.compile(rb"^INFO +Disassembled +([0-9]{1,9}) K +\(ConsoleTaskMonitor\)", re.MULTILINE)

    def __init__(self):
        self.stream = None
        self.rest = b""
        self.reason = None
        self.found = asyncio.Event()
        # The backend whose output this is.
        self.process = None
        self.line = b""
        # The last step of a conversion that Ghidra named, and how many instructions it has read.
        self.said = None

    async def read(self, size):
        chunk = await self.stream.read(size)
        # Whole lines only. The rest waits for its end.
        text, _, self.line = (self.line + chunk).rpartition(b"\n")
        self.line = self.line[-500:]
        if named := self.SAYS.findall(text):
            self.said = named[-1].decode("ascii"), None
        if self.said and (counted := self.COUNTS.findall(text)):
            self.said = self.said[0].removesuffix(", instructions") + ", instructions", int(counted[-1]) * 1000
        if self.reason is None:
            text = self.rest + chunk
            self.reason = next((reason for mark, reason in self.REASONS.items() if mark in text), None)
            self.rest = text[-self.KEEP:]
            if self.reason:
                self.found.set()
        return chunk

    async def pump(self, stream, log):
        """Read to the end, also without a log: a pipe that nobody reads would block the backend."""
        self.stream = stream
        if log is not None:
            await log.pump("backend-out", self)
        else:
            with suppress(OSError, ValueError):
                while await self.read(65536):
                    pass

    async def why(self):
        """Return the reason. The output can arrive a moment after the reply."""
        with suppress(TimeoutError):
            await asyncio.wait_for(self.found.wait(), timeout=2)
        return self.reason or "CONNECTION_FAILED"


async def _drain(tasks):
    with suppress(TimeoutError):
        await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=5)
    for task in tasks:
        task.cancel()


class Lines:
    """What the bridge writes, in pieces that end with a line. For the SDK's client, in place of anyio's TextReceiveStream."""

    def __init__(self, stream, encoding="utf-8", errors="strict"):
        self.stream, self.encoding, self.errors = stream, encoding, errors

    async def __aiter__(self):
        pieces = []
        async for piece in self.stream:
            whole, end, rest = piece.rpartition(b"\n")
            if end:
                yield b"".join((*pieces, whole, end)).decode(self.encoding, self.errors)
                pieces = []
            if rest:
                pieces.append(rest)
        if pieces:
            yield b"".join(pieces).decode(self.encoding, self.errors)


class Upstream:
    def __init__(self, client, settings, *, research=False, home=None, heap_mb=HEAP_MB, login=None):
        self.routes = {**ROUTES, **DATA_ROUTES} if research else ROUTES
        self.research = research_routes.ROUTES if research else {}
        self.client = client
        self.settings = settings
        self.home = home
        self.heap_mb = heap_mb
        self.login = login
        self.killed = False
        # The open programs that an older Ghidra saved. This one converts them in memory each time it opens them.
        self.converted = set()

    def free(self):
        """Return the free bytes of the file system that holds the backend's temporary folder."""
        return shutil.disk_usage(self.home).free

    def kill(self):
        """End the backend at once, and answer nothing more. One that hangs would hold up each step of an orderly end."""
        self.killed = True
        if self.login is not None and self.login.process is not None:
            with suppress(ProcessLookupError):
                self.login.process.kill()

    def project_url(self, repository):
        return f"ghidra://{self.settings.host}:{self.settings.port}/{quote(repository, safe='')}"

    async def discover(self):
        await self.client.initialize()
        seen, names = set(), set()
        cursor = None
        while True:
            page = await self.client.list_tools(cursor=cursor)
            for tool in page.tools:
                require(tool.name not in names, "BRIDGE_INCOMPATIBLE")
                names.add(tool.name)
                if tool.name in self.routes:
                    keys = self.routes[tool.name]
                    schema = tool.inputSchema
                    require(keys <= set(schema.get("properties", {}))
                            and set(schema.get("required", [])) <= keys, "BRIDGE_INCOMPATIBLE")
                require(tool.name not in self.research or research_routes.pinned(tool), "BRIDGE_INCOMPATIBLE")
            cursor = page.nextCursor
            if cursor is None:
                break
            require(cursor and cursor not in seen and len(seen) < 50, "BRIDGE_INCOMPATIBLE")
            seen.add(cursor)
        require(self.routes.keys() | self.research.keys() <= names, "BRIDGE_INCOMPATIBLE")

    async def call(self, name, /, **arguments):
        require(name in self.routes and arguments.keys() == self.routes[name], "BRIDGE_INCOMPATIBLE")
        if self.killed:
            raise ConnectionResetError
        step(STEPS.get(name, "Asking Ghidra"), again=True)
        with checkpoint.track(name):
            report = diagnostics.current.get()
            if report is not None:
                return await report.call(self.client, name, arguments, CALL_SECONDS)
            result = await self._answer(name, arguments)
            return wire.decode_result(result)

    def _answer(self, name, arguments):
        if self.login is not None:
            self.login.said = None
        told = False

        def news():
            nonlocal told
            if name != "open_program" or self.login is None or self.login.said is None:
                return None
            if not told and server_state.CURRENT.get() is not None:   # Only a server has a log.
                told = True
                server_state.log("info", "An older Ghidra saved this program, so Ghidra converts it now, and each time it is opened. "
                                 "Saving it once with this version of Ghidra ends that.", "converting")
            step_name, count = self.login.said
            return f"Ghidra converts the program, which an older version saved. {step_name}", count

        return waiting.wait(self.client.call_tool(name, arguments=arguments), CALL_SECONDS, STEPS.get(name, "Asking Ghidra"), news)

    async def read(self, name, /, **arguments):
        """Call one research route in one of its pinned shapes. Return its research_routes.Reply."""
        require(name in self.research and research_routes.allowed(name, arguments), "BRIDGE_INCOMPATIBLE")
        step(STEPS.get(name, "Asking Ghidra"), again=True)
        result = await self._answer(name, arguments)
        return research_routes.decode(name, arguments, result, arguments["program"] in self.converted)

    async def connect(self):
        require((await self.call("server_status")).get("connected") is False, "UNEXPECTED_SESSION")
        try:
            login = await self.call("server_connect")
        except wire.ProtocolError:
            raise ReaderError(await self.login.why() if self.login else "CONNECTION_FAILED") from None
        s = self.settings
        require(login.get("status") == "connected" and login.get("host") == s.host
                and login.get("user") == s.username and type(login.get("port")) is int
                and login["port"] == s.port, "CONNECTION_FAILED")

    async def disconnect(self):
        require((await self.call("server_disconnect")).get("status") == "disconnected"
                and (await self.call("server_status")).get("connected") is False, "DISCONNECT_FAILED")


def _environment(home):
    return {
        "HOME": str(home), "TMPDIR": str(home), "JAVA_HOME": str(runtime.JDK),
        "PATH": "/opt/reader/bin:/opt/jdk/bin:/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8", "NO_PROXY": "127.0.0.1,localhost",
        "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
    }


def _command(s, home, token, port, heap_mb=HEAP_MB, processors=2):
    extra, options = s.backend(home)
    env = dict(_environment(home), **extra, GHIDRA_MCP_AUTH_TOKEN=token,
               GHIDRA_MCP_ALLOW_SCRIPTS="false", GHIDRA_MCP_BIND_ADDRESS=LOOPBACK)
    command = [
        str(runtime.JDK / "bin/java"), f"-Xmx{heap_mb}m", f"-XX:ActiveProcessorCount={max(2, processors)}",
        "-Djava.awt.headless=true", "-Djava.net.preferIPv4Stack=true",
        f"-Djava.io.tmpdir={home}", f"-Duser.home={home}", f"-Dghidra.home={runtime.GHIDRA}",
        *options, "-Dapplication.name=GhidraMCP",
        "-cp", runtime.classpath(), profile.MAIN_CLASS, "--bind", LOOPBACK, "--port", str(port),
    ]
    return command, env


async def _ready(process, port):
    deadline = asyncio.timeout(READY_SECONDS)
    report = diagnostics.current.get()
    try:
        async with deadline:
            while True:
                require(process.returncode is None, "BACKEND_FAILED")
                try:
                    _, stream = await asyncio.open_connection(LOOPBACK, port)
                except OSError:
                    await asyncio.sleep(0.2)
                else:
                    stream.close()
                    await stream.wait_closed()
                    break
    except BaseException as exc:
        if report is not None:
            if isinstance(exc, TimeoutError) and deadline.expired():
                report.failure(exc, "reader", "readiness_timeout", int(READY_SECONDS * 1000))
            else:
                report.failure(exc, "backend")
        raise
    if report is not None:
        report.update(last_success="ready")


async def _discover(upstream):
    report = diagnostics.current.get()
    if report is None:
        await asyncio.wait_for(upstream.discover(), timeout=DISCOVERY_SECONDS)
    else:
        await report.wait(upstream.discover, DISCOVERY_SECONDS, "discovery", "discovery_timeout")
        report.update(last_success="discovered")


@asynccontextmanager
async def _backend(settings, home, token, log=None, heap_mb=HEAP_MB, login=None, processors=2):
    with socket.socket() as listener:
        listener.bind((LOOPBACK, 0))
        port = listener.getsockname()[1]
    command, env = _command(settings, home, token, port, heap_mb, processors)
    login = login or LoginWatch()
    process = await asyncio.create_subprocess_exec(
        *command, env=env, cwd=runtime.GHIDRA, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL if log is None else asyncio.subprocess.PIPE,
    )
    login.process = process
    tasks = [asyncio.create_task(login.pump(process.stdout, log))]
    if log is not None:
        tasks.append(asyncio.create_task(log.pump("backend-err", process.stderr)))
    try:
        await _ready(process, port)
        yield port
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except TimeoutError:
                with suppress(ProcessLookupError):
                    process.kill()
                await process.wait()
        await _drain(tasks)


@asynccontextmanager
async def _bridge_errors(log):
    """Yield a file for the bridge's stderr: the null device, or a pipe into the private log."""
    if log is None:
        with open(os.devnull, "w") as sink:
            yield sink
        return
    loop = asyncio.get_running_loop()
    read, write = os.pipe()
    reader = asyncio.StreamReader()
    pipe, _ = await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), os.fdopen(read, "rb", 0))
    task = asyncio.create_task(log.pump("bridge-err", reader))
    sink = os.fdopen(write, "w")
    try:
        yield sink
    finally:
        sink.close()
        await _drain([task])
        pipe.close()


@asynccontextmanager
async def connected(settings, home, *, research=False, log=None, heap_mb=HEAP_MB, asked_cores="half"):
    # The full SDK is installed only inside the candidate image.
    from mcp import ClientSession, StdioServerParameters
    from mcp.client import stdio

    # For each piece of a reply, its own reader copies all that came before: 43 seconds for a list of 57 MB.
    require(hasattr(stdio, "TextReceiveStream"), "BRIDGE_INCOMPATIBLE")
    stdio.TextReceiveStream = Lines

    token = secrets.token_hex(32)
    login = LoginWatch()
    step("Starting Ghidra")
    async with _backend(settings, home, token, log, heap_mb, login, cores.plan(asked_cores, local_batch.memory_mb(), heap_mb).cores) as port:
        env = dict(_environment(home), GHIDRA_MCP_URL=f"http://{LOOPBACK}:{port}",
                   GHIDRA_MCP_PIN_URL="1", GHIDRA_MCP_REQUIRE_PROGRAM_SELECTORS="1",
                   GHIDRA_MCP_AUTH_TOKEN=token)
        params = StdioServerParameters(
            command="/opt/reader/bin/python", args=["-I", "-B", str(Path(__file__).with_name("bridge.py")), "--transport", "stdio", "--no-lazy"],
            env=env, cwd=home,
        )
        step("Starting the bridge to Ghidra and checking its tools")
        async with _bridge_errors(log) as errors:
            async with stdio.stdio_client(params, errlog=errors) as (reader, writer):
                async with ClientSession(reader, writer) as client:
                    upstream = Upstream(client, settings, research=research,
                                        home=home, heap_mb=heap_mb, login=login)
                    await _discover(upstream)
                    with diagnostics.validating():
                        await settings.start(upstream)
                    try:
                        yield upstream
                    finally:
                        with diagnostics.validating():
                            await settings.stop(upstream)
