"""Guardrailed local-only headless server and stdio bridge modes (no Ghidra Server env)."""

from __future__ import annotations

import os
import secrets
import signal
import stat
import subprocess
import tempfile
from contextlib import suppress
from pathlib import Path
from urllib.parse import urlparse

from . import profile, runtime


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
LOOPBACK_BIND_ADDRS = frozenset({"127.0.0.1", "::1"})
FORBIDDEN_ENV_NAMES = frozenset({"SPT_GHIDRA_CONFIG", "SPT_GHIDRA_SERVER_CONFIG"})
BRIDGE_BIN = "/opt/reader/bin/bridge-mcp-ghidra"
MAX_TOKEN_BYTES = 4096


class LocalMcpError(RuntimeError):
    """Error raised when a local analyst guardrail refuses execution."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def ensure_no_server_env(environ: dict[str, str] | None = None) -> None:
    env = os.environ if environ is None else environ
    for key, value in env.items():
        if not value:
            continue
        upper = key.upper()
        if upper.startswith("GHIDRA_SERVER_") or upper in FORBIDDEN_ENV_NAMES:
            raise LocalMcpError(
                "SERVER_WRITE_FORBIDDEN",
                f"Refusing to start local analyst mode with Ghidra Server variable {key} set.",
            )


def validate_loopback_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        raise LocalMcpError("LOCAL_ENDPOINT_ONLY", "Invalid bridge URL.") from None
    if parsed.scheme not in ("http", "https"):
        raise LocalMcpError("LOCAL_ENDPOINT_ONLY", "Bridge URL scheme must be http or https.")
    if parsed.username is not None or parsed.password is not None:
        raise LocalMcpError("LOCAL_ENDPOINT_ONLY", "Bridge URL must not embed credentials.")
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise LocalMcpError(
            "LOCAL_ENDPOINT_ONLY",
            "Local bridge mode only connects to loopback hosts (127.0.0.1, localhost, ::1).",
        )
    if port is not None and not (1 <= port <= 65535):
        raise LocalMcpError("LOCAL_ENDPOINT_ONLY", "Bridge URL port must be between 1 and 65535.")
    return url


def _require_dir(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_dir():
        raise LocalMcpError("INVALID_PROJECT_DIR", f"{label} must be an existing non-symlink directory.")
    return path.resolve()


def _read_token_file(path: Path) -> str:
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise LocalMcpError("INVALID_TOKEN_FILE", "Auth token file must be a regular file.")
            raw = handle.read(MAX_TOKEN_BYTES + 1)
    except LocalMcpError:
        raise
    except (OSError, ValueError):
        raise LocalMcpError("INVALID_TOKEN_FILE", "Could not read auth token file.") from None
    if len(raw) > MAX_TOKEN_BYTES:
        raise LocalMcpError("INVALID_TOKEN_FILE", "Auth token file exceeds 4096 bytes.")
    try:
        token = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise LocalMcpError("INVALID_TOKEN_FILE", "Could not decode auth token file.") from None
    if not token or any(ord(ch) < 32 or ord(ch) == 127 for ch in token):
        raise LocalMcpError("INVALID_TOKEN_FILE", "Auth token file must contain a single printable token.")
    return token


def _write_token_file(path: Path, token: str) -> None:
    if path.is_symlink():
        raise LocalMcpError("INVALID_TOKEN_FILE", "Token output path must not be a symlink.")
    if path.exists():
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            raise LocalMcpError("INVALID_TOKEN_FILE", "Could not inspect token output path.") from None
        if not stat.S_ISREG(mode):
            raise LocalMcpError("INVALID_TOKEN_FILE", "Token output path must be a regular file.")
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".spt-token-", dir=path.parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(token + "\n")
            os.replace(tmp_name, path)
        except Exception:
            with suppress(OSError):
                os.unlink(tmp_name)
            raise
    except OSError:
        raise LocalMcpError("INVALID_TOKEN_FILE", "Could not write auth token file.") from None


def _env_token() -> str | None:
    if "GHIDRA_MCP_AUTH_TOKEN" not in os.environ:
        return None
    token = os.environ["GHIDRA_MCP_AUTH_TOKEN"].strip()
    if not token or any(ord(ch) < 32 or ord(ch) == 127 for ch in token):
        raise LocalMcpError("INVALID_ARGUMENTS", "GHIDRA_MCP_AUTH_TOKEN must not be blank or contain control chars.")
    return token


def _base_env(home: Path) -> dict[str, str]:
    # Strict allowlist: never leak GHIDRA_SERVER_* or host credentials to child processes.
    return {
        "HOME": str(home),
        "TMPDIR": str(home),
        "JAVA_HOME": str(runtime.JDK),
        "PATH": "/opt/reader/bin:/opt/jdk/bin:/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "NO_PROXY": "127.0.0.1,localhost",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _run_with_signals(command: list[str], env: dict[str, str], cwd: Path) -> int:
    process = None

    def _forward(signum, _frame):
        if process is not None and process.poll() is None:
            with suppress(ProcessLookupError):
                process.send_signal(signum)

    prev_term = signal.signal(signal.SIGTERM, _forward)
    prev_int = signal.signal(signal.SIGINT, _forward)
    try:
        process = subprocess.Popen(command, env=env, cwd=cwd)
        return process.wait()
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)


def arguments(commands) -> None:
    headless = commands.add_parser(
        "headless",
        help="run local-only Bethington headless server on a local project directory (no Ghidra Server env)",
    )
    headless.add_argument("--project-dir", type=Path, required=True, help="existing local project directory")
    headless.add_argument("--bind", default="127.0.0.1", help="bind address (loopback unless --allow-non-loopback)")
    headless.add_argument("--allow-non-loopback", action="store_true", help="allow binding outside loopback")
    headless.add_argument("--port", type=int, default=8089, help="TCP port (1024-65535)")
    headless.add_argument("--auth-token-file", type=Path, default=None, help="read auth token from file")
    headless.add_argument("--write-token-file", type=Path, default=None, help="write generated token (0600) to file")
    headless.add_argument("--allow-scripts", action="store_true", help="enable script execution on local project")
    headless.add_argument("--heap-mb", type=int, default=2048, help="JVM max heap in MiB (512-32768)")
    headless.add_argument("--max-cpu", type=int, default=2, help="processors that Java may use, default %(default)s")

    bridge = commands.add_parser(
        "bridge",
        help="run Bethington stdio MCP bridge against a loopback Ghidra endpoint (no Ghidra Server env)",
    )
    bridge.add_argument("--url", default="http://127.0.0.1:8089", help="loopback Ghidra HTTP endpoint URL")
    bridge.add_argument("--auth-token-file", type=Path, default=None, help="read auth token from file")
    bridge.add_argument("--lazy", action="store_true", help="enable lazy bridge tool loading")


def run_headless(args, home: Path) -> int:
    ensure_no_server_env()
    project_dir = _require_dir(args.project_dir, "project directory")
    if not args.bind or args.bind.startswith("-") or any(ch.isspace() for ch in args.bind):
        raise LocalMcpError("INVALID_ARGUMENTS", "Invalid --bind address.")
    if args.bind not in LOOPBACK_BIND_ADDRS and not args.allow_non_loopback:
        raise LocalMcpError(
            "LOCAL_ENDPOINT_ONLY",
            "Refusing non-loopback bind address without --allow-non-loopback.",
        )
    if not (1024 <= args.port <= 65535):
        raise LocalMcpError("INVALID_ARGUMENTS", "Port must be between 1024 and 65535.")
    if not (512 <= args.heap_mb <= 32768):
        raise LocalMcpError("INVALID_ARGUMENTS", "Heap size must be between 512 and 32768 MiB.")
    if args.max_cpu < 1:
        raise LocalMcpError("INVALID_ARGUMENTS", "max-cpu must be at least 1.")

    env_token = _env_token()
    if args.auth_token_file is not None:
        token = _read_token_file(args.auth_token_file)
    elif env_token is not None:
        token = env_token
    else:
        token = secrets.token_hex(32)
        token_out = args.write_token_file or (project_dir / ".spt-headless-token")
        _write_token_file(token_out, token)

    env = dict(
        _base_env(home),
        GHIDRA_MCP_SHARED_PROJECT_DIR=str(project_dir),
        GHIDRA_MCP_BIND_ADDRESS=args.bind,
        GHIDRA_MCP_AUTH_TOKEN=token,
        GHIDRA_MCP_ALLOW_SCRIPTS="true" if args.allow_scripts else "false",
    )
    ip_flag = "-Djava.net.preferIPv6Addresses=true" if ":" in args.bind else "-Djava.net.preferIPv4Stack=true"
    command = [
        str(runtime.JDK / "bin/java"),
        f"-Xmx{args.heap_mb}m",
        f"-XX:ActiveProcessorCount={args.max_cpu}",
        "-Djava.awt.headless=true",
        ip_flag,
        f"-Djava.io.tmpdir={home}",
        f"-Duser.home={home}",
        f"-Dghidra.home={runtime.GHIDRA}",
        "-Dapplication.name=GhidraMCP",
        "-cp",
        runtime.classpath(),
        profile.MAIN_CLASS,
        "--bind",
        args.bind,
        "--port",
        str(args.port),
    ]
    return _run_with_signals(command, env, runtime.GHIDRA)


def run_bridge(args, home: Path) -> int:
    ensure_no_server_env()
    url = validate_loopback_url(args.url)
    env = dict(
        _base_env(home),
        GHIDRA_MCP_URL=url,
        GHIDRA_MCP_PIN_URL="1",
    )
    env_token = _env_token()
    if args.auth_token_file is not None:
        env["GHIDRA_MCP_AUTH_TOKEN"] = _read_token_file(args.auth_token_file)
    elif env_token is not None:
        env["GHIDRA_MCP_AUTH_TOKEN"] = env_token

    command = [BRIDGE_BIN, "--transport", "stdio"]
    if not args.lazy:
        command.append("--no-lazy")
    return _run_with_signals(command, env, home)


def execute(home: Path, args) -> int:
    if args.task == "headless":
        return run_headless(args, home)
    if args.task == "bridge":
        return run_bridge(args, home)
    raise LocalMcpError("INVALID_ARGUMENTS", "Unknown local analyst task.")
