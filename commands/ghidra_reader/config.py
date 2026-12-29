"""File-backed server settings. Only the backend gets the remote credential."""

import contextlib
import ipaddress
import json
import os
import re
import resource
import socket
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .profile import unique


# The group that may read a login in Docker's own storage. No person or service should be in it. mcp-servers/ghidra_login.py
# and compose.yml start the reader with this group: it can then read the login, and Linux lets no other process of the same
# user look into it, because their group differs.
LOGIN_GROUP = 60999
FILES = ("server.json", "password", "ca.crt")


class ReaderError(Exception):
    """Fixed status for the outer CLI or MCP adapter."""


def require(condition, code="INCONSISTENT_RESULT"):
    if not condition:
        raise ReaderError(code)


@dataclass(frozen=True)
class Settings:
    id: str
    host: str
    port: int
    username: str = field(repr=False)
    password: str = field(repr=False)
    # None: the certificate of the server must come from an authority that the image already trusts.
    # Ghidra checks that from 12.2 on. An older one, put in by commands/ghidra_reader/replace.py, then checks nothing.
    ca: Path | None = field(repr=False)
    # Where the host is, for a name that only the machine around the container knows, such as from its /etc/hosts.
    # mcp-servers/ghidra_login.py finds it out. The certificate is still checked for the name.
    address: str | None = field(default=None, repr=False)

    def java(self):
        """Return the Java options of every launch that logs in.

        A Ghidra Server that was not started with -u, which is its default, never asks for a user name.
        The client then logs in with the name of its operating system user, so Java gets the account's.
        """
        return [f"-Duser.name={self.username}", *self.names(), *self.trust()]

    def names(self):
        """Return the Java option that tells where the host is, if only the settings know that.

        Java then reads this file in place of asking the network, so a name that the container finds by itself goes first."""
        if self.address is None:
            return []
        with contextlib.suppress(OSError):
            socket.getaddrinfo(self.host, None, socket.AF_INET)
            return []
        file = Path(tempfile.gettempdir()) / "spt-server-hosts"
        new = file.with_name(f"{file.name}-{os.getpid()}")
        new.write_text(f"127.0.0.1 localhost {socket.gethostname()}\n{self.address} {self.host}\n", encoding="ascii")
        os.replace(new, file)
        return [f"-Djdk.net.hosts.file={file}"]

    def trust(self):
        """Return the Java option that names the only certificates to trust, if the settings have any."""
        return [f"-Dghidra.cacerts={self.ca}"] if self.ca else []

    def backend(self, home):
        """Return the extra environment and the Java options with which the backend reaches this server."""
        shared = home / "projects"
        shared.mkdir()
        return dict(GHIDRA_SERVER_HOST=self.host, GHIDRA_SERVER_PORT=str(self.port), GHIDRA_SERVER_USER=self.username,
                    GHIDRA_SERVER_PASSWORD=self.password, GHIDRA_MCP_SHARED_PROJECT_DIR=str(shared)), \
            self.java()

    async def start(self, upstream):
        await upstream.connect()

    async def stop(self, upstream):
        await upstream.disconnect()


def _text(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 8192, "CONFIG_INVALID")
    return path.read_text(encoding="utf-8")


def no_core_dumps():
    """Keep the password out of core dumps, also in every child process. Another process of the same user can cause a
    crash, and the dump can end up where that user reads it. The limit 1 also stops a dump that the kernel hands to a
    program, which 0 does not."""
    limit = 1 if resource.getrlimit(resource.RLIMIT_CORE)[1] else 0
    resource.setrlimit(resource.RLIMIT_CORE, (limit, limit))


def _private(directory):
    """Refuse a password that other users can read, and settings that they can change to have it sent elsewhere."""
    def shared(path):
        info = path.lstat()
        return info.st_mode & (0o007 if info.st_gid == LOGIN_GROUP else 0o077)

    folder = shared(directory)
    if not folder:
        return
    for name in FILES:
        if os.path.lexists(directory / name):
            require(not shared(directory / name) & (0o066 if name == "password" else 0o022), "PASSWORD_EXPOSED")
    require(not folder & 0o022, "PASSWORD_EXPOSED")


def store(text, directory=Path("/run/spt")):
    """Check a login that arrives as JSON and keep it for LOGIN_GROUP. Runs as root of a container, without capabilities."""
    try:
        data = json.loads(text, object_pairs_hook=unique)
        require(type(data) is dict and set(data) == set(FILES), "CONFIG_INVALID")
        require(all(isinstance(value, str) or name == "ca.crt" and value is None for name, value in data.items()),
                "CONFIG_INVALID")
        with tempfile.TemporaryDirectory(prefix="login-") as place:
            _write(data, Path(place))
            load(Path(place))
        os.chown(directory, -1, os.getegid())
        directory.chmod(0o750)
        _write(data, directory)
    except (OSError, ValueError, TypeError, RecursionError):
        raise ReaderError("CONFIG_INVALID") from None


def _write(data, directory):
    for name, value in data.items():
        if value is None:
            (directory / name).unlink(missing_ok=True)
            continue
        new = directory / (name + ".new")
        new.unlink(missing_ok=True)
        with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440), "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o440)
            stream.write(value)
        os.replace(new, directory / name)


def _host(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 253:
        return False
    if re.fullmatch(r"[0-9.]+", name):
        return _ipv4(name)
    # No underscore: Java accepts no certificate for a name with one, whatever the certificate says.
    label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    return all(re.fullmatch(label, part) for part in name.removesuffix(".").split("."))


def _ipv4(text):
    return str(ipaddress.IPv4Address(text)) == text


def load(directory=Path("/run/spt")):
    try:
        _private(directory)
        data = json.loads(_text(directory / "server.json"), object_pairs_hook=unique)
        require(type(data) is dict and set(data) - {"address"} == {"id", "host", "port", "username"}, "CONFIG_INVALID")
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", data["id"]), "CONFIG_INVALID")
        require(_host(data["host"]) and type(data["port"]) is int and 1 <= data["port"] <= 65533,
                "CONFIG_INVALID")
        require("address" not in data or _ipv4(data["address"]), "CONFIG_INVALID")
        user = data["username"]
        require(isinstance(user, str) and user and user.isprintable() and user == user.strip(),
                "CONFIG_INVALID")
        password = _text(directory / "password").removesuffix("\n")
        require(password and password.isprintable(), "CONFIG_INVALID")
        ca = directory / "ca.crt"
        if not os.path.lexists(ca):
            ca = None
        else:
            require(stat.S_ISREG(ca.lstat().st_mode) and ca.stat().st_size, "CONFIG_INVALID")
        return Settings(**data, password=password, ca=ca)
    except (OSError, ValueError, TypeError, RecursionError):
        raise ReaderError("CONFIG_INVALID") from None
