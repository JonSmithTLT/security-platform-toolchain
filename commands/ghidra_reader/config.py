"""File-backed server settings. Only the backend gets the remote credential."""

import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .profile import unique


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
    ca: Path | None = field(repr=False)

    def java(self):
        """Return the Java options of every launch that logs in.

        A Ghidra Server that was not started with -u, which is its default, never asks for a user name.
        The client then logs in with the name of its operating system user, so Java gets the account's.
        """
        return [f"-Duser.name={self.username}", *self.trust()]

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


def _host(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 253:
        return False
    if re.fullmatch(r"[0-9.]+", name):
        return str(ipaddress.IPv4Address(name)) == name
    label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    return all(re.fullmatch(label, part) for part in name.split("."))


def load(directory=Path("/run/spt")):
    try:
        data = json.loads(_text(directory / "server.json"), object_pairs_hook=unique)
        require(type(data) is dict and set(data) == {"id", "host", "port", "username"}, "CONFIG_INVALID")
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", data["id"]), "CONFIG_INVALID")
        require(_host(data["host"]) and type(data["port"]) is int and 1 <= data["port"] <= 65533,
                "CONFIG_INVALID")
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
