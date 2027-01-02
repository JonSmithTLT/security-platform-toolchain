"""The address that a Git checkout came from, so that somebody else can find a commit of it."""

import os
import re
import subprocess
from urllib.parse import urlsplit, urlunsplit


def shown(address):
    """An address without what could be a password, or None if it is no address that another machine can use."""
    address = address.strip()
    if not address.isprintable() or " " in address:
        return None
    if re.fullmatch(r"(?:git@)?[\w.-]{2,}:(?!//)[^:@?#]+", address):
        return address   # git@host:path. Another name there can be a token, and one letter is a drive of Windows.
    try:
        parts = urlsplit(address)
        host = parts.hostname and parts.netloc.rpartition("@")[2]
    except ValueError:
        return None
    return urlunsplit((parts.scheme, host, parts.path, "", "")) if host and parts.scheme in ("https", "http", "ssh", "git") else None


def of(folder):
    """The origin of a checkout as Git knows it, or None."""
    clean = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    try:
        found = subprocess.run(["git", "-C", str(folder), "config", "--local", "--get", "remote.origin.url"], capture_output=True, text=True, errors="replace", env=clean, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    return shown(found.stdout) if found.returncode == 0 else None
