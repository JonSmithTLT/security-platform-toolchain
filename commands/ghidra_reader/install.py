"""Offline build step. Mount only the curated build context at /stage."""

import os
import platform
import subprocess
import sys
import tarfile
from pathlib import Path
from zipfile import ZipFile

from . import profile


def install(expected):
    config = profile.load(profile.DEFAULT)
    profile.require(profile.profile_id(config) == expected, "build profile changed")
    profile.require(profile.python_matches(platform.python_version(), config["python"]["version"])
                    and platform.machine() == "x86_64", "unexpected Python or machine")
    directory = Path("/stage/assets")
    inputs = profile.verify(config, directory)
    destination = Path("/opt")
    with tarfile.open(inputs["jdk"], "r:gz") as archive:
        archive.extractall(destination, filter="data")
    (destination / ("jdk-" + config["temurin"]["version"])).rename(destination / "jdk")

    with ZipFile(inputs["ghidra"]) as archive:
        for entry in archive.infolist():
            target = Path(archive.extract(entry, destination))
            if entry.external_attr >> 16 & 0o111 and target.is_file():
                target.chmod(0o755)
    (destination / f"ghidra_{config['ghidra']['version']}_PUBLIC").rename(destination / "ghidra")
    with ZipFile(inputs["extension"]) as archive:
        jar = archive.read(f"GhidraMCP/lib/GhidraMCP-{config['mcp']['version']}.jar")
        (destination / "reader-extension.jar").write_bytes(jar)
        (destination / "extension.properties").write_bytes(archive.read("GhidraMCP/extension.properties"))
    subprocess.run([sys.executable, "-I", "-m", "venv", "/opt/reader"], check=True)
    pip = ["/opt/reader/bin/python", "-I", "-m", "pip", "--isolated", "--disable-pip-version-check"]
    subprocess.run([*pip, "install", "--no-cache-dir", "--no-index", "--require-hashes",
                    "--only-binary=:all:", "--find-links", str(directory / "wheels"),
                    "-r", str(profile.lock_path(config))], check=True)
    subprocess.run([*pip, "check"], check=True)


if __name__ == "__main__":
    os.umask(0o022)
    install(sys.argv[1])
