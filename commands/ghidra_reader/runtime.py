"""Runtime identity checks for the installed candidate, with no server connection."""

import importlib.metadata
import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

from . import profile


JDK = Path("/opt/jdk")
GHIDRA = Path("/opt/ghidra")
EXTENSION = Path("/opt/reader-extension.jar")
# Compiled classes that Ghidra finds next to its own. A folder, because Ghidra does not search a single jar.
CLASSES = Path("/opt/reader-classes")
FINDER = Path(__file__).with_name("SptDataTypeReferenceFinder.java")
# Writes the class of the extension that signs in to a server, without the password that it would set there.
KEEP_LOGIN = Path(__file__).with_name("SptKeepLogin.java")
SERVER_CLASS = "com/xebyte/headless/GhidraServerManager.class"
VERSION = "1.0.0"
REPLACED = profile.ROOT / profile.REPLACED


def build_id():
    digest = (profile.ROOT / "reader-build.sha256").read_text(encoding="ascii").strip()
    profile.require(re.fullmatch(profile.DIGEST, digest), "missing build identity")
    return digest


def spt_version() -> str:
    """The version of SPT that this image belongs to. An image that somebody built without one is known by its sources."""
    try:
        text = (profile.ROOT / "spt-version").read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        text = ""
    if re.fullmatch(r"\d+\.\d+\.[\w.+-]{1,60}", text):
        return text
    return f"build {build_id()[:12]}"


def make_classes():
    """Build step. The classes also work with another Ghidra that somebody puts in later."""
    CLASSES.mkdir()
    subprocess.run([str(JDK / "bin/javac"), "-d", str(CLASSES), "-cp", _ghidra(), str(FINDER)], check=True)
    subprocess.run([str(JDK / "bin/java"), str(KEEP_LOGIN), str(EXTENSION), str(CLASSES)], check=True)


def classpath():
    for name in (f"{FINDER.stem}.class", SERVER_CLASS):
        profile.require((CLASSES / name).is_file(), "missing reader classes")
    return os.pathsep.join([str(CLASSES), _ghidra()])


def _ghidra():
    jars = [EXTENSION]
    for group in profile.GROUPS:
        members = sorted((GHIDRA / "Ghidra" / group).glob("*/lib/*.jar"))
        profile.require(members, "missing classpath group")
        jars.extend(members)
    return os.pathsep.join(str(path) for path in jars)


def doctor():
    config = profile.load(profile.DEFAULT)
    profile.require(os.getuid() != 0 and platform.machine() == "x86_64", "wrong user or platform")
    profile.require(profile.python_matches(platform.python_version(), config["python"]["version"]), "Python mismatch")
    release = profile.properties((JDK / "release").read_bytes())
    app = profile.properties((GHIDRA / "Ghidra/application.properties").read_bytes())
    extension = profile.properties(Path("/opt/extension.properties").read_bytes())
    replaced = json.loads(REPLACED.read_bytes()) if REPLACED.is_file() else None
    # A Ghidra that the user put in may differ from the one that the extension was made for. That is a warning then.
    major = profile.java_compatibility(config, app, release, extension, replaced=replaced is not None)
    profile.require(profile.digest(EXTENSION) == config["mcp"]["jar_sha256"], "extension mismatch")
    for tool in ["java", "javac", "jar"]:
        subprocess.run([str(JDK / "bin" / tool), "--version"], capture_output=True, check=True, timeout=15)
    classpath()
    packages = profile.pins(config)
    for package, (version, _) in packages.items():
        profile.require(importlib.metadata.version(package) == version, "wheel version mismatch")
    profile.require(shutil.which("bridge-mcp-ghidra") == "/opt/reader/bin/bridge-mcp-ghidra",
                    "missing bridge command")
    subprocess.run(["bridge-mcp-ghidra", "--help"], capture_output=True, check=True, timeout=30)
    return {
        "profile_sha256": profile.profile_id(config),
        "build_sha256": build_id(),
        "ghidra": config["ghidra"]["version"], "temurin": release["IMPLEMENTOR_VERSION"],
        "java_major": major, "python": platform.python_version(),
        "mcp": importlib.metadata.version("ghidra-mcp-bridge"), "wheel_count": len(packages),
        "uid": os.getuid(), "gid": os.getgid(),
        **({"replaced": replaced} if replaced else {}),
    }
