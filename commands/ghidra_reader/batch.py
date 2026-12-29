"""Read import metadata for one small local program in a disposable Ghidra project."""

import hashlib
import os
import re
import signal
import stat
import subprocess
import tempfile
from contextlib import suppress
from pathlib import Path


class BatchError(RuntimeError):
    """A fixed diagnostic that can be returned without echoing the program or logs."""


LIMIT = 16 * 1024 * 1024
SCRIPT = Path(__file__).with_name("SptDescribe.java")


def _read(path):
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise BatchError("expected a regular file")
            data = source.read(LIMIT + 1)
    except (OSError, ValueError):
        raise BatchError("expected a readable regular file") from None
    if not data or len(data) > LIMIT:
        raise BatchError("expected a nonempty program of at most 16 MiB")
    return data


def _import(root, target, report):
    scripts = root / "scripts"
    scripts.mkdir()
    (scripts / SCRIPT.name).write_bytes(SCRIPT.read_bytes())
    project = root / "project"
    project.mkdir()
    command = [
        "/opt/ghidra/support/analyzeHeadless", str(project), "LocalImport",
        "-import", str(target), "-noanalysis", "-max-cpu", "1", "-deleteProject",
        "-scriptPath", str(scripts), "-postScript", SCRIPT.name, str(report),
    ]
    env = {
        "GHIDRA_HOME": "/opt/ghidra", "JAVA_HOME": "/opt/jdk",
        "PATH": "/opt/jdk/bin:/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
        "HOME": os.environ.get("HOME") or str(root), "TMPDIR": str(root),
        "JAVA_TOOL_OPTIONS": f"-Duser.home={root} -Djava.io.tmpdir={root}",
    }
    with subprocess.Popen(
        command, cwd=root, env=env, start_new_session=True, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as child:
        try:
            status = child.wait(timeout=90)
        except subprocess.TimeoutExpired:
            # The launcher can start a separate JVM. Stop the entire group before cleanup.
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            raise BatchError("Ghidra import timed out") from None
    if status != 0:
        raise BatchError("Ghidra import failed")


def is_packed(file):
    """Whether this is a program that Ghidra packed into one file. Ghidra too looks at the ending first."""
    return Path(file).suffix.lower() == ".gzf"


def staged_name(name):
    """The name for our copy of this file. Ghidra unpacks no file whose name is long or has a character that its own can't have."""
    if not is_packed(name):
        return name
    return re.sub(r"[^\w .()\[\]~=@+-]", "_", Path(name).stem, flags=re.ASCII)[:60] + ".gzf"


def program_name(name):
    """The name that Ghidra gives to the program of this file. It leaves out the ending of a packed one."""
    return Path(staged_name(name)).stem if is_packed(name) else name


def noted(digest):
    """The digest of the binary that Ghidra noted at the import, or None. Without one Ghidra says "unknown"."""
    return digest.lower() if digest and re.fullmatch("[0-9a-fA-F]{64}", digest) else None


def _metadata(report, name, expected_sha256):
    if not report.is_file():
        raise BatchError("Ghidra did not report an imported program")
    with report.open("rb") as stream:
        raw = stream.read(1025)
    fields = raw.decode("utf-8").splitlines()
    if len(raw) > 1024 or not raw.endswith(b"\n") or len(fields) != 5:
        raise BatchError("expected exactly one complete import record")
    imported, digest, processor, count, timed_out = fields
    packed = {}
    if is_packed(name):
        # The digest is the one of the binary that the program was made from, if Ghidra has it. So keep the one of the file too.
        if not imported.strip():
            raise BatchError("invalid Ghidra import metadata")
        packed = {"packed": {"name": name, "sha256": expected_sha256}}
    elif imported != name or digest.lower() != expected_sha256:
        raise BatchError("imported program identity mismatch")
    if (not processor.strip() or not processor.isprintable() or not count.isascii() or not count.isdigit()
            or timed_out not in ("true", "false")):
        raise BatchError("invalid Ghidra import metadata")
    return {
        "name": imported, "sha256": noted(digest), "processor": processor,
        "function_count": int(count), "analysis": "disabled", **packed,
    }, timed_out == "true"


def describe(path: Path) -> dict:
    """Use the image's fixed script with automatic analysis off. Run with networking disabled."""
    data = _read(path)
    try:
        with tempfile.TemporaryDirectory(prefix="spt-import-", dir="/tmp") as scratch:
            root = Path(scratch)
            target = root / "input" / staged_name(path.name)
            target.parent.mkdir()
            target.write_bytes(data)
            report = root / "import.txt"
            _import(root, target, report)
            # Analysis is off here, so it cannot time out.
            return _metadata(report, path.name, hashlib.sha256(data).hexdigest())[0]
    except (OSError, ValueError):
        raise BatchError("cannot stage or read Ghidra import metadata") from None
