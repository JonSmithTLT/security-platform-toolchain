"""Source analysis, gcov coverage collection, and fixture packaging for Rocky 8 Native."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import cores  # noqa: E402


DEFAULT_CLANG_TIDY_CHECKS = "-*,clang-analyzer-*,cert-*,bugprone-*"
CHECKS_RE = re.compile(r"^[A-Za-z0-9_.*,-]+$")
TEMPLATES_DIR = Path("/opt/spt/harness-templates")
TEMPLATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HARNESS_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
RESERVED_HARNESS_NAMES = frozenset({"file.txt", "smoke.log"})
SOURCE_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx"})
MAX_HARNESS_SOURCE_BYTES = 1024 * 1024
MAX_LOG_ECHO_BYTES = 256 * 1024
GCOV_VERSION_SECONDS = 60
SYSTEM_GCOV = Path("/usr/bin/gcov")
SYSTEM_GCOV_STAMP = "A8"
TOOLSETS_DIR = Path("/opt/rh")
# First word of GCC coverage files, as stored on little-endian x86-64.
GCOV_MAGIC = {".gcno": b"oncg", ".gcda": b"adcg"}

CLANG_TIDY_DIAGNOSTIC_RE = re.compile(r":\d+:\d+:\s+(?:warning|(?:fatal )?error):")
# What clang-tidy prints before and after the diagnostics of a file.
# The start of a line, so that neither a warning nor a quoted line of the source counts.
CLANG_TIDY_ERROR_RE = re.compile(r"^(?:\S.*?:\d+:\d+: )?(?:fatal )?error: (?!.*-warnings-as-errors\]$)(.+?)(?: \[[\w.,-]+\])?$", re.M)
NO_DATABASE_RE = re.compile(r"^Error while trying to load a compilation database", re.M)
CLANG_COULD_NOT_READ_RE = re.compile(r"^Found compiler error\(s\)\.$", re.M)
CLANG_TIDY_COUNT_RE = re.compile(r"\d+ (?:warning|error)s? |Suppressed \d+ |Use -|Error while |Found compiler error")

# With these, cppcheck gives up on a file, or on one way to compile it, and says nothing about the rest. It still exits 0.
CPPCHECK_GAVE_UP = frozenset({"syntaxError", "unknownMacro", "preprocessorErrorDirective", "internalAstError",
                              "internalError", "cppcheckError", "cppcheckLimit", "instantiationError"})
# A compiler of the image can say which macros it sets by itself. These of its options change them.
COMPILER_FOLDERS = (Path("/usr"), Path("/opt"))
MACRO_OPTION_RE = re.compile(r"-(?:std=|m|O|ansi$|pthread$|fopenmp$|f(?:no-)?(?:pic|PIC|pie|PIE|exceptions|rtti)$|f(?:un)?signed-char$|ffast-math$|fsanitize=|-target=)")
GCC, NEWEST_GCC = Path("/usr/bin/gcc"), Path("/opt/rh/gcc-toolset-16/root/usr/bin/gcc")
COMPILER_LAUNCHERS = frozenset({"env", "ccache", "sccache", "distcc", "icecc", "time", "nice"})
# The next word belongs to them, and can look like an option of its own.
OPTIONS_WITH_A_WORD = frozenset({"-o", "-MF", "-MT", "-MQ", "-include-pch", "-mllvm", "-arch", "--param", "-Xlinker",
                                 "-Xassembler", "-Xpreprocessor", "-T", "-L", "-l", "-z", "-u", "-isysroot", "--sysroot", "-imultilib"})
PLAIN_MACRO_RE = re.compile(r"#define (\w+)(?: ([\w.+-]*))?")
CPPCHECK_BAILED_RE = re.compile(r"^Bailing out from checking (.+?) since there was an internal error", re.M)
CPPCHECK_SEVERITY_MAP = {
    "error": "high",
    "warning": "medium",
    "style": "info",
    "performance": "low",
    "portability": "low",
    "information": "info",
}

TEMPLATE_ENGINE_MAP = {
    "unit-derived": "unit",
    "unit-sanitized": "unit",
    "libfuzzer-c": "libfuzzer",
    "afl-c": "afl",
}

SUPPORTED_ROCKY8_TEMPLATES = frozenset({"unit-derived", "unit-sanitized"})
# Sanitizers a template's build.sh compiles in, recorded in the harness manifest.
TEMPLATE_SANITIZERS = {"unit-sanitized": ("address", "undefined")}
# LeakSanitizer relies on ptrace, which a host can forbid in these locked-down containers,
# and a smoke must fail on any UBSan report rather than continue past it.
SANITIZER_SMOKE_ENV = {"ASAN_OPTIONS": "detect_leaks=0", "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"}


class Stopped(BaseException):
    """Raised in the middle of the work when a signal, such as Ctrl+C or docker stop, asks the job to end."""


STOP_GRACE_SECONDS = 5
# What a compiler or a checker can take for one large C++ file.
JOB_BYTES = 1 << 30


def _running_in_session(session: int) -> list[int]:
    """The processes of a session that still run."""
    found = []
    for stat in Path("/proc").glob("[0-9]*/stat"):
        with contextlib.suppress(OSError):  # it ended just now
            # The name before the last ")" can hold anything. Then come the state, the parent, the group and the session.
            state, _parent, _group, its_session = stat.read_text(errors="replace").rpartition(")")[2].split()[:4]
            if int(its_session) == session and state not in "ZX":
                found.append(int(stat.parent.name))
    return found


def _end(child: subprocess.Popen) -> None:
    """End a tool that has a session of its own, with all that it started.

    A killed build tool leaves its compilers running, and they would go on writing to the log. Ninja gives each one a
    process group of its own, so they are looked up by their session."""
    with contextlib.suppress(ProcessLookupError):
        os.killpg(child.pid, signal.SIGTERM)
    with contextlib.suppress(subprocess.TimeoutExpired):
        child.wait(STOP_GRACE_SECONDS)
    until = time.monotonic() + STOP_GRACE_SECONDS
    while (left := _running_in_session(child.pid)) and time.monotonic() < until:
        for pid in left:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        time.sleep(0.02)


def run_step(command: list[str], *, timeout: float | None = None, **options) -> int:
    """Run a tool and return its exit code. If this job is stopped or the time is over, all that the tool started ends too."""
    with subprocess.Popen(command, start_new_session=True, **options) as child:
        try:
            return child.wait(timeout)
        except BaseException:
            _end(child)
            raise


def run_side_by_side(commands: list[list[str]], folder: Path, jobs: int, *, timeout: float | None = None, **options):
    """Run several commands, up to jobs at once. Yield (number, exit code, output) of each one that ends, in any order.

    The outputs are files in folder until then. At the end of the time, or when this job is stopped, the commands that
    still run end, and those that ended before still count."""
    until = None if timeout is None else time.monotonic() + timeout
    waiting, running = deque(enumerate(commands)), {}
    try:
        while waiting or running:
            while waiting and len(running) < jobs:
                number, command = waiting.popleft()
                path = folder / f"output-{number}.txt"
                with path.open("wb") as output:
                    running[number] = (subprocess.Popen(command, start_new_session=True, stdout=output,
                                                        stderr=subprocess.STDOUT, **options), path)
            ended = [number for number, (child, _) in running.items() if child.poll() is not None]
            for number in ended:
                child, path = running.pop(number)
                text = path.read_text(encoding="utf-8", errors="surrogateescape")
                path.unlink()
                yield number, child.returncode, text
            if until is not None and time.monotonic() >= until and (waiting or running):
                raise subprocess.TimeoutExpired(commands[0], timeout)
            if not ended:
                time.sleep(0.02)
    finally:
        for child, _ in running.values():
            _end(child)


def usable_jobs(wanted: str = "all") -> int:
    """How many jobs to run at once: a number as asked, or all or half of the cores of this container that its memory allows."""
    if wanted not in ("all", "half"):
        return int(wanted)
    usable, _ = cores.usable_cpus()
    jobs = usable if wanted == "all" else max(1, usable // 2)
    free = cores.memory().get("free")
    return max(1, min(jobs, free // JOB_BYTES if free is not None else jobs))


class CoverageMissingError(ValueError):
    """Raised when no usable .gcda coverage measurements were generated."""


class AnalysisFailedError(ValueError):
    """Raised when a tool failed, ran out of time or was stopped. It carries what the tools had found by then."""

    def __init__(self, message: str, summary: dict, findings: list[dict]) -> None:
        super().__init__(message)
        self.summary = summary
        self.findings = findings


class AnalysisIncompleteError(AnalysisFailedError):
    """Raised when required build inputs (compile_commands.json) are missing."""


# How far a tool says it is, from the last of these in its output: Ninja, CTest, cppcheck and clang-tidy.
PROGRESS_RE = re.compile(
    rb"^(?:\[([0-9]{1,6})/([0-9]{1,6})\] | *([0-9]{1,6})/([0-9]{1,6}) Test |([0-9]{1,6})/([0-9]{1,6}) files checked )", re.MULTILINE)


class Steps:
    """Says on stderr which step of a job runs, and now and then how far it is.

    It is for the person who waits. The output of the tools themselves goes to the log."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.ended = threading.Event()
        self.thread: threading.Thread | None = None
        self.output: Path | None = None
        self.offset = 0
        self.started = 0.0
        self.next = 0.0
        self.count = ""

    def say(self, text: str) -> None:
        try:
            print(text.encode("ascii", "backslashreplace").decode(), file=sys.stderr, flush=True)
        except (OSError, ValueError):  # nobody reads it
            pass

    def plan(self, *names: str) -> None:
        """The steps to come. Only a screen shows them."""

    def begin(self, text: str, output: Path | None = None, name: str = "") -> None:
        """Start the next step. output is the file that its tool writes to. name is what a screen calls the step."""
        with self.lock:
            self.output, self.offset, self.count = output, 0, ""
            if output is not None and output.is_file():
                self.offset = output.stat().st_size
            self.started, self.next = time.monotonic(), 5.0
        self.say(text)

    def at(self, done: int, total: int, what: str) -> None:
        """How far a step is that has no tool to say so."""
        self.count = f"{done:,} of {total:,} {what}"

    def came_of(self, text: str, good: bool = True) -> None:
        """What a step found or made. Only a screen shows it, because the summary says it too."""

    def _count(self) -> str:
        if self.output is None or not self.output.is_file():
            return self.count
        with self.output.open("rb") as stream:
            stream.seek(max(self.offset, self.output.stat().st_size - 65536))
            found = PROGRESS_RE.findall(stream.read())
        if found:  # a tool can write more than this between two of its counts, so keep the last one
            done, total = [int(number) for number in found[-1] if number]
            self.count = f"{done:,} of {total:,}"
        return self.count

    def _watch(self) -> None:
        while not self.ended.wait(1):
            with self.lock:
                passed = time.monotonic() - self.started
                try:
                    count = self._count()
                except OSError:
                    count = self.count
                if passed < self.next:
                    continue
                self.next = passed + (5 if passed < 60 else 30) - 0.5
            self.say(f"  {int(passed) // 60}:{int(passed) % 60:02d}  {count or 'at work'}")

    def __enter__(self) -> Steps:
        self.started, self.next = time.monotonic(), 5.0
        self.thread = threading.Thread(target=self._watch, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.ended.set()
        if self.thread is not None:
            self.thread.join()


def _clean_env(scratch_dir: Path) -> dict[str, str]:
    return {
        "HOME": str(scratch_dir),
        "TMPDIR": str(scratch_dir),
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LC_ALL": "C",
    }


def detect_compilers(build_dir: Path) -> dict[str, dict[str, str]]:
    """Return the C and C++ compilers CMake identified when it configured build_dir."""
    compilers: dict[str, dict[str, str]] = {}
    for language in ("C", "CXX"):
        for found in build_dir.glob(f"CMakeFiles/*/CMake{language}Compiler.cmake"):
            text = found.read_text(encoding="utf-8", errors="replace")
            values = dict(re.findall(rf'^set\(CMAKE_{language}_(COMPILER(?:_ID|_VERSION)?) "(.*)"\)$', text, re.M))
            compilers[language] = {
                "path": values.get("COMPILER", ""),
                "id": values.get("COMPILER_ID", ""),
                "version": values.get("COMPILER_VERSION", ""),
            }
    return compilers


def toolset_install_dir(compilers: dict[str, dict[str, str]]) -> Path | None:
    """Return the GCC directory whose C++ headers match a gcc-toolset build."""
    compiler = compilers.get("CXX") or compilers.get("C") or {}
    # Go by version, not path: the project may name a wrapper, a launcher or a symbolic link.
    major = compiler.get("version", "").split(".")[0]
    install_dir = TOOLSETS_DIR / f"gcc-toolset-{major}/root/usr/lib/gcc/x86_64-redhat-linux/{major}"
    return install_dir if compiler.get("id") == "GNU" and install_dir.is_dir() else None


def count_object_compilers(build_dir: Path) -> dict[str, int]:
    """Count built objects by the compiler that each one names in its .comment section."""
    objects = sorted(str(p) for p in build_dir.rglob("*.o") if p.is_file() and not p.is_symlink())
    counts: dict[str, int] = {}
    with tempfile.TemporaryDirectory(prefix="spt-objects-") as scratch:
        for start in range(0, len(objects), 500):
            proc = subprocess.run(
                ["readelf", "-p", ".comment", *objects[start:start + 500]], env=_clean_env(Path(scratch)),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, errors="replace", check=False,
            )
            for name, version in re.findall(r"^ +\[ *[0-9a-f]+\] +(GCC: \(.*?\)|clang version) ([\d.]+)",
                                            proc.stdout, re.M):
                key = f"{'Clang' if name.startswith('clang') else 'GNU'} {version}"
                counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def _is_excluded(path: Path, source_root: Path, exclude_dirs: tuple[Path, ...]) -> bool:
    rel = path.relative_to(source_root)
    if ".git" in rel.parts:
        return True
    if exclude_dirs:
        resolved = path.resolve()
        for ex in exclude_dirs:
            try:
                resolved.relative_to(ex.resolve())
                return True
            except ValueError:
                continue
        return False
    return "build" in rel.parts


def _walk_files(root: Path, on_error, skip=lambda folder: False) -> list[Path]:
    """List the files below root, without the folders to skip. on_error gets each folder that cannot be read."""
    found = []
    for folder, folders, names in os.walk(root, onerror=on_error):
        folders[:] = [name for name in folders if not skip(Path(folder, name))]
        found += [Path(folder, name) for name in names]
    return sorted(found)


def _collect_source_files(
    source_root: Path,
    *,
    exclude_dirs: tuple[Path, ...] = (),
) -> list[Path]:
    def fail(error):
        raise error

    all_files: list[Path] = []
    for path in _walk_files(source_root, fail, lambda folder: _is_excluded(folder, source_root, exclude_dirs)):
        if path.is_symlink() or not path.is_file():
            continue
        if _is_excluded(path, source_root, exclude_dirs):
            continue
        if path.suffix.lower() in SOURCE_SUFFIXES:
            all_files.append(path)
    return all_files


def _close_cppcheck_xml(path: Path) -> None:
    """Make a report that cppcheck could not finish readable. It keeps every finding that was written in full."""
    data = path.read_bytes() if path.is_file() else b""
    try:
        ET.fromstring(data)
        return
    except ET.ParseError:
        pass
    end = data.rfind(b"</error>")
    head = (data[:end] + b"</error>\n    " if end >= 0 else
            b'<?xml version="1.0" encoding="UTF-8"?>\n<results version="2">\n    <errors>\n    ')
    path.write_bytes(head + b"</errors>\n</results>\n")


def _cppcheck_files_done(output: str) -> int:
    """How many files cppcheck says it has checked. It says so after each one, if there are several."""
    counts = re.findall(r"^(\d+)/\d+ files checked ", output, re.M)
    return int(counts[-1]) if counts else 0


def parse_cppcheck_xml(xml_path: Path, source_root: Path | None = None) -> list[dict]:
    if not xml_path.is_file():
        return []
    tree = ET.parse(xml_path)
    root = tree.getroot()
    findings: list[dict] = []
    for idx, elem in enumerate(root.findall("./errors/error"), start=1):
        rule_id = elem.get("id", "cppcheck")
        raw_sev = elem.get("severity", "information").lower()
        severity = CPPCHECK_SEVERITY_MAP.get(raw_sev, "info")
        message = elem.get("msg", "") or elem.get("verbose", "") or rule_id
        finding: dict = {
            "id": f"cppcheck-{rule_id}-{idx}",
            "title": f"{rule_id}: {message}"[:200],
            "severity": severity,
            "rule_id": rule_id,
            "message": message,
        }
        loc = elem.find("location")
        if loc is not None and loc.get("file"):
            file_str = loc.get("file", "")
            if source_root is not None:
                candidate = Path(file_str)
                resolved_base = source_root.resolve()
                resolved_file = candidate.resolve() if candidate.is_absolute() else (resolved_base / candidate).resolve()
                try:
                    file_str = resolved_file.relative_to(resolved_base).as_posix()
                except ValueError:
                    pass
            location: dict = {"file": file_str}
            line_attr = loc.get("line")
            if line_attr and line_attr.isascii() and line_attr.isdigit() and int(line_attr) >= 1:
                location["line_start"] = int(line_attr)
            col_attr = loc.get("column")
            if col_attr and col_attr.isascii() and col_attr.isdigit() and int(col_attr) >= 0:
                location["col_start"] = int(col_attr)
            finding["location"] = location
        findings.append(finding)
    return findings


def _join_cppcheck_xml(path: Path, reports: list[Path]) -> None:
    """Write the findings of all reports in one, by file and line. Several jobs find them in another order each time."""
    def place(error):
        first = error.find("location")
        where = first.attrib if first is not None else {}
        return (where.get("file", ""), *(int(where.get(name) or 0) for name in ("line", "column")), error.get("id", ""), error.get("msg", ""))

    trees = [ET.parse(report) for report in reports]
    errors = trees[0].getroot().find("errors")
    # Two runs can read the same header.
    found = {ET.tostring(error).strip(): error for tree in trees for error in tree.getroot().iterfind("./errors/error")}
    errors[:] = sorted(found.values(), key=place)
    trees[0].write(path, encoding="utf-8", xml_declaration=True)


def _gave_up(findings: list[dict], said: str, source_root: Path) -> list[dict]:
    """The places where cppcheck stopped reading, each once. A place in a header counts for the files that include it.

    Of some, it speaks only in what it prints, and not in its report. Those have no line."""
    places = {(item.get("location", {}).get("file", ""), item.get("location", {}).get("line_start", 0), item["rule_id"])
              for item in findings if item["rule_id"] in CPPCHECK_GAVE_UP}
    for name in CPPCHECK_BAILED_RE.findall(said):
        path = Path(name)
        places.add((str(path.relative_to(source_root.resolve())) if path.is_relative_to(source_root.resolve()) else name, 0, "internalError"))
    return [{"file": file, "line": line, "rule_id": rule} for file, line, rule in sorted(places)]


def not_in_full(summary: dict) -> str:
    """Say which files the tools did not check in full, or nothing if there are none."""
    return "; ".join(said + files for said, files in (
        ("cppcheck gave up in ", _some_files(summary, "cppcheck_not_in_full")),
        ("clang-tidy could not read ", _some_files(summary, "clang_tidy_not_in_full", " outside compile_commands.json"))) if files)


def clang_tidy_failed(summary: dict, message: str) -> str:
    """Say in which files clang-tidy failed, or nothing if there are none or the message has them."""
    files = _some_files(summary, "clang_tidy_failed")
    return f"clang-tidy failed in {files}" if files and files not in message else ""


def _some_files(summary: dict, name: str, where: str = "") -> str:
    """The number of files in this list of the summary, with the first of them, or nothing if it is empty."""
    files = sorted({item["file"] or "a file that it does not name" for item in summary.get(name, [])})
    more = f" and {len(files) - 3:,} more, see {name} in job-report.json" if len(files) > 3 else ""
    return f"{len(files):,} {'file' if len(files) == 1 else 'files'}{where}: {', '.join(files[:3])}{more}" if files else ""


def _printable(text: str) -> str:
    """Text in which a byte that is not UTF-8 stands as its number, so that it fits in a report."""
    return os.fsencode(text).decode("utf-8", "backslashreplace")


def _find_compile_commands(source_root: Path, compile_db_dir: Path | None) -> tuple[Path | None, str]:
    """Return the folder of the first compile database that names a file of the project, or the reason for none."""
    # For a file that the database does not name, clang-tidy guesses: it takes the flags of a similar name.
    if compile_db_dir is not None:
        candidates = [compile_db_dir / "compile_commands.json"]
    else:
        candidates = [source_root / "compile_commands.json", *sorted(source_root.rglob("compile_commands.json"))]
    state, unclear = "missing", None
    for path in candidates:
        if path.is_file() and not path.is_symlink():
            entries = _read_compile_commands(path)
            if entries is None:
                unclear = unclear or path.parent
            elif any(_is_below(source_root, path.parent, entry) for entry in entries):
                return path.parent, "present"
            elif state != "other_paths":
                state = "other_paths" if entries else "empty"
    if unclear and state != "other_paths":
        return unclear, "present"
    return None, state


def _read_compile_commands(path: Path) -> list[dict] | None:
    """Read a compile database. None means that only clang-tidy can judge it: it accepts more than JSON."""
    text = path.read_text(encoding="utf-8-sig", errors="surrogateescape")
    try:
        entries = json.loads(text) if text.strip() else []
    except ValueError:
        try:  # A comma after the last entry is common in a file that a script joined.
            entries = json.loads(re.sub(r",(\s*[\]}])", r"\1", text))
        except ValueError:
            return None
    if not isinstance(entries, list) or not all(isinstance(entry, dict) and isinstance(entry.get("file"), str)
                                                for entry in entries):
        return None
    return entries


def _is_below(source_root: Path, folder: Path, entry: dict) -> bool:
    path = os.path.join(folder, str(entry.get("directory", "")), entry["file"])
    return os.path.isfile(path) and Path(path).resolve().is_relative_to(source_root.resolve())


def _own_macros(words: tuple[str, ...], language: str, env: dict[str, str]) -> dict[str, str]:
    """The macros that a compiler sets by itself, such as __linux__. Without them cppcheck skips the code that needs one."""
    path = Path(shutil.which(words[0]) or GCC).resolve() if "\0" not in words[0] else GCC
    if not any(path.is_relative_to(folder) for folder in COMPILER_FOLDERS):
        path = GCC   # Never run a program of the project for this.
    # The compiler can be one that this image does not have, and its options unknown to the others.
    for command in ([path, *words[1:]], [NEWEST_GCC, *(word for word in words[1:] if word.startswith("-std="))], [path], [GCC]):
        with contextlib.suppress(OSError, ValueError, subprocess.TimeoutExpired):
            found = subprocess.run([*map(str, command), "-dM", "-E", "-x", language, os.devnull], env=env, text=True, errors="replace",
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False)
            # A type in words, or a text, decides no #if.
            macros = {match[1]: match[2] or "" for match in map(PLAIN_MACRO_RE.fullmatch, found.stdout.splitlines()) if match}
            if found.returncode == 0 and macros:
                return macros
    return {}


TEXT_RE = re.compile(r"""(["'])(?:\\.|(?!\1)[^\\])*\1""")   # of C


def _words(entry: dict) -> list[str]:
    """The words of a compile command from the compiler on, with those of its response files. None left: not readable."""
    words, command = entry.get("arguments"), entry.get("command")
    if not (isinstance(words, list) and words):
        try:
            words = shlex.split(command) if isinstance(command, str) else []
        except ValueError:
            return []
    if not all(isinstance(word, str) for word in words):
        return []
    while words and (os.path.basename(words[0]) in COMPILER_LAUNCHERS or re.match(r"\w+=", words[0])):
        words = words[1:]
    found = []
    for word in words:
        if word.startswith("@"):
            with contextlib.suppress(OSError, ValueError):
                found += shlex.split(Path(entry["directory"], word[1:]).read_text(encoding="utf-8"))
                continue
        if word != "-Xclang":   # Only says that the next word is for a part of Clang.
            found.append(word)
    return found


class _Flags(NamedTuple):
    """What cppcheck needs from a compile command."""

    decide: list[str]   # the compiler, and the options that change its own macros
    language: str
    macros: dict[str, str | None]   # None: undefined
    folders: list[str]   # for headers
    forced: list[str]   # files that the compiler reads first


def _flags(entry: dict) -> _Flags | None:
    """Read the compile command of an entry, whose directory is a full path. None: it has none that can be read."""
    words = _words(entry)
    if not words:
        return None
    language = "c" if entry["file"].endswith(".c") else "c++"
    decide, macros, folders, forced = words[:1], {}, [], []
    rest = iter(words[1:])
    for word in rest:
        if word == "-target":
            decide.append(f"--target={next(rest, '')}")
            continue
        if word in OPTIONS_WITH_A_WORD:
            next(rest, "")
            continue
        for option in ("-isystem", "-idirafter", "-iquote", "-include", "-imacros", "-I", "-D", "-U", "-x"):
            if word.startswith(option):
                value = word[len(option):] or next(rest, "")
                name, equals, text = value.partition("=")
                name = "".join(name.split())   # MAX(a, b)
                if option == "-x":
                    language = value if value in ("c", "c++") else language
                elif option in ("-D", "-U"):
                    macros.pop(name, None)
                    macros[name] = None if option == "-U" else text if equals else "1"
                elif option in ("-include", "-imacros"):
                    forced.append(value)
                else:
                    folders.append(os.path.normpath(os.path.join(entry["directory"], value)))
                break
        else:
            if MACRO_OPTION_RE.match(word):
                decide.append(word)
    # Like the compiler, look for these in the folder where it runs, and then in those for headers.
    places = [[path for folder in (entry["directory"], *folders) if os.path.isfile(path := os.path.join(folder, name))] for name in forced]
    return _Flags(decide, language, macros, folders, [os.path.normpath(found[0]) for found in places if found])


def _cppcheck_runs(db_dir: Path | None, sources: list[Path], scratch: Path, env: dict[str, str]):
    """Return the runs of cppcheck, each with its files, its number of steps and its options, and the files without flags.

    cppcheck 2.4 knows only -I, -D, -U and -std in a compile database, and reads quotes in its own way. So each command
    is written again. A file that the compiler includes by itself is an option for a whole run."""
    wanted = {str(path.resolve()): path for path in sources}
    groups: dict[tuple[str, ...], list[dict]] = {}
    known: dict[tuple, dict[str, str]] = {}
    named = set()
    for entry in db_dir and _read_compile_commands(db_dir / "compile_commands.json") or []:
        folder = os.path.join(db_dir.resolve(), str(entry.get("directory", "")))
        if "\0" in folder + entry["file"]:
            continue
        path = os.path.realpath(os.path.join(folder, entry["file"]))
        # JSON cannot hold a name that is not UTF-8, which is not printable for Python. The list of files can.
        if path not in wanted or not (flags := _flags({**entry, "directory": folder})):
            continue
        decide, language, macros, folders, forced = flags
        key = (*decide, language)
        if key not in known:
            known[key] = _own_macros(tuple(decide), language, env)
        command = ["cc", *(word for word in decide if word.startswith("-std="))]
        for name, value in {**{name: value for name, value in known[key].items() if name not in macros}, **macros}.items():
            # cppcheck 2.4 cuts a value at a semicolon. In a text or a character, its number says the same.
            text = TEXT_RE.sub(lambda found: found[0].replace(";", "\\073"), value or "")
            escaped = text.replace("\\", "\\\\").replace('"', '\\"')
            command.append(f"-U{name}" if value is None else f'-D{name}="{escaped}"' if escaped else f"-D{name}=")
        command += [f'-I"{include}"' for include in folders]
        entry = {"directory": folder, "file": path, "command": " ".join([*command, "-c", "file"])}
        if not all(text.isprintable() for text in (*entry.values(), *forced)):
            continue
        groups.setdefault(tuple(forced), []).append(entry)
        named.add(path)
    runs = []
    for number, (forced, entries) in enumerate(groups.items()):
        database = scratch / f"database-{number}" / "compile_commands.json"
        database.parent.mkdir()
        database.write_text(json.dumps(entries), encoding="utf-8")
        runs.append(({entry["file"] for entry in entries}, len(entries), [f"--project={database}", *(f"--include={path}" for path in forced)]))
    without = [path for path in wanted if path not in named]
    if without:
        file_list = scratch / "sources.txt"
        file_list.write_bytes(b"".join(os.fsencode(path) + b"\n" for path in without))
        runs.append((set(without), len(without), [f"--file-list={file_list}"]))
    return runs, without


def _compile_folders(db_dir: Path) -> dict[str, set[str]]:
    """Map each file in a compile database to the folders where it is compiled."""
    folders: dict[str, set[str]] = {}
    for entry in _read_compile_commands(db_dir / "compile_commands.json") or []:
        folder = os.path.join(db_dir, str(entry.get("directory", "")))
        if "\0" in folder + entry["file"]:
            continue
        folders.setdefault(os.path.realpath(os.path.join(folder, entry["file"])), set()).add(folder)
    return folders


def _new_clang_tidy_lines(text: str, seen: set[str], folder: str) -> str:
    """Leave out the diagnostics in seen, with their notes, and add the others to it.

    Each file has its own run of clang-tidy, so a problem in a header comes back with every file that includes it.
    clang-tidy can name a file from the folder where it is compiled, and two folders can have a file of one name."""
    kept = []
    new = True
    for line in text.splitlines(keepends=True):
        if CLANG_TIDY_DIAGNOSTIC_RE.search(line):
            diagnostic = os.path.normpath(os.path.join(folder, line))
            new = diagnostic not in seen
            seen.add(diagnostic)
        elif CLANG_TIDY_COUNT_RE.match(line):
            new = True
        if new:
            kept.append(line)
    return "".join(kept)


def _echo_bounded(path: Path, log) -> None:
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        data = handle.read(MAX_LOG_ECHO_BYTES + 1)
    if len(data) > MAX_LOG_ECHO_BYTES:
        log.write(data[:MAX_LOG_ECHO_BYTES])
        print("\n[... output truncated in log; see raw artifact ...]", file=log, flush=True)
    elif data:
        log.write(data)


def run_source_analysis(
    source_root: Path,
    compile_db_dir: Path | None,
    raw_dir: Path,
    log,
    *,
    require_compile_commands: bool = True,
    checks: str = DEFAULT_CLANG_TIDY_CHECKS,
    exclude_dirs: tuple[Path, ...] = (),
    gcc_install_dir: Path | None = None,
    steps: Steps | None = None,
    timeout: float = 0,
    jobs: int = 1,
) -> tuple[dict, list[dict]]:
    """Run cppcheck and clang-tidy, each for at most timeout seconds (0: no limit). What they found until then is kept.

    Both check up to jobs files at once."""
    if not checks or not CHECKS_RE.fullmatch(checks):
        raise ValueError("invalid --checks expression")

    raw_dir.mkdir(parents=True, exist_ok=True)
    cppcheck_xml = raw_dir / "cppcheck.xml"
    clang_tidy_txt = raw_dir / "clang-tidy.txt"

    sources = _collect_source_files(source_root, exclude_dirs=exclude_dirs)
    db_dir, compile_commands = _find_compile_commands(source_root, compile_db_dir)
    late: list[str] = []
    stopped = False
    cppcheck_files = clang_tidy_files = 0
    with tempfile.TemporaryDirectory(prefix="spt-analysis-") as scratch:
        env = _clean_env(Path(scratch))
        cpp_exit: int | None = 0
        cppcheck_status = "ran"
        print(f"--- cppcheck ({len(sources)} files) ---", file=log, flush=True)
        if not sources:
            if steps is not None:
                steps.begin("There are no source files to check.", name="Check with cppcheck")
                steps.came_of("no files")
            cppcheck_xml.write_text('<?xml version="1.0" encoding="UTF-8"?>\n<results version="2"><errors/></results>\n', encoding="utf-8")
        # With the flags that the project compiles a file with, cppcheck knows its headers and macros. For a file that
        # the database does not name it has to guess them.
        runs, without = _cppcheck_runs(db_dir, sources, Path(scratch), env)
        until = time.monotonic() + timeout
        reports: list[Path] = []
        finished: set[str] = set()
        said = ""
        for files, count, given in runs:
            if cpp_exit != 0:
                break
            what = ", without compile flags" if given[0].startswith("--file-list") else ""
            report, cppcheck_txt = (Path(scratch) / f"cppcheck-{len(reports)}.{suffix}" for suffix in ("xml", "txt"))
            if steps is not None:
                steps.begin(f"Checking {len(files):,} source {'file' if len(files) == 1 else 'files'} with cppcheck{what}.", cppcheck_txt,
                            name="Check with cppcheck" if not reports else
                            "Check the rest with cppcheck" if what else "Check more with cppcheck")
            # Without a folder for its notes, cppcheck leaves out what it finds across files when it runs several jobs.
            notes = Path(tempfile.mkdtemp(dir=scratch))
            cpp_exit = None
            with cppcheck_txt.open("w", encoding="utf-8") as cpp_out:
                try:
                    cpp_exit = run_step(
                        [
                            "cppcheck",
                            "--enable=warning,style,performance,portability",
                            "--xml",
                            "--xml-version=2",
                            "--suppress=missingIncludeSystem",
                            f"--cppcheck-build-dir={notes}",
                            f"-j{jobs}",
                            *given,
                            f"--output-file={report}",
                        ],
                        cwd=source_root,
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=cpp_out,
                        stderr=subprocess.STDOUT,
                        timeout=max(0.0, until - time.monotonic()) if timeout else None,
                    )
                except (subprocess.TimeoutExpired, Stopped) as end:
                    stopped = isinstance(end, Stopped)
            cpp_text = cppcheck_txt.read_text(encoding="utf-8", errors="replace")
            # It repeats all macros of each file, which are hundreds.
            log.write(re.sub(r"^(Checking .+?): \w.*\.\.\.$", r"\1 with its macros ...", cpp_text, flags=re.M))
            said += cpp_text
            if cpp_exit == 0:
                finished |= files
                cppcheck_files, done = len(finished), len(files)
            else:   # A file that is compiled twice counts twice in what cppcheck says.
                done = max(0, _cppcheck_files_done(cpp_text) - (count - len(files)))
                cppcheck_files += done
            cppcheck_status = ("ran" if cpp_exit == 0 else f"exit_{cpp_exit}" if cpp_exit is not None else
                               "stopped" if stopped else "timeout")
            if cpp_exit != 0:
                _close_cppcheck_xml(report)
            if report.is_file():
                reports.append(report)
            if steps is not None:
                its = parse_cppcheck_xml(report, source_root)
                steps.came_of(f"{len(its):,} finding{'s'[:len(its) != 1]} in {done:,} of {len(files):,} files",
                              good=cpp_exit == 0 and not _gave_up(its, cpp_text, source_root))
        if reports:
            _join_cppcheck_xml(cppcheck_xml, reports)
        if cpp_exit is None:
            late.append(f"cppcheck after {cppcheck_files:,} of {len(sources):,} files")
            print("cppcheck was stopped" if stopped else "cppcheck reached --analysis-timeout", file=log, flush=True)
        findings = parse_cppcheck_xml(cppcheck_xml, source_root)
        gave_up = _gave_up(findings, said, source_root)

        clang_tidy_status = f"skipped_{compile_commands}_compile_commands"
        reason = {
            "empty": "compile_commands.json is empty",
            "other_paths": f"compile_commands.json names no file in {source_root}; make it with the project at that path",
        }.get(compile_commands, "compile_commands.json not found")
        clang_tidy_exit: int | None = None
        clang_tidy_count = 0
        # The files that clang-tidy could not read, with the first reason: those of the build, and the others.
        failed: dict[str, str] = {}
        unread: dict[str, str] = {}
        completeness = "complete"

        if cpp_exit != 0 or not cppcheck_xml.is_file() or gave_up:
            completeness = "partial"

        if db_dir is None:
            completeness = "incomplete" if require_compile_commands else "partial"
            print(
                f"{reason}; clang-tidy skipped (completeness={completeness})",
                file=log,
                flush=True,
            )
        elif stopped:
            clang_tidy_status = "skipped_stopped"
        elif not sources:
            clang_tidy_status = "skipped_no_sources"
            completeness = "partial"
        else:
            print(f"--- clang-tidy ({len(sources)} files) ---", file=log, flush=True)
            if steps is not None:
                steps.begin(f"Checking {len(sources):,} source files with clang-tidy.", name="Check with clang-tidy")
            command = [
                "clang-tidy",
                "-p",
                str(db_dir),
                f"-checks={checks}",
                # Clang otherwise reads the C++ headers named in its own configuration file.
                *([f"--extra-arg=--gcc-install-dir={gcc_install_dir}"] if gcc_install_dir else []),
            ]
            # One run for each file: clang-tidy prints what it found at its end, for all its files together.
            clang_tidy_exit = 0
            clang_tidy_status = "ran"
            seen: set[str] = set()
            folders = _compile_folders(db_dir)
            # A project can have several builds. clang-tidy uses the flags of one, but the files of all count as built.
            built = set(folders)
            for path in source_root.rglob("compile_commands.json") if compile_db_dir is None else ():
                with contextlib.suppress(OSError):   # clang-tidy does not need this one.
                    if path.is_file() and not path.is_symlink():
                        built.update(_compile_folders(path.parent))
            done: dict[int, tuple[int, str]] = {}

            def write(tidy_out, number: int) -> None:
                """Files come in their order in the report, whichever ended first."""
                path, text = sources[number].resolve(), done[number][1]
                tidy_out.write(f"[{number + 1}/{len(sources)}] Processing file {path}.\n")
                # A file that is compiled in no folder, or in several, has only its own path to tell it apart.
                known = folders.get(str(path), set())
                tidy_out.write(_new_clang_tidy_lines(text, seen, next(iter(known)) if len(known) == 1 else str(path)))
                tidy_out.flush()
                done[number] = done[number][0], ""

            with clang_tidy_txt.open("w", encoding="utf-8", errors="surrogateescape") as tidy_out:
                following = 0
                try:
                    with contextlib.closing(run_side_by_side(
                        [[*command, str(path.resolve())] for path in sources], Path(scratch), jobs,
                        timeout=timeout or None, cwd=source_root, env=env, stdin=subprocess.DEVNULL,
                    )) as runs:
                        for number, code, text in runs:
                            done[number] = code, text
                            if steps is not None:
                                steps.at(len(done), len(sources), "files")
                            while following in done:
                                write(tidy_out, following)
                                following += 1
                            name = _printable(os.path.relpath(sources[number], source_root))
                            error = CLANG_TIDY_ERROR_RE.search(text)
                            told = _printable(error[1]) if error else f"exit code {code}"
                            no_database = NO_DATABASE_RE.search(text)
                            # Code for another system, or a part of another file, is no fault of the project. Without
                            # a list of what the build compiles, or for any other failure, nothing tells that.
                            if (code == 1 and not no_database and CLANG_COULD_NOT_READ_RE.search(text)
                                    and built and str(sources[number].resolve()) not in built):
                                unread[name] = told
                                continue
                            if code != 0:
                                failed[name] = told
                                clang_tidy_exit = code
                            if no_database:
                                # clang-tidy then goes on without any flags and exits 0.
                                clang_tidy_status = "bad_compile_commands"
                                if require_compile_commands:
                                    break
                            elif code != 0 and clang_tidy_status != "bad_compile_commands":
                                clang_tidy_status = f"exit_{code}"
                except (subprocess.TimeoutExpired, Stopped) as end:
                    stopped = isinstance(end, Stopped)
                    clang_tidy_status, clang_tidy_exit = "stopped" if stopped else "timeout", None
                    late.append(f"clang-tidy after {len(done):,} of {len(sources):,} files")
                    print("clang-tidy was stopped" if stopped else "clang-tidy reached --analysis-timeout",
                          file=log, flush=True)
                for number in sorted(number for number in done if number >= following):
                    write(tidy_out, number)
            clang_tidy_files = len(done)
            clang_tidy_count = len(seen)
            if clang_tidy_status != "ran" or unread:
                completeness = "partial"
            if steps is not None:
                steps.came_of(f"{clang_tidy_count:,} warning{'s'[:clang_tidy_count != 1]} in {clang_tidy_files:,} of {len(sources):,} files",
                              good=clang_tidy_status == "ran" and not unread)
            _echo_bounded(clang_tidy_txt, log)

    summary = {
        "schema_version": "1.0.0",
        "completeness": completeness,
        "sources_scanned": cppcheck_files,
        "sources_total": len(sources),
        "sources_truncated": cppcheck_files < len(sources) or bool(late),
        "timeout_seconds": timeout,
        "jobs": jobs,
        "cppcheck": cppcheck_status,
        "cppcheck_exit_code": cpp_exit,
        "cppcheck_files": cppcheck_files,
        "cppcheck_findings": len(findings),
        "cppcheck_files_without_flags": len(without),
        "cppcheck_not_in_full": gave_up,
        "compile_commands": compile_commands,
        "clang_tidy": clang_tidy_status,
        "clang_tidy_exit_code": clang_tidy_exit,
        "clang_tidy_files": clang_tidy_files,
        "clang_tidy_diagnostics": clang_tidy_count,
        "clang_tidy_failed": [{"file": file, "reason": failed[file]} for file in sorted(failed)],
        "clang_tidy_not_in_full": [{"file": file, "reason": unread[file]} for file in sorted(unread)],
    }
    names = [os.path.relpath(path, source_root.resolve()) for path in without]
    (raw_dir / "analysis-summary.json").write_text(
        json.dumps({**summary, "cppcheck_names_without_flags": names}, indent=2) + "\n", encoding="utf-8")

    missing = f"{reason}; pass --allow-missing-compile-commands for cppcheck-only analysis"
    if late:
        raise AnalysisFailedError(
            (f"the job was asked to end, which stopped {' and '.join(late)}. What was found until then is in the results"
             if stopped else
             f"the time limit of {timeout:g} s stopped {' and '.join(late)}. What was found until then is in the results. "
             "For more time, set --analysis-timeout SECONDS, which counts for each of the two tools")
            + (f". Also, {missing}" if db_dir is None and require_compile_commands else ""),
            summary, findings,
        )
    if cpp_exit != 0 or not cppcheck_xml.is_file():
        raise AnalysisFailedError(f"cppcheck failed with exit code {cpp_exit}", summary, findings)
    if db_dir is None and require_compile_commands:
        raise AnalysisIncompleteError(missing, summary, findings)
    if clang_tidy_status == "bad_compile_commands" and require_compile_commands:
        raise AnalysisFailedError(f"clang-tidy cannot read {db_dir / 'compile_commands.json'}", summary, findings)
    if clang_tidy_exit is not None and clang_tidy_exit != 0:
        raise AnalysisFailedError(f"clang-tidy failed with exit code {clang_tidy_exit} in {_some_files(summary, 'clang_tidy_failed')}", summary, findings)
    return summary, findings


def parse_gcov(data: bytes, compressed: bool) -> tuple[str | None, dict[str, dict[int, int]]]:
    """Parse the output of gcov -i into (the compiler's working directory, {source: {line: hits}})."""
    # Each function has its own entry for a line, such as every instance of a template. Their sum is the
    # count that gcov prints beside the source. This output needs no source, unlike the annotated one.
    files: dict[str, dict[int, int]] = {}
    if compressed:  # GCC 9 and later write JSON, and only they record the directory.
        document = json.loads(gzip.decompress(data).decode("utf-8", "surrogateescape"))
        for item in document["files"]:
            lines = files.setdefault(item["file"], {})
            for line in item["lines"]:
                lines[line["line_number"]] = lines.get(line["line_number"], 0) + line["count"]
        return document.get("current_working_directory"), files
    lines = {}
    for row in data.decode("utf-8", "surrogateescape").split("\n"):
        kind, _, value = row.partition(":")
        if kind == "file":
            lines = files.setdefault(value, {})
        elif kind == "lcount":
            number, count = value.split(",")[:2]
            lines[int(number)] = lines.get(int(number), 0) + int(count)
    return None, files


def _may_have_line(path: Path, number: int) -> bool:
    """Tell whether a file is long enough. One that cannot be read may be."""
    try:
        with path.open("rb") as handle:
            return sum(1 for _ in handle) >= number
    except OSError:
        return True


def _find_covered_source(name: str, directory: str | None, gcda: Path, root: Path, last_line: int) -> Path | None:
    """Find a source as the compiler named it. root is the resolved source root."""
    # A file with too few lines is another one. Do not guess where a project was before it moved: a source
    # that is not found shows in the report, and counts beside the wrong source do not.
    # os.path.isfile also says no for a path that this user may not read, such as one in /root.
    if os.path.isabs(name) or directory and os.path.isabs(directory):
        path = Path(directory or "/", name)
        return path.resolve() if os.path.isfile(path) and _may_have_line(path, last_line) else None
    # GCC 8 does not record where it ran. Make usually runs it in the object's folder or in one above it.
    # Later versions can record a relative folder, with -ffile-prefix-map. Then it is known up to its start.
    name = os.path.join(directory or "", name)
    for folder in gcda.resolve().parents:
        if not folder.is_relative_to(root):
            break
        if os.path.isfile(folder / name) and _may_have_line(folder / name, last_line):
            return (folder / name).resolve()
    return None


def _write_lcov(path: Path, aggregated: dict[str, dict[int, int]]) -> None:
    out_lines: list[str] = []
    for rel_path in sorted(aggregated):
        line_map = aggregated[rel_path]
        hits = sum(1 for count in line_map.values() if count > 0)
        total = len(line_map)
        out_lines.append("TN:")
        out_lines.append(f"SF:{rel_path}")
        for lineno in sorted(line_map):
            out_lines.append(f"DA:{lineno},{line_map[lineno]}")
        out_lines.append(f"LF:{total}")
        out_lines.append(f"LH:{hits}")
        out_lines.append("end_of_record")
    path.write_text("\n".join(out_lines) + ("\n" if out_lines else ""), encoding="utf-8")


def _gcov_tools() -> dict[str, tuple[str, str]]:
    """Map the GCC major version in a coverage stamp to (gcov path, gcov version)."""
    tools: dict[str, tuple[str, str]] = {}
    for path in (SYSTEM_GCOV, *sorted(TOOLSETS_DIR.glob("gcc-toolset-*/root/usr/bin/gcov"))):
        if not path.is_file():
            continue
        proc = subprocess.run(
            [str(path), "--version"], env=_clean_env(Path(tempfile.gettempdir())), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, text=True, timeout=GCOV_VERSION_SECONDS, check=False,
        )
        match = re.match(r"gcov \(.*?\) ((\d+)\.\d+\.\d+)", proc.stdout)
        if match is not None:
            major = int(match[2])
            tools[f"{chr(ord('A') + major // 10)}{major % 10}"] = (str(path), match[1])
    return tools


def _coverage_stamp(path: Path) -> str | None:
    """Read the version stamp of a .gcno or .gcda file, for example "A85R" (GCC 8.5) or "B62 " (16.2)."""
    if not path.is_file():
        return None
    with path.open("rb") as handle:
        header = handle.read(8)
    # GCC 8.5 leaves an empty note beside a precompiled header.
    if len(header) != 8 or header[:4] != GCOV_MAGIC[path.suffix]:
        return None
    return header[:3:-1].decode("ascii", "replace")


def _select_gcov(gcda: Path, tools: dict[str, tuple[str, str]]) -> tuple[str, str]:
    # gcov only warns about another version's files. It can then exit 0 without
    # any lines or crash, so choose by the stamp that the compiler wrote.
    note, data = _coverage_stamp(gcda.with_suffix(".gcno")), _coverage_stamp(gcda)
    if note and data and note != data:
        raise CoverageMissingError(f"{gcda.name} and its .gcno come from different compiler versions")
    stamp = data or note
    if stamp is None:
        return tools.get(SYSTEM_GCOV_STAMP, (str(SYSTEM_GCOV), "unknown"))  # Let gcov report the damage.
    if stamp[:2] not in tools:
        available = ", ".join(version for _, version in tools.values()) or "none"
        raise CoverageMissingError(
            f"no matching gcov for {gcda.name} (version stamp {stamp!r}); available gcov versions: {available}"
        )
    return tools[stamp[:2]]


def require_one_compiler(build_dir: Path) -> None:
    """Refuse coverage of a build whose instrumented code comes from several GCC versions."""
    # A program linked from two versions' objects can drop the counts of one without a message. Other
    # programs may still have written the same .gcda files, so a missing file cannot reveal every loss.
    examples: dict[str, str] = {}
    for gcno in sorted(build_dir.rglob("*.gcno")):
        # CMake's own compiler probes are never run.
        if not gcno.is_symlink() and not any(part.startswith("CompilerId") for part in gcno.parts):
            stamp = _coverage_stamp(gcno)
            if stamp is not None:
                examples.setdefault(stamp[:2], gcno.name)
    if len(examples) > 1:
        raise CoverageMissingError(
            f"the build mixes compiler versions ({', '.join(examples.values())}), which can lose coverage counts; "
            "build all instrumented C and C++ code with the same compiler version"
        )


def _write_cobertura(path: Path, aggregated: dict[str, dict[int, int]]) -> None:
    """Write Cobertura XML, which Jenkins and GitLab read. The counts are for lines only, without branches."""
    def rates(line_maps):
        valid = sum(len(line_map) for line_map in line_maps)
        covered = sum(1 for line_map in line_maps for count in line_map.values() if count > 0)
        return covered, valid, {"line-rate": f"{covered / valid:.4f}" if valid else "0", "branch-rate": "0",
                                "complexity": "0"}

    def clean(text):  # XML 1.0 cannot hold control characters, which a file name can.
        return re.sub(r"[\x00-\x1f\ufffe\uffff]", "\ufffd", text)

    covered, valid, attributes = rates(aggregated.values())
    root = ET.Element("coverage", {
        **attributes, "lines-covered": str(covered), "lines-valid": str(valid), "branches-covered": "0",
        "branches-valid": "0", "version": "spt-native-ci", "timestamp": str(int(time.time()))})
    ET.SubElement(ET.SubElement(root, "sources"), "source").text = "."
    packages = ET.SubElement(root, "packages")
    folders: dict[str, list[str]] = {}
    for rel_path in sorted(aggregated):
        folders.setdefault(os.path.dirname(rel_path), []).append(rel_path)
    for folder, paths in sorted(folders.items()):
        package = ET.SubElement(packages, "package", {
            "name": clean(folder.replace("/", ".")), **rates([aggregated[rel_path] for rel_path in paths])[2]})
        classes = ET.SubElement(package, "classes")
        for rel_path in paths:
            item = ET.SubElement(classes, "class", {
                "name": clean(os.path.basename(rel_path)), "filename": clean(rel_path),
                **rates([aggregated[rel_path]])[2]})
            ET.SubElement(item, "methods")
            lines = ET.SubElement(item, "lines")
            for lineno, count in sorted(aggregated[rel_path].items()):
                ET.SubElement(lines, "line", number=str(lineno), hits=str(count), branch="false")
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def collect_gcov_coverage(
    search_root: Path, source_root: Path, raw_dir: Path, log, steps: Steps | None = None
) -> dict:
    raw_dir.mkdir(parents=True, exist_ok=True)
    not_read: dict[str, str] = {}

    def cannot_read(error, folder=None):
        not_read[str(folder or error.filename)] = error.strerror

    gcda_files, notes = [], []
    for path in _walk_files(search_root, cannot_read):
        if path.suffix in (".gcda", ".gcno"):
            try:
                if stat.S_ISREG(path.lstat().st_mode):
                    (gcda_files if path.suffix == ".gcda" else notes).append(path)
            except OSError as error:  # Its folder can be listed but not entered.
                cannot_read(error, path.parent)
    for folder, reason in not_read.items():
        print(f"cannot read {folder}: {reason}", file=log, flush=True)
    if not gcda_files:
        reason = f"; cannot read {min(not_read)}" if not_read else ""
        raise CoverageMissingError(
            f"no .gcda coverage measurements found; enable --coverage instrumentation{reason}")

    # The compiler writes a note for each file that it instruments, and only a program that ran writes counts.
    # An empty note, as of a precompiled header, and the notes of CMake's own compiler test say nothing.
    measured = {path.with_suffix("") for path in gcda_files}
    not_run = sorted(path.relative_to(search_root).as_posix().encode("utf-8", "replace").decode() for path in notes
                     if path.with_suffix("") not in measured
                     and not any(part.startswith("CompilerId") for part in path.parts)
                     and os.access(path, os.R_OK) and _coverage_stamp(path))
    if not_run:
        print(f"compiled for coverage but never run, so not in the numbers: {', '.join(not_run)}", file=log, flush=True)

    print(f"--- gcov ({len(gcda_files)} .gcda files) ---", file=log, flush=True)
    if steps is not None:
        steps.begin(f"Reading the coverage of {len(gcda_files):,} object files with gcov.", name="Read the coverage")
    aggregated: dict[str, dict[int, int]] = {}
    not_found: set[str] = set()
    records: list[tuple[Path, str | None, str, dict[int, int]]] = []
    resolved_root = source_root.resolve()
    failed_count = 0
    for gcda in gcda_files:
        if gcda.with_suffix(".gcno").is_symlink():
            raise CoverageMissingError(f"refusing symlinked coverage note for {gcda.name}")
    tools = _gcov_tools()
    selected = [_select_gcov(gcda, tools) for gcda in gcda_files]
    gcov_versions = sorted({version for _, version in selected})
    print(f"gcov versions: {', '.join(gcov_versions)}", file=log, flush=True)
    with tempfile.TemporaryDirectory(prefix="spt-gcov-") as gcov_tmp:
        tmp_root = Path(gcov_tmp)
        env = _clean_env(tmp_root)
        for idx, (gcda, (gcov, _)) in enumerate(zip(gcda_files, selected)):
            # Isolate each gcov invocation so shared headers never overwrite prior .gcov outputs.
            if steps is not None:
                steps.at(idx, len(gcda_files), "object files")
            run_dir = tmp_root / f"gcda-{idx}"
            run_dir.mkdir()
            proc = subprocess.run(
                [gcov, "-i", str(gcda.resolve())],
                cwd=run_dir,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                check=False,
            )
            if proc.returncode != 0:
                failed_count += 1
                print(f"gcov exited {proc.returncode} for {gcda.name}", file=log, flush=True)
                continue
            for gcov_file in sorted(run_dir.iterdir()):
                directory, files = parse_gcov(gcov_file.read_bytes(), gcov_file.suffix == ".gz")
                records += [(gcda, directory, name, line_map) for name, line_map in files.items()
                            if line_map and not name.startswith(("/usr/", "<"))]

    if failed_count > 0:
        raise CoverageMissingError(f"gcov failed for {failed_count} of {len(gcda_files)} .gcda files")

    for gcda, directory, name, line_map in records:
        found = _find_covered_source(name, directory, gcda, resolved_root, max(line_map))
        if found is not None and not found.is_relative_to(resolved_root):
            continue
        rel_path = "" if found is None else found.relative_to(resolved_root).as_posix()
        if not rel_path.isprintable() or not rel_path:  # The reports cannot hold a name with control characters.
            not_found.add(os.path.join(directory or "", name).encode("utf-8", "replace").decode())
            continue
        bucket = aggregated.setdefault(rel_path, {})
        for lineno, count in line_map.items():
            bucket[lineno] = max(bucket.get(lineno, 0), count)

    if not_found:
        print(f"no source file for the counts of: {', '.join(sorted(not_found))}", file=log, flush=True)

    file_records: list[dict] = []
    total_hit = 0
    total_missed = 0
    for rel_path in sorted(aggregated):
        line_map = aggregated[rel_path]
        hit_lines = sorted(ln for ln, count in line_map.items() if count > 0)
        missed_lines = sorted(ln for ln, count in line_map.items() if count == 0)
        hit = len(hit_lines)
        missed = len(missed_lines)
        total = hit + missed
        total_hit += hit
        total_missed += missed
        file_records.append({
            "path": rel_path,
            "lines_hit": hit,
            "lines_missed": missed,
            "lines_total": total,
            "line_rate": round(hit / total, 4) if total else 0.0,
            "hit_lines": hit_lines,
            "missed_lines": missed_lines,
        })

    grand_total = total_hit + total_missed
    if grand_total == 0:
        reason = f"; {len(not_found)} sources were not found, such as {min(not_found)}" if not_found else ""
        raise CoverageMissingError(f"gcov produced zero executable line records under source root{reason}")

    coverage_doc = {
        "schema_version": "1.0.0",
        "gcov_versions": gcov_versions,
        "gcda_count": len(gcda_files),
        "summary": {
            "lines_hit": total_hit,
            "lines_missed": total_missed,
            "lines_total": grand_total,
            "line_rate": round(total_hit / grand_total, 4),
        },
        "sources_not_found": sorted(not_found),
        "objects_never_run": not_run,
        "files": file_records,
    }
    if steps is not None:
        steps.came_of(f"{total_hit:,} of {grand_total:,} lines ran")
    (raw_dir / "coverage.json").write_text(json.dumps(coverage_doc, indent=2) + "\n", encoding="utf-8")
    _write_lcov(raw_dir / "coverage.info", aggregated)
    _write_cobertura(raw_dir / "coverage.xml", aggregated)

    return {
        "gcov_versions": gcov_versions,
        "gcda_count": len(gcda_files),
        "lines_hit": total_hit,
        "lines_missed": total_missed,
        "lines_total": grand_total,
        "line_rate": coverage_doc["summary"]["line_rate"],
        "files": len(file_records),
        "sources_not_found": len(not_found),
        "folders_not_read": len(not_read),
        "objects_never_run": len(not_run),
    }


def _read_regular_file(path: Path, max_bytes: int, label: str) -> bytes:
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError(f"{label} must be a regular non-symlink file")
            data = handle.read(max_bytes + 1)
    except ValueError:
        raise
    except (OSError, ValueError):
        raise ValueError(f"{label} is not a readable regular file") from None
    if not data or len(data) > max_bytes:
        raise ValueError(f"{label} must be nonempty and at most {max_bytes} bytes")
    return data


def _add_deterministic_tree(tar: tarfile.TarFile, base_dir: Path, arc_prefix: str) -> None:
    for path in sorted(base_dir.rglob("*")):
        if path.is_symlink():
            continue
        rel = path.relative_to(base_dir).as_posix()
        info = tar.gettarinfo(str(path), arcname=f"{arc_prefix}/{rel}")
        info.mtime = 0
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        if path.is_dir():
            info.mode = 0o755
            tar.addfile(info)
        elif path.is_file():
            is_exec = bool(info.mode & 0o111) or path.suffix == ".sh"
            info.mode = 0o755 if is_exec else 0o644
            with path.open("rb") as handle:
                tar.addfile(info, handle)


def _hash_regular_file(path: Path) -> str:
    digest = hashlib.sha256()
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("fixture build output must be a regular file")
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def package_fixture(
    template: str,
    harness_name: str,
    raw_dir: Path,
    normalized_dir: Path,
    log,
    *,
    from_workspace: bool = False,
    workspace: Path = Path("/workspace"),
    smoke: bool = False,
    templates_dir: Path = TEMPLATES_DIR,
    allowed_templates: frozenset[str] = SUPPORTED_ROCKY8_TEMPLATES,
) -> dict:
    if not TEMPLATE_NAME_RE.fullmatch(template) or template in (".", ".."):
        raise ValueError("invalid --template name")
    if template not in allowed_templates:
        raise ValueError(f"unsupported template for Rocky 8 Native: {template}")
    if not HARNESS_NAME_RE.fullmatch(harness_name) or harness_name in (".", ".."):
        raise ValueError("invalid --name harness identifier")
    if harness_name in RESERVED_HARNESS_NAMES:
        raise ValueError(f"reserved --name not allowed: {harness_name}")
    if templates_dir.is_symlink() or not templates_dir.is_dir():
        raise ValueError("templates directory unavailable")
    src_template = templates_dir / template
    if src_template.is_symlink() or not src_template.is_dir():
        raise ValueError(f"harness template not found: {template}")
    build_script = src_template / "build.sh"
    if build_script.is_symlink() or not build_script.is_file():
        raise ValueError(f"harness template has no build.sh: {template}")

    raw_dir.mkdir(parents=True, exist_ok=True)
    normalized_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="spt-fixture-") as scratch:
        root = Path(scratch)
        os.chmod(root, 0o700)
        generated = root / "generated"
        build_dir = root / "build"
        shutil.copytree(src_template, generated, symlinks=True)
        for item in generated.rglob("*"):
            if item.is_symlink():
                raise ValueError("template directory must not contain symlinks")
        for script_file in generated.glob("*.sh"):
            if script_file.is_file():
                script_file.chmod(0o755)
        build_dir.mkdir(mode=0o700)

        if from_workspace:
            ws_source = _read_regular_file(workspace / "harness.c", MAX_HARNESS_SOURCE_BYTES, "workspace harness.c")
            (generated / "harness.c").write_bytes(ws_source)

        env = {
            **_clean_env(root),
            "HARNESS_NAME": harness_name,
            "HARNESS_WORK_DIR": str(generated),
            "HARNESS_BUILD_DIR": str(build_dir),
        }
        print(f"--- build fixture ({template} -> {harness_name}) ---", file=log, flush=True)
        build_proc = subprocess.run(
            ["bash", str(generated / "build.sh")],
            cwd=generated,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
        if build_proc.returncode != 0:
            raise ValueError(f"fixture build failed with exit code {build_proc.returncode}")

        binary = build_dir / harness_name
        if binary.is_symlink() or not binary.is_file():
            raise ValueError("fixture build did not produce the expected binary")
        binary_sha = _hash_regular_file(binary)

        file_info = subprocess.run(
            ["file", harness_name],
            cwd=build_dir,
            env=_clean_env(root),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
        (build_dir / "file.txt").write_text(file_info.stdout or "", encoding="utf-8")

        sanitizers = list(TEMPLATE_SANITIZERS.get(template, ()))
        status = "built"
        if smoke:
            smoke_env = {"HOME": str(root), "TMPDIR": str(root), "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
            if sanitizers:
                smoke_env.update(SANITIZER_SMOKE_ENV)
            smoke_log = raw_dir / "smoke.log"
            print(f"--- smoke fixture ({harness_name}) ---", file=log, flush=True)
            with smoke_log.open("wb") as smoke_handle:
                smoke_proc = subprocess.run(
                    [str(binary)],
                    cwd=root,
                    env=smoke_env,
                    stdout=smoke_handle,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    timeout=30,
                    check=False,
                )
            _echo_bounded(smoke_log, log)
            if smoke_proc.returncode != 0:
                raise ValueError(f"fixture smoke failed with exit code {smoke_proc.returncode}")
            shutil.copyfile(smoke_log, build_dir / "smoke.log")
            status = "smoked"

        engine = TEMPLATE_ENGINE_MAP[template]
        manifest = {
            "schema_version": "1.0.0",
            "tool": "native-ci",
            "harness": harness_name,
            "engine": engine,
            "template": template,
            "source_dir": "generated",
            "build_dir": "build",
            "binary": f"build/{harness_name}",
            "binary_sha256": binary_sha,
            "sanitizers": sanitizers,
            "status": status,
            "artifacts": [
                "harness-manifest.json",
                f"build/{harness_name}",
                "build/file.txt",
            ],
        }
        manifest_path = normalized_dir / "harness-manifest.json"
        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        manifest_path.write_bytes(manifest_bytes)
        (root / "harness-manifest.json").write_bytes(manifest_bytes)

        package_path = raw_dir / "harness-package.tar.gz"
        with package_path.open("wb") as fp:
            with gzip.GzipFile(filename="", mode="wb", fileobj=fp, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                    _add_deterministic_tree(tar, generated, "generated")
                    _add_deterministic_tree(tar, build_dir, "build")
                    info = tar.gettarinfo(str(root / "harness-manifest.json"), arcname="harness-manifest.json")
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mode = 0o644
                    with (root / "harness-manifest.json").open("rb") as handle:
                        tar.addfile(info, handle)

    return {
        "harness": harness_name,
        "engine": engine,
        "template": template,
        "status": status,
        "binary_sha256": binary_sha,
        "sanitizers": sanitizers,
        "package": "raw/harness-package.tar.gz",
        "manifest": "normalized/harness-manifest.json",
    }
