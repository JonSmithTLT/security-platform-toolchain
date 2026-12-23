#!/usr/bin/python3.12 -I
"""Pack a fuzz build with its shared libraries and a manifest, and check such a package.

The build side (native-rocky8, or a project image on top of it) runs this file as `spt-fuzz-package`. qa-native
imports it to check a package before it runs the target. Only the standard library is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

FORMAT = "spt.fuzz-package/1"
MANIFEST = "fuzz-package.json"
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
ROOT = Path(__file__).resolve().parents[1]
AFL_COMMIT = ROOT / "afl/commit.txt"  # the same path in native-rocky8 and qa-native
RPM_LIST = ROOT / "native-rpms.txt"

LOADER = "/lib64/ld-linux-x86-64.so.2"
# glibc must match the loader that starts the program, so its parts always come from the image that runs it. libnsl
# is not one of them: Rocky has it in packages of its own, which qa-native may lack.
GLIBC = re.compile(
    r"(?:ld-linux-x86-64|libBrokenLocale|libanl|libc|libdl|libm|libmvec|libnss_[a-z]+|libpthread|libresolv"
    r"|librt|libthread_db|libutil)\.so\.\d+"
)
# "libx.so => /dir/libx.so (0x...)", "libx.so => not found" or "/lib64/ld-linux-x86-64.so.2 (0x...)". The path is
# relative when LD_LIBRARY_PATH is.
LDD_LINE = re.compile(r"^\t(?:(?P<name>.+?) => (?P<path>.+?)|(?P<itself>/.+?))(?: \(0x[0-9a-f]+\))?$", re.MULTILINE)
# What the compiler was told about the code. Include paths, definitions and file names stay out.
CODE_FLAG = re.compile(r"-(?:O|std=|m|g|f(?!plugin|no-record-gcc-switches))\S*")
PLUGIN = re.compile(r"-fplugin=/opt/spt/afl/(gcc\d+)/")
SANITIZERS = {b"__asan_init": "address", b"__ubsan_handle_": "undefined", b"__tsan_init": "thread",
              b"__lsan_init": "leak"}


class PackageError(ValueError):
    """A package that cannot be made or must not be run."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Package:
    """A checked package."""

    target: Path
    library_dir: Path
    manifest: dict[str, Any]
    manifest_sha256: str


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def loaded_libraries(program: Path, library_path: str | None = None) -> dict[str, str]:
    """Where the loader finds each shared library that starts with the program, "" for one it does not find.

    With library_path, it searches there first, like the target's LD_LIBRARY_PATH in qa-native.
    This asks the loader as ldd does, but without ldd: that is a bash script, and bash would load the libraries of
    library_path too.
    """
    env = {**os.environ, "LC_ALL": "C"}
    if library_path is not None:
        env["LD_LIBRARY_PATH"] = library_path
    options: dict[str, Any] = {"stdin": subprocess.DEVNULL, "capture_output": True, "text": True, "errors": "replace",
                               "timeout": 60, "check": False}
    path = os.path.abspath(program)
    # 0 and 2 mean a dynamic program or library, 2 one that names no loader. A static program loads nothing.
    if subprocess.run([LOADER, "--verify", path], env=env, **options).returncode not in (0, 2):
        return {}
    run = subprocess.run([LOADER, path], env={**env, "LD_TRACE_LOADED_OBJECTS": "1", "LD_WARN": "yes"}, **options)
    if run.returncode != 0:
        output = run.stdout + run.stderr
        raise PackageError("LIBRARIES_NOT_LISTED", f"The loader cannot start {program.name}: {output.strip()[-600:]}")
    # A symbol version that a library lacks is only a line on stderr, and the program does not start.
    if missing := re.findall(r"version `[^']+' not found[^\n]*", run.stderr):
        raise PackageError("LIBRARIES_NOT_LISTED", f"The loader cannot start {program.name}: {missing[0]}")
    return {
        line["name"] or line["itself"]: "" if line["path"] == "not found" else line["path"] or line["itself"]
        for line in LDD_LINE.finditer(run.stdout)
    }


def is_glibc(name: str) -> bool:
    return GLIBC.fullmatch(os.path.basename(name)) is not None


def elf_sections(data: bytes, names: set[str]) -> dict[str, bytes]:
    """The contents of named sections of a 64-bit little-endian ELF file."""
    if data[:6] != b"\x7fELF\x02\x01" or len(data) < 64:
        raise PackageError("NOT_A_PROGRAM", "The target must be an x86-64 program, not a script or another file")
    offset, = struct.unpack_from("<Q", data, 0x28)
    size, count, strings = struct.unpack_from("<HHH", data, 0x3A)
    if not offset or not count:
        return {}
    try:
        headers = [struct.unpack_from("<IIQQQQ", data, offset + number * size) for number in range(count)]
        table = data[headers[strings][4]:headers[strings][4] + headers[strings][5]]
    except (struct.error, IndexError):
        raise PackageError("NOT_A_PROGRAM", "The target's section table is damaged") from None
    found = {}
    for name, kind, _flags, _address, start, length in headers:
        label = table[name:table.find(b"\0", name)].decode("ascii", "replace")
        if label in names and kind != 8:  # SHT_NOBITS has no bytes in the file.
            found[label] = data[start:start + length]
    return found


def describe(program: Path) -> dict[str, Any]:
    """What the file itself says about how it was built. Nothing here is taken from the caller."""
    data = program.read_bytes()
    sections = elf_sections(data, {".comment", ".debug_str"})
    # With -g, which afl-gcc-fast adds, GCC names itself and its options once for each source file.
    strings = sections.get(".debug_str", b"").decode("utf-8", "replace").split("\0")
    options = [text for text in strings if text.startswith("GNU C")]
    # The start files and static parts of GCC and its sanitizers name theirs too. Leave them out where AFL++ tells
    # the project's files apart.
    switches = " ".join([text for text in options if PLUGIN.search(text)] or options)
    compilers = sections.get(".comment", b"").decode("utf-8", "replace").split("\0")
    if b"__AFL_SHM_ID" in data:
        instrumentation = "afl"
    elif b"ERROR: libFuzzer" in data:
        instrumentation = "libfuzzer"
    else:
        instrumentation = "none"
    return {
        "instrumentation": instrumentation,
        "afl_plugins": sorted(set(PLUGIN.findall(switches))),
        "compilers": sorted({text.strip() for text in compilers if text.strip()}),
        "flags": sorted({word for word in switches.split() if CODE_FLAG.fullmatch(word)}),
        "sanitizers": sorted(name for mark, name in SANITIZERS.items() if mark in data),
    }


def create(target: Path, output: Path, extra: list[Path]) -> dict[str, Any]:
    """Pack target, the shared libraries it starts with and the extra ones into the new directory output."""
    if not target.is_file():
        raise PackageError("TARGET_MISSING", f"No such program: {target}")
    if not os.access(target, os.X_OK):
        raise PackageError("TARGET_NOT_EXECUTABLE", f"The target is not executable: {target}")
    if output.exists() or output.is_symlink():
        raise PackageError("OUTPUT_EXISTS", f"{output} exists. Delete it first, or give another --output")
    if not output.parent.is_dir():
        raise PackageError("OUTPUT_MISSING", f"No such directory: {output.parent}")
    build = describe(target)

    libraries: dict[str, Path] = {}
    for program in (target, *extra):
        if program is not target:
            if not program.is_file():
                raise PackageError("LIBRARY_MISSING", f"No such library: {program}")
            add_library(libraries, program.name, program)
        for name, path in loaded_libraries(program).items():
            if is_glibc(name):
                continue
            if not path:
                raise PackageError("LIBRARY_MISSING",
                                   f"{program.name} needs {name}, which is not found. Add its directory to LD_LIBRARY_PATH")
            if "/" in name:
                raise PackageError("LIBRARY_BY_PATH", f"{program.name} names {name} by its path, so it cannot be moved. "
                                                      "Link that library with a soname (-Wl,-soname)")
            add_library(libraries, name, Path(path))

    partial = Path(tempfile.mkdtemp(prefix=f".{output.name}-", dir=output.parent))
    try:
        files = []
        for relative, source in [(f"bin/{target.name}", target),
                                 *((f"lib/{name}", path) for name, path in sorted(libraries.items()))]:
            copy = partial / relative
            copy.parent.mkdir(exist_ok=True)
            shutil.copyfile(source, copy)
            copy.chmod(0o755)
            entry: dict[str, Any] = {"path": relative, "size_bytes": copy.stat().st_size, "sha256": sha256(copy)}
            if relative.startswith("lib/"):
                entry["covered"] = b"__afl_area_ptr" in copy.read_bytes()
            files.append(entry)
        (partial / "lib").mkdir(exist_ok=True)
        # The package must start with its own libraries, not with those of the build tree.
        check_libraries(partial / "bin" / target.name, partial / "lib")
        manifest = {
            "format": FORMAT,
            "target": f"bin/{target.name}",
            **build,
            "afl_commit": AFL_COMMIT.read_text(encoding="ascii").strip() if AFL_COMMIT.is_file() else "",
            "built_on": {
                "glibc": platform.libc_ver()[1],
                "rpms_sha256": sha256(RPM_LIST) if RPM_LIST.is_file() else "",
            },
            "files": files,
        }
        (partial / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (partial / MANIFEST).chmod(0o644)
        for folder in (partial, partial / "bin", partial / "lib"):
            folder.chmod(0o755)
        partial.rename(output)
    except BaseException:
        shutil.rmtree(partial, ignore_errors=True)
        raise
    return manifest


def add_library(libraries: dict[str, Path], name: str, path: Path) -> None:
    known = libraries.setdefault(name, path)
    if known.resolve() != path.resolve() and sha256(known) != sha256(path):
        raise PackageError("LIBRARY_CONFLICT", f"Two different files are called {name}: {known} and {path}")


def check_libraries(target: Path, library_dir: Path) -> None:
    """Every library must come from the package, except glibc. A library path inside the program can win over it."""
    for name, path in loaded_libraries(target, str(library_dir)).items():
        if not path:
            raise PackageError("LIBRARY_MISSING", f"The target needs {name}, which is not in the package")
        if not is_glibc(name) and Path(path).parent.resolve() != library_dir.resolve():
            raise PackageError("LIBRARY_OUTSIDE",
                               f"The target loads {name} from {path}, not from the package. A run path (RPATH) in the "
                               "program does that: link with -Wl,--enable-new-dtags or without a run path")


def verify(folder: Path) -> Package:
    """Check that a package holds exactly the files of its manifest, unchanged, and that its target can start."""
    manifest_file = folder / MANIFEST
    if folder.is_symlink() or not folder.is_dir() or manifest_file.is_symlink() or not manifest_file.is_file():
        raise PackageError("PACKAGE_MISSING", f"No {MANIFEST} in {folder}. Make the package with spt-fuzz-package")
    with manifest_file.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
    try:
        if len(raw) > MAX_MANIFEST_BYTES:
            raise ValueError("it is too large")
        manifest = json.loads(raw)
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
            raise ValueError(f"its format is not {FORMAT}")
        listed = {}
        for entry in manifest["files"]:
            path = PurePosixPath(entry["path"])
            if len(path.parts) != 2 or path.parts[0] not in ("bin", "lib") or path.parts[1] == "..":
                raise ValueError(f"it names {entry['path']!r}")
            if str(path) in listed:
                raise ValueError(f"it names {path} twice")
            if not isinstance(entry["sha256"], str):
                raise ValueError(f"{path} has no SHA-256")
            listed[str(path)] = entry["sha256"]
        if manifest["target"] not in listed or not manifest["target"].startswith("bin/"):
            raise ValueError("its target is not one of its files")
        for key in ("instrumentation", "afl_commit"):
            if not isinstance(manifest[key], str):
                raise ValueError(f"{key} is not text")
        for key in ("compilers", "flags", "sanitizers"):
            if not isinstance(manifest[key], list) or not all(isinstance(item, str) for item in manifest[key]):
                raise ValueError(f"{key} is not a list of texts")
    except (ValueError, KeyError, TypeError) as exc:
        reason = f"it lacks {exc}" if isinstance(exc, KeyError) else exc
        raise PackageError("PACKAGE_INVALID", f"{manifest_file} cannot be used: {reason}") from exc

    present = set()
    for item in folder.rglob("*"):
        relative = item.relative_to(folder).as_posix()
        if item.is_symlink() or not (item.is_file() or item.is_dir()):
            raise PackageError("PACKAGE_CHANGED", f"{relative} in the package is not a regular file")
        if item.is_file() and relative != MANIFEST:
            present.add(relative)
    problems = [f"{name} is missing" for name in sorted(listed.keys() - present)]
    problems += [f"{name} was added" for name in sorted(present - listed.keys())]
    problems += [f"{name} changed" for name in sorted(present & listed.keys()) if sha256(folder / name) != listed[name]]
    if problems:
        raise PackageError("PACKAGE_CHANGED", f"The package is not what the build side made: {'; '.join(problems[:20])}")

    target, library_dir = folder / manifest["target"], folder / "lib"
    if not os.access(target, os.X_OK):
        raise PackageError("TARGET_NOT_EXECUTABLE", f"{target} is not executable. The copy lost its mode, or the mount "
                                                    "is noexec: use chmod +x, or tar to move a package")
    if re.search(r'[:;"$]', str(library_dir)):
        raise PackageError("PACKAGE_PATH", f"The path of a package cannot hold : ; $ or \": {folder}")
    check_libraries(target, library_dir)
    return Package(target, library_dir, manifest, hashlib.sha256(raw).hexdigest())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="spt-fuzz-package", allow_abbrev=False,
        description="Pack a fuzz build with its shared libraries and a manifest, for qa-native's --package.",
    )
    parser.add_argument("--target", type=Path, required=True, help="the program to fuzz or replay")
    parser.add_argument("--output", type=Path, required=True, help="new directory for the package")
    parser.add_argument("--library", type=Path, action="append", default=[],
                        help="a shared library that the program opens later (dlopen). Repeat it for more")
    args = parser.parse_args(argv)
    try:
        manifest = create(args.target, args.output, args.library)
    except (PackageError, OSError, subprocess.SubprocessError) as exc:
        print(f"spt-fuzz-package: {exc}", file=sys.stderr)
        return 1
    print(f"{args.output}: {manifest['target']}, instrumentation {manifest['instrumentation']}, "
          f"sanitizers {', '.join(manifest['sanitizers']) or 'none'}")
    for entry in manifest["files"]:
        if "covered" in entry:
            print(f"  {entry['path']}: {'with' if entry['covered'] else 'without'} AFL++ coverage")
    if manifest["instrumentation"] == "none":
        print("spt-fuzz-package: note: the target was not built with afl-gcc-fast, so it can be replayed but not fuzzed",
              file=sys.stderr)
    print(f"manifest sha256 {sha256(args.output / MANIFEST)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
