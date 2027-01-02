"""A project that names its compiler itself, such as /usr/bin/gcc in a CMakeLists.txt: SPT's takes its place in the container.

Without that, the fuzzer sees nothing of such a program, and a build with GCC 16 is none. A small script is mounted over the names
that GCC 8 has in the image. It starts the compiler of the run, and notes what was compiled by it. Nothing in the project changes.
"""

import contextlib
import os
import re
import shlex
from pathlib import Path

import run_record as records
import spt_folder
from run_repairs import bind

# The same file as gcc and g++ under names of its own, so the real ones stay within reach.
GCC, GXX = "/usr/bin/x86_64-redhat-linux-gcc-8", "/usr/bin/x86_64-redhat-linux-c++"
NAMES = ("gcc", "g++", "c++", "x86_64-redhat-linux-gcc", "x86_64-redhat-linux-g++")   # cc is a link to gcc.
SOURCE = re.compile(r"[^-].*\.(?:c|cc|cpp|cxx|c\+\+|C)")
STAND_IN = """#!/usr/bin/bash
# Made by `spt run`. The project named ${{0##*/}} by its path, and this is the compiler of the run in its place.
case ${{0##*/}} in *++) real={gxx} plain={plain_cxx} chosen={cxx} ;; *) real={gcc} plain={plain_c} chosen={c} ;; esac
# AFL++ starts the real one with its plugin.
case " $* " in *" -fplugin="*) exec -a "$0" "$real" "$@" ;; esac
files=
for word in "$@"; do
    case $word in
        -dump*|-print*|--version|-v|-E|-M|-MM) exec "$plain" "$@" ;;   # A question, which needs no fuzzer.
        -|[!-]*) files=1 ;;
    esac
done
[[ $files ]] || exec "$plain" "$@"
printf -v line '\\t%s' "$@"
printf '%s\\n' "$0$line" >> {log}   # At once, because others write there at the same time.
unset AFL_PATH
export AFL_CC={plain_c} AFL_CXX={plain_cxx} AFL_QUIET=1
exec "$chosen" "$@"{last}
"""
# Files that say how a project is built, and how a compiler stands in them.
BUILD_FILES = re.compile(r"CMakeLists\.txt|.*\.(?:cmake|mk|mak|sh|bash|ninja|gn|gni|bp|pro|pri)|(?:GNU)?[Mm]akefile.*|configure(?:\.ac|\.in)?|meson\.build|SConstruct|SConscript|wscript|tasks\.py|build\.py|setup\.py")
BY_PATH = re.compile(r"/usr/bin/(?:x86_64-redhat-linux-)?(?:gcc|g\+\+|cc|c\+\+)(?![\w.+/-])")
ANY = re.compile(r"/(?:usr|opt)/[\w./+-]*(?:gcc|g\+\+|cc|c\+\+|clang(?:\+\+)?)(?:-\d+)?(?![\w.+/-])|(?<![\w./$({-])clang(?:\+\+)?(?![\w.+/:-])(?!\s*(?:=|\)))")
BY_NAME = re.compile(r"(?<![\w./$({-])(?:gcc|g\+\+|cc|c\+\+)(?![\w.+/:-])(?!\s*(?:=|\)))")
MOST = 2_000_000   # Bytes of a build file that are read.


def stand_in(folder, c, cxx, plain=None):
    """(mounts, the file with what it did) that put the compilers `c` and `cxx` in the place of the image's own. `folder` is one that
    the container may write to. `plain` is the pair below the compilers of AFL++, which answers questions."""
    script, log = folder / ".compiler", folder / ".compiler-used"
    if os.statvfs(folder).f_flag & os.ST_NOEXEC:
        return [], log   # Nothing starts from such a drive, and then no compiler would.
    last = " -fno-record-gcc-switches" if plain else ""
    if plain and plain[0] == "/usr/bin/gcc":
        # SPT's wrapper of AFL++ names /usr/bin/gcc as the real compiler, and that is this script now.
        c, cxx = (f"{Path(one).parents[1]}/lib/afl/{Path(one).name}" for one in (c, cxx))
        plain = GCC, GXX
    plain = plain or (c, cxx)
    script.write_text(STAND_IN.format(gcc=GCC, gxx=GXX, last=last, **{name: shlex.quote(str(value)) for name, value in (("c", c), ("cxx", cxx), ("plain_c", plain[0]), ("plain_cxx", plain[1]), ("log", log))}), encoding="utf-8")
    script.chmod(0o755)
    return [bind(script, f"/usr/bin/{name}") for name in NAMES], log


def compiled_by(log):
    """What the stand-in compiled: [(the name that the project has for the compiler, source files)]."""
    found = {}
    with contextlib.suppress(OSError):
        for line in records.end_of(log, MOST).splitlines():
            name, *words = line.split("\t")
            sources = [word for word in words if word.isprintable() and SOURCE.fullmatch(word) and "conftest" not in word and "CMakeCCompiler" not in word and "CMakeCXXCompiler" not in word and "testCCompiler" not in word]
            if sources:
                found.setdefault(name, {}).update(dict.fromkeys(sources))
    return [(name, list(sources)) for name, sources in found.items()]


def forget(log):
    for path in (log, log.with_name(".compiler")):
        with contextlib.suppress(OSError):
            path.unlink()


def named_in(project, leave_out=(), by_path=BY_PATH):
    """Where the project names a compiler: ["CMakeLists.txt:3"]. By its path first, and by its name only if there is no such line."""
    paths, names = [], []
    own = spt_folder.current().resolve()   # It can be in the project, with copies of it.
    for place, folders, files in os.walk(project):
        folders[:] = sorted(name for name in folders if name not in (".git", "node_modules", *leave_out) and Path(place, name).resolve() != own)
        for name in sorted(files):
            path = Path(place, name)
            if not BUILD_FILES.fullmatch(name) or path.is_symlink() or path.stat().st_size > MOST:
                continue
            with contextlib.suppress(OSError):
                lines = records.end_of(path, MOST).splitlines()
                for number, line in enumerate(lines, 1):
                    code = line.partition("#")[0]
                    for found, pattern in ((paths, by_path), (names, BY_NAME)):
                        if pattern.search(code):
                            found.append(f"{path.relative_to(project)}:{number}")
    return (paths or names)[:20]


def told(job, log, compiler):
    """Say that the stand-in was at work, for which files, and where the project names the compiler."""
    used = compiled_by(log)
    forget(log)
    if not used:
        return []
    places = named_in(job.project, ("build-spt",))
    files = list(dict.fromkeys(name for _, sources in used for name in sources))
    job.say(f"The project names {' and '.join(name for name, _ in used)} on its own{', in ' + ', '.join(places[:5]) + (' ...' if len(places) > 5 else '') if places else ''}. {compiler} took that place in the container, for "
            f"{', '.join(files[:5])}{f' and {len(files) - 5} more' if len(files) > 5 else ''}. Your files are as they were")
    return places


def others(folder, version):
    """The object files that this build made with another compiler than `version`, as {path: its name}. `folder` is a copy, whose older files have the time 1."""
    found = {}
    for place, _, files in os.walk(folder):
        for name in files:
            path = Path(place, name)
            with contextlib.suppress(OSError, ValueError):
                if path.suffix in (".o", ".lo") and not path.is_symlink() and path.stat().st_mtime != 1:
                    compilers = records.compilers_of(path)
                    if compilers and not any(version in text for text in compilers):
                        found[str(path.relative_to(folder))] = compilers[0]
    return dict(sorted(found.items()))
