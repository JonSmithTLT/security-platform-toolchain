#!/usr/bin/env python3
"""Build the sample project in the old and the new image, and compare the two build folders.

Needs Linux, Python 3.11, Docker and the three local images from README.md. Run it as an ordinary user.
"""

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROJECT = Path(__file__).resolve().parent / "project"
TYPES = ("debug", "release")
# A CI node's user and a developer. The new image must not know these numbers.
CI_USER, DEVELOPER = (23456, 23457), (54321, 54322)
ZLIB = "/opt/thirdparty/zlib/lib"
ZLIB_VERSION = "1.4"
GCC16 = "/opt/rh/gcc-toolset-16/root/usr/bin"
OFFLINE = ("--network=none", "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=512m")
HARDENED = ("--cap-drop=ALL", "--security-opt=no-new-privileges")
# Files with times, process numbers or random names. Every other file must be the same in old and new.
VARYING = {".ninja_log", ".ninja_deps", "CMakeConfigureLog.yaml", "CTestCostData.txt", "LastTest.log"}
VARYING_LOGS = {"test-results", "memcheck"}  # The .log files directly in build/<type>/<folder>/.
LIBRARY = "libtelemetry.so.1.2.0"  # libtelemetry.so and libtelemetry.so.1 link to it.
FLAGS = ("-e", "CFLAGS=-fno-omit-frame-pointer", "-e", "CXXFLAGS=-fno-omit-frame-pointer")


def caller():
    return os.getuid(), os.getgid()


def docker(image, *command, flags=()):
    return subprocess.run(
        ["docker", "run", "--rm", "--init", "--pull=never", *flags, image, *command],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
        timeout=600,
    )


def give(image, path, user):
    """Hand a directory to a user, as a checkout by that user would be."""
    done = docker(image, "-R", "{}:{}".format(*user), str(path),
                  flags=["--network=none", "--user", "0:0", "-v", f"{path}:{path}:Z", "--entrypoint", "chown"])
    if done.returncode:
        raise RuntimeError(f"cannot change the owner of {path}: {done.stdout}")


class Copy:
    """A clean copy of the project. Containers see it at path, the host at host."""

    def __init__(self, work, name, path=None):
        self.host = work / name
        self.path = path or self.host
        self.log = ""
        self.seconds = []
        shutil.copytree(PROJECT, self.host, ignore=shutil.ignore_patterns("build", "__pycache__"))
        self.host.chmod(0o755)

    def edit(self, name, old, new):
        text = (self.host / name).read_text()
        if text.count(old) != 1:
            raise ValueError(f"{name} does not contain {old!r} once")
        (self.host / name).write_text(text.replace(old, new))

    def mount(self, mode):
        return ["-v", f"{self.host}:{self.path}:{mode}", "-w", str(self.path)]

    def run_old(self, image, *command):
        """Today's way: the container's root runs the project's own script."""
        done = docker(image, *command, flags=[*OFFLINE, *self.mount("Z")])
        self.log += done.stdout
        return done.returncode

    def run_new(self, image, user, *command, flags=()):
        """Build mode: the calling user runs the same script."""
        done = docker(image, "build", "--", *command,
                      flags=[*OFFLINE, *HARDENED, *self.mount("Z"), "--user", "{}:{}".format(*user), *flags])
        self.log += done.stdout
        return done.returncode

    def build(self, run, *arguments, **options):
        """Run all steps for each build type. Return the first exit code that is not 0."""
        for kind in TYPES:
            begin = time.monotonic()
            code = run(*arguments, "invoke", "everything", "--build-type", kind, **options)
            self.seconds.append(time.monotonic() - begin)
            if code:
                return code
        return 0

    def show(self, image, tool, *arguments):
        """Run a tool on the results, without write access."""
        done = docker(image, *arguments, flags=[*OFFLINE, *self.mount("ro,Z"), "--entrypoint", tool])
        if done.returncode:
            raise ValueError(f"{tool}: {done.stdout[-500:]}")
        return done.stdout

    def entries(self):
        """Every path below build/ with its type, link target, owner and permissions."""
        root, found = self.host / "build", {}

        def stop(error):  # rglob would skip a folder that the calling user cannot read.
            if not isinstance(error, FileNotFoundError):
                raise error

        for folder, folders, files in os.walk(root, onerror=stop):
            for name in folders + files:
                path = Path(folder, name)
                info = path.lstat()
                link = os.readlink(path) if stat.S_ISLNK(info.st_mode) else ""
                found[str(path.relative_to(root))] = (stat.S_IFMT(info.st_mode), link, (info.st_uid, info.st_gid),
                                                      stat.S_IMODE(info.st_mode))
        return found

    def content(self, path):
        """A file below build/. An archive as its members, without the owner, time and mode that ar stores."""
        data = (self.host / "build" / path).read_bytes()
        if not path.endswith(".a"):
            return data
        if not data.startswith(b"!<arch>\n"):
            raise ValueError(f"{path} is not an ar archive")
        members, at = [], 8
        while at < len(data):
            header = data[at:at + 60]
            if len(header) != 60 or header[58:] != b"`\n":
                raise ValueError(f"{path}: no member header at byte {at}")
            size = int(header[48:58])
            members.append((header[:16], data[at + 60:at + 60 + size]))
            at += 60 + size + size % 2
        return members

    def objects(self, kind):
        return sorted(f"build/{path}" for path, found in self.entries().items()
                      if path.startswith(f"{kind}/") and path.endswith(".o") and stat.S_ISREG(found[0]))


# Each check returns its problems. An empty list means that it passed.

def finished(copy, build):
    code = build.result()
    return [f"exit code {code}", *copy.log.splitlines()[-15:]] if code else []


def readable(copy):
    """The checks read the results on the host, as the calling user. Name what it cannot read, once."""
    if not (copy.host / "build").is_dir():
        return ["no build folder"]
    problems = []

    def note(error):
        problems.append(error.filename)

    for folder, _, files in os.walk(copy.host / "build", onerror=note):
        problems += [path for path in (os.path.join(folder, name) for name in files)
                     if not os.path.islink(path) and not os.access(path, os.R_OK)]
    return [f"cannot read {path} as the calling user" for path in problems[:5]] + (
        [f"and {len(problems) - 5} more"] if len(problems) > 5 else [])


def same_names(old, new):
    old, new = old.entries(), new.entries()
    if not all(f"{kind}/lib64/libtelemetry.so" in old for kind in TYPES):
        return ["the old build folder is incomplete"]
    both = sorted(old.keys() & new.keys())
    modes = [f"another mode: {path}, {old[path][3]:o} and {new[path][3]:o}" for path in both
             if old[path][3] != new[path][3]]
    return ([f"only in old: {path}" for path in sorted(old.keys() - new.keys())]
            + [f"only in new: {path}" for path in sorted(new.keys() - old.keys())]
            + [f"another type or link target: {path}" for path in both if old[path][:2] != new[path][:2]]
            + modes[:10] + ([f"and {len(modes) - 10} more modes"] if len(modes) > 10 else []))


def varies(path):
    parts = Path(path).parts
    return parts[-1] in VARYING or (len(parts) == 3 and parts[1] in VARYING_LOGS and parts[2].endswith(".log"))


def differing(old, new):
    """Every file must be the same, apart from those in VARYING. Archives are compared member by member."""
    entries = old.entries(), new.entries()
    paths = sorted(path for path in entries[0].keys() & entries[1].keys()
                   if not varies(path)
                   and all(stat.S_ISREG(found[path][0]) for found in entries))
    if not all(f"{kind}/lib64/{LIBRARY}" in paths for kind in TYPES):
        return ["no shared library to compare"]
    return [f"another content: {path}" for path in paths if old.content(path) != new.content(path)]


def same_contents(old, new):
    found = differing(old, new)
    return found[:20] + ([f"and {len(found) - 20} more"] if len(found) > 20 else [])


def owned_by(copy, user):
    entries = copy.entries()
    wrong = [f"{path} belongs to {owner[0]}:{owner[1]}" for path, (_, _, owner, _) in entries.items() if owner != user]
    return wrong if entries else ["no build folder"]


def sources_unchanged(copy):
    """Nothing may be added, changed or removed outside build/."""
    def files(root):
        return {str(path.relative_to(root)): path.read_bytes() if path.is_file() else None
                for path in root.rglob("*") if path.relative_to(root).parts[0] != "build"}
    before = {path: data for path, data in files(PROJECT).items() if "__pycache__" not in path}
    after = files(copy.host)
    return [f"{path} differs" for path in sorted(before.keys() | after.keys())
            if path not in before or path not in after or before[path] != after[path]]


def declared_tests():
    """The tests in the sources, so that a build that runs fewer cannot pass."""
    return {(path.name, name) for path in PROJECT.glob("*/test/test_*")
            for name in re.findall(r"^void (test_\w+)\(void\)", path.read_text(), re.M)}


def test_results(copy, kind):
    return {(match[1], match[2]): match[3] for log in (copy.host / "build" / kind / "test-results").glob("*.log")
            for match in re.finditer(r"^\d+: \S*/([^/:]+):\d+:(test_\w+):(\w+)", log.read_text(), re.M)}


def tests_passed(copy, kinds=TYPES):
    problems, declared = [], declared_tests()
    for kind in kinds:
        results = test_results(copy, kind)
        problems += [f"{kind}: {test} has no result" for test in sorted(declared - results.keys())]
        problems += [f"{kind}: {test} is not in the sources" for test in sorted(results.keys() - declared)]
        problems += [f"{kind}: {test} {result}" for test, result in results.items() if result != "PASS"]
    return problems


def memcheck_passed(copy):
    problems, programs = [], {path.stem for path in PROJECT.glob("*/test/test_*")}
    for kind in TYPES:
        logs = {path.stem: path.read_text() for path in (copy.host / "build" / kind / "memcheck").glob("*")}
        problems += [f"{kind}: no result for {name}" for name in sorted(programs - logs.keys())]
        problems += [f"{kind}: unexpected result {name}" for name in sorted(logs.keys() - programs)]
        problems += [f"{kind}: {name} has errors or is incomplete" for name, log in logs.items()
                     if not re.search(rf" Command: \S*/tests/{name}$", log, re.M)
                     or "ERROR SUMMARY: 0 errors" not in log]
    return problems


def static_zlib(copy, image):
    """The shared library must contain the static zlib, hide it and report its version."""
    def symbols(*arguments):
        lines = copy.show(image, "nm", *arguments).splitlines()
        return {line.split()[-1] for line in lines if len(line.split()) == 3}

    problems, zlib = [], symbols("-g", "--defined-only", f"{ZLIB}/libz.a")
    for kind in TYPES:
        library = f"build/{kind}/lib64/libtelemetry.so"
        needed = re.findall(r"\(NEEDED\).*\[(.*)\]", copy.show(image, "readelf", "-d", library))
        exported = symbols("-D", "--defined-only", library)
        version = copy.show(image, f"build/{kind}/tool/telemetry-tool", "3", "1", "4").strip()
        if "libc.so.6" not in needed or any(name.startswith("libz") for name in needed):
            problems.append(f"{kind}: the library needs {needed}")
        if "compress2" not in zlib & symbols(library):
            problems.append(f"{kind}: the library does not contain zlib")
        if "telemetry_pack" not in exported or zlib & exported:
            problems.append(f"{kind}: wrong exports, from zlib: {sorted(zlib & exported)}")
        if not version.endswith(f"zlib {ZLIB_VERSION}"):
            problems.append(f"{kind}: the tool reports {version}")
    return problems


def same_zlib(images):
    """Both images compile the same source with the same compiler. Only the dates in the archive may differ."""
    script = f"ar p {ZLIB}/libz.a | sha256sum; readelf -p .comment {ZLIB}/libz.a | grep -o 'GCC:.*' | sort -u"
    old, new = (docker(image, "-c", script, flags=[*OFFLINE, "--entrypoint", "bash"]).stdout for image in images)
    if old == new and re.fullmatch(r"\w{64}  -\nGCC: \(GNU\) 8\.5\.0 .*\n", old):
        return []
    return [f"old {old}", f"new {new}"]


def built_by(copy, image, major):
    """Every object names its compiler. Finished programs also name the one of zlib and of the C runtime."""
    problems = []
    for kind in TYPES:
        files = copy.objects(kind)
        found = re.findall(r"GCC: \([^)]*\) (\d+)\.", copy.show(image, "readelf", "-p", ".comment", *files))
        if not files or len(found) != len(files) or set(found) != {major}:
            problems.append(f"{kind}: {len(files)} objects, compilers {sorted(set(found))}")
    return problems


def debug_paths(copy, image):
    """Debuggers on the host must find each source at the path in the debug information."""
    shown = copy.show(image, f"{GCC16}/readelf", "--debug-dump=info", "--dwarf-depth=1",
                      *copy.objects("debug"), "build/debug/lib64/libtelemetry.so")
    paths = set()
    for unit in shown.split("(DW_TAG_compile_unit)")[1:]:
        name, folder = (re.search(rf"DW_AT_{key}\s*: (?:\(.*?\): )?(\S+)", unit)[1] for key in ("name", "comp_dir"))
        paths.add(os.path.normpath(os.path.join(folder, name)))
    own = {path for path in paths if not path.startswith("/opt/thirdparty/cmock/")}
    sources = {str(copy.host / path.relative_to(PROJECT)) for folder in ("src", "test")
               for path in PROJECT.glob(f"*/{folder}/*.c*")}
    return ([f"not a project file on the host: {path}" for path in sorted(own)
             if not path.startswith(f"{copy.host}/") or not Path(path).is_file()]
            + [f"no debug information for {path}" for path in sorted(sources - own)])


def root_owned(copy):
    """The known problem of the old way: the calling user is left with files of root."""
    problems, before = owned_by(copy, (0, 0)), copy.entries()
    removed = subprocess.run(["rm", "-rf", str(copy.host / "build")], capture_output=True, text=True)
    if removed.returncode == 0 or "Permission denied" not in removed.stderr or copy.entries() != before:
        problems.append("the calling user could delete results")
    return problems


def deletable(copy, image, user):
    code = copy.run_new(image, user, "rm", "-rf", "build")
    return [f"exit code {code}", copy.log[-300:]] if code or (copy.host / "build").exists() else []


def unknown_user(image, user):
    found = docker(image, "passwd", str(user[0]), flags=["--entrypoint", "getent"])
    return [] if found.returncode == 2 else [f"exit code {found.returncode}, {found.stdout}"]


# Controls. Each build must fail, and for the intended reason. The flags control builds and passes: only the content
# check may fail it.

def control_test(copy, image):
    copy.edit("bytes/test/test_bytes.c", "UINT8(45,", "UINT8(46,")
    code = copy.run_new(image, caller(), "invoke")
    failed = {test for test, result in test_results(copy, "debug").items() if result != "PASS"}
    if code and "tests failed in: bytes\n" in copy.log and failed == {("test_bytes.c", "test_checksum_wraps")}:
        return []
    return [f"exit code {code}, failed tests {sorted(failed)}", copy.log[-300:]]


def control_memory(copy, image):
    """Read one byte too many and do not use it: the tests pass, only memcheck sees it."""
    source, start = "squeeze/src/squeeze.c", "const char *squeeze_zlib_version(void) {\n"
    copy.edit(source, "#include <zlib.h>\n", "#include <stdlib.h>\n#include <zlib.h>\n")
    copy.edit(source, start, f"{start}    volatile char *data = malloc(4);\n"
                             "    const char unused = data[4];\n    (void)unused;\n    free((void *)data);\n")
    code = copy.run_new(image, caller(), "invoke")
    problems, log = tests_passed(copy, ("debug",)), copy.host / "build/debug/memcheck/test_squeeze.log"
    if not code or f"memcheck failed, see:\n{log}\n" not in copy.log or "Invalid read of size 1" not in log.read_text():
        problems += [f"exit code {code}, memcheck did not name the planted read", copy.log[-300:]]
    return problems


def control_not_pic(copy, image, parts):
    """Link the same zlib compiled without -fPIC. Its source is still in the parts image."""
    made = copy.host.with_name("zlib-not-pic")
    made.mkdir()
    done = docker(parts, "-c", "cp -r /tmp/zlib/. . && make clean && sed -i 's/ -fPIC//g' Makefile && make libz.a",
                  flags=["--network=none", "--user", "{}:{}".format(*caller()), "-v", f"{made}:/out:Z", "-w", "/out",
                         "--entrypoint", "bash"])
    if done.returncode or "-fPIC" in done.stdout:
        return [f"cannot build the control library: {done.stdout[-300:]}"]
    code = copy.run_new(image, caller(), "invoke", "build", flags=["-v", f"{made}/libz.a:{ZLIB}/libz.a:ro,Z"])
    if code and re.search(r"libz\.a\(.*recompile with -fPIC", copy.log):
        return []
    return [f"exit code {code}", copy.log[-300:]]


def control_flags(copy, image):
    """Other compiler flags from the environment: everything passes, only the contents differ."""
    return copy.build(copy.run_new, image, caller(), flags=FLAGS)


def flags_found(old, copy, build):
    code = build.result()
    if code:
        return [f"exit code {code}", copy.log[-300:]]
    problems = tests_passed(copy) + memcheck_passed(copy) + same_names(old, copy)
    found = differing(old, copy)
    for kind in TYPES:
        if f"another content: {kind}/lib64/{LIBRARY}" not in found or not any(
                problem.startswith(f"another content: {kind}/") and problem.endswith(".o") for problem in found):
            problems.append(f"{kind}: the content check did not name the library and its objects: {found[:5]}")
    return problems


def control_missing(copy, image):
    empty = copy.host.with_name("empty")
    empty.mkdir()
    code = copy.run_new(image, caller(), "invoke", "build", flags=["-v", f"{empty}:{ZLIB}:ro,Z"])
    if code and f"'{ZLIB}/libz.a', needed by 'tests/test_squeeze', missing" in copy.log:
        return []
    return [f"exit code {code}", copy.log[-300:]]


class Report:
    def __init__(self):
        self.passed = self.failed = 0

    def check(self, title, function, *arguments):
        try:
            problems = function(*arguments)
        except PermissionError as error:
            problems = [f"{error.strerror}: {error.filename} (as uid {os.getuid()})"]
        except Exception as error:  # A check that cannot run has not passed.
            problems = [f"{type(error).__name__}: {error}"]
        self.passed += not problems
        self.failed += bool(problems)
        print("{:7}{}".format("FAILED" if problems else "ok", title), flush=True)
        for problem in problems:
            print(f"         {problem}")


def print_contents(old, new):
    """For information: the files whose bytes differ, grouped by name."""
    names, same = {}, 0
    try:
        for path in old.entries().keys() & new.entries().keys():
            files = [copy.host / "build" / path for copy in (old, new)]
            if not all(file.is_file() and not file.is_symlink() for file in files):
                continue
            if files[0].read_bytes() == files[1].read_bytes():
                same += 1
            else:
                parent, name = files[0].parts[-2:]
                names.setdefault(f"{parent}/*" if parent in ("memcheck", "test-results") else name, []).append(path)
    except PermissionError as error:
        print(f"\nContents, old against new: cannot read {error.filename} as the calling user")
        return
    print(f"\nContents, old against new: {same} files are identical, {sum(map(len, names.values()))} differ:")
    for name, paths in sorted(names.items()):
        print(f"  {len(paths):3}  {name}")


def compare(images, work):
    report = Report()
    check = report.check
    # Containers see the old copy at the path of the new one, so that the paths inside the results agree.
    new = Copy(work, "project")
    old = Copy(work, "old", new.path)
    second, gcc16 = Copy(work, "second"), Copy(work, "gcc16")
    owners = [(new, CI_USER), (second, DEVELOPER), (gcc16, DEVELOPER)]
    for copy, user in owners:
        give(images.old, copy.host, user)
    for user in (CI_USER, DEVELOPER):
        check(f"uid {user[0]} is unknown to the new image", unknown_user, images.new, user)

    # The paths inside the results must agree here too: only the compiler flags may make a difference.
    flagged = Copy(work, "flags", new.path)

    with ThreadPoolExecutor(max_workers=9) as pool:
        select = ["-e", f"CC={GCC16}/gcc", "-e", f"CXX={GCC16}/g++"]
        builds = [
            ("old image", old, images.old, pool.submit(old.build, old.run_old, images.old)),
            (f"new image, uid {CI_USER[0]}", new, images.new, pool.submit(new.build, new.run_new, images.new, CI_USER)),
            (f"new image, uid {DEVELOPER[0]}", second, images.new,
             pool.submit(second.build, second.run_new, images.new, DEVELOPER)),
            ("new image, GCC 16", gcc16, images.new,
             pool.submit(gcc16.build, gcc16.run_new, images.new, DEVELOPER, flags=select)),
        ]
        controls = [(title, pool.submit(control, Copy(work, control.__name__), images.new, *more))
                    for title, control, *more in (
                        ("a failing test", control_test),
                        ("a memory error that only memcheck finds", control_memory),
                        ("a libz.a without -fPIC", control_not_pic, images.parts),
                        ("a missing libz.a", control_missing))]
        flags = pool.submit(control_flags, flagged, images.new)

        for title, copy, image, build in builds:
            check(f"{title}: debug and release build", finished, copy, build)
            check(f"{title}: the calling user can read every result", readable, copy)
            check(f"{title}: every test in the sources ran and passed", tests_passed, copy)
            check(f"{title}: memcheck is clean for every test program", memcheck_passed, copy)
            check(f"{title}: nothing changed outside build/", sources_unchanged, copy)
            check(f"{title}: static zlib {ZLIB_VERSION} is in the library and hidden", static_zlib, copy, image)
        check("old and new: same paths, types, links and modes", same_names, old, new)
        check("old and new: same contents apart from logs", same_contents, old, new)
        check("old and new: same zlib, built by GCC 8.5", same_zlib, (images.old, images.new))
        check("old: GCC 8 built every object", built_by, old, images.old, "8")
        check("new: GCC 8 built every object", built_by, new, images.new, "8")
        check("new, GCC 16: GCC 16 built every object", built_by, gcc16, images.new, "16")
        check("new: debug paths are the project's files on the host", debug_paths, new, images.new)
        for title, control in controls:
            check(f"must fail, and does: {title}", control.result)
        check("builds and passes, and the content check fails: other compiler flags", flags_found, old,
              flagged, flags)
    print_contents(old, new)
    print()
    check("old: root owns the results, the calling user cannot delete them", root_owned, old)
    for copy, user in owners:
        title = f"new, {copy.host.name}: uid {user[0]}"
        check(f"{title} owns every result", owned_by, copy, user)
        check(f"{title} deletes build/ without chmod", deletable, copy, images.new, user)

    print("\nSeconds for debug and release, with everything running side by side:")
    for title, copy, _, _ in builds:
        print(f"  {title:28}" + "".join(f"{value:7.1f}" for value in copy.seconds))
    print(f"\n{report.passed} checks passed, {report.failed} failed")
    return 1 if report.failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("old", help="image of docker/old")
    parser.add_argument("new", help="image of docker/new")
    parser.add_argument("parts", help='stage "parts" of docker/new, which still has the zlib source')
    images = parser.parse_args()
    if os.getuid() == 0:
        parser.error("run it as an ordinary user")
    with tempfile.TemporaryDirectory(prefix="sample-compare-") as folder:
        work = Path(folder).resolve()
        if re.search(r"\s", str(work)):
            parser.error("set TMPDIR to a path without spaces")
        work.chmod(0o755)
        try:
            return compare(images, work)
        finally:
            give(images.old, work, caller())


if __name__ == "__main__":
    sys.exit(main())
