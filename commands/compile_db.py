#!/usr/bin/python3.12 -IB
"""Run a build and write compile_commands.json from the compiler commands that it starts."""

import argparse
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile


LIBRARY = Path("/opt/spt/lib/record-compile.so")
SOURCES = {".c", ".i", ".ii", ".cc", ".cp", ".cxx", ".cpp", ".CPP", ".c++", ".C"}
# Options whose value is the next argument, which must not be taken for a source.
WITH_VALUE = {
    "-o", "-x", "-I", "-D", "-U", "-L", "-l", "-T", "-u", "-z", "-e", "-B", "-MF", "-MT", "-MQ", "-include", "-imacros",
    "-isystem", "-iquote", "-idirafter", "-iprefix", "-iwithprefix", "-iwithprefixbefore", "-isysroot", "-imultilib",
    "--param", "--sysroot", "-Xlinker", "-Xassembler", "-Xpreprocessor", "-Xclang", "-aux-info", "-arch", "-target",
    "-wrapper", "-specs", "-dumpbase", "-dumpbase-ext", "-dumpdir", "-mllvm",
    "--output", "--include", "--imacros", "--define-macro", "--undefine-macro", "--include-directory", "--language",
}
# With these the compiler only preprocesses, lists headers or prints what it would do.
NO_COMPILE = {"-E", "-M", "-MM", "-###"}


def read_log(data):
    """Return (directory, arguments) for each recorded command."""
    fields = data.split(b"\0")
    rows, at = [], 0
    while at < len(fields) - 1:
        count = int(fields[at])
        rows.append((os.fsdecode(fields[at + 1]), [os.fsdecode(field) for field in fields[at + 2:at + 2 + count]]))
        at += 2 + count
    return rows


def expand(arguments, directory, depth=0):
    """Replace @FILE with the arguments in the file, if it still exists."""
    result = []
    for argument in arguments:
        path = os.path.join(directory, argument[1:])
        # os.path.isfile also says no for a name that is too long. A pipe could be read only once.
        if argument.startswith("@") and depth < 10 and os.path.isfile(path):
            try:
                inner = shlex.split(Path(path).read_text(encoding="utf-8", errors="surrogateescape"))
            except (OSError, ValueError):
                result.append(argument)
                continue
            result += expand(inner, directory, depth + 1)
        else:
            result.append(argument)
    return result


def entries(directory, arguments):
    """Return one database entry for each source file that the command compiles."""
    if os.path.basename(arguments[0]) == "ccache":
        arguments = arguments[1:]
        if not arguments or arguments[0].startswith("-"):
            return []
    arguments = arguments[:1] + expand(arguments[1:], directory)
    if NO_COMPILE & set(arguments):
        return []
    sources, output, language, skip = [], None, None, False
    for index, argument in enumerate(arguments[1:], 1):
        if skip:
            skip = False
            previous = arguments[index - 1]
            if previous in ("-o", "--output"):
                output = argument
            elif previous in ("-x", "--language"):
                language = None if argument == "none" else argument
        elif argument in WITH_VALUE:
            skip = True
        elif argument.startswith("-x"):
            language = None if argument == "-xnone" else argument[2:]
        elif argument.startswith("-o"):
            output = argument[2:]
        elif not argument.startswith("-") and (language in ("c", "c++") if language
                                                else os.path.splitext(argument)[1] in SOURCES):
            sources.append(index)
    result = []
    for source in sources:
        entry = {"directory": directory, "file": arguments[source],
                 "arguments": [argument for index, argument in enumerate(arguments)
                               if index == source or index not in sources]}
        if output is not None:
            entry["output"] = output
        result.append(entry)
    return result


def source_of(entry):
    return os.path.normpath(os.path.join(entry["directory"], entry["file"]))


def database(rows, old=()):
    """Return the entries in build order. A source that the build deleted, such as a configure test, is left out."""
    found = {}
    for directory, arguments in rows:
        for entry in entries(directory, arguments):
            if os.path.isfile(source_of(entry)):
                # A repeated command counts once.
                found.setdefault(json.dumps(entry, sort_keys=True), entry)
    new = list(found.values())
    built = {source_of(entry) for entry in new}
    return [entry for entry in old if source_of(entry) not in built and os.path.isfile(source_of(entry))] + new


def read_old(path):
    if not path.exists():
        return []
    old = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(old, list) or not all(
            isinstance(entry, dict) and isinstance(entry.get("directory"), str) and isinstance(entry.get("file"), str)
            for entry in old):
        raise ValueError("it is not a compile database")
    return old


def write(path, rows):
    # Replace the file in one step, so a reader never sees half of it.
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(rows, stream, indent=1)
            stream.write("\n")
        umask = os.umask(0)
        os.umask(umask)
        os.chmod(name, 0o666 & ~umask)
        os.replace(name, path)
    except BaseException:
        os.unlink(name)
        raise


def run(command, log, library):
    env = dict(os.environ, SPT_COMPILE_LOG=str(log))
    # Python sets LC_CTYPE for itself when no locale is set. Compilers would then print other quotation marks.
    if not any(entry.startswith(b"LC_CTYPE=") for entry in Path("/proc/self/environ").read_bytes().split(b"\0")):
        env.pop("LC_CTYPE", None)
    env["LD_PRELOAD"] = " ".join(filter(None, (str(library), env.get("LD_PRELOAD"))))
    # AddressSanitizer otherwise refuses to start a program that has another library loaded before its own.
    env["ASAN_OPTIONS"] = ":".join(filter(None, (env.get("ASAN_OPTIONS"), "verify_asan_link_order=0")))
    process = None

    def forward(number, frame):
        if process is not None:
            process.send_signal(number)

    # A stop signal goes to the build. What it compiled until then is still written.
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, forward)
    signal.signal(signal.SIGINT, lambda number, frame: None)  # The terminal sends Ctrl-C to the build too.
    process = subprocess.Popen(command, env=env)
    code = process.wait()
    return 128 - code if code < 0 else code


def main(argv=None, library=LIBRARY):
    sys.path.insert(0, str(Path(__file__).resolve().parent))   # `python -I` leaves it out, and only the command line needs this.
    import command_help

    parser = command_help.Parser(
        prog="record-compile-commands", description=__doc__, guide="docs/tasks/native-build.md",
        calls=[(command_help.in_image("native-rocky8", "build -- record-compile-commands make -B", '-v "$PWD:$PWD" -w "$PWD"', makes=""),
                "Build everything with make, and write compile_commands.json beside the Makefile")],
        then="clang-tidy, and SPT's search of source, find the file in the folder of the project by themselves.")
    parser.add_argument("--output", type=Path, default=Path("compile_commands.json"), help="default: %(default)s")
    parser.add_argument("--append", action="store_true",
                        help="keep the entries of sources that this build did not compile again")
    parser.add_argument("command", nargs=argparse.REMAINDER, metavar="COMMAND", help="the build, such as: make -j8")
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("give the build command, such as: record-compile-commands make -j8")
    output = args.output.absolute()
    try:
        old = read_old(output) if args.append else []
    except (OSError, ValueError) as exc:
        parser.error(f"cannot add to {args.output}: {exc}")
    if not output.parent.is_dir():
        parser.error(f"no such folder: {output.parent}")
    if output.is_dir() or not os.access(output.parent, os.W_OK):
        parser.error(f"cannot write {args.output}")
    if not library.is_file():
        parser.error(f"missing {library}. Run this command in the native-rocky8 image")
    with tempfile.TemporaryDirectory(prefix="spt-compile-db-") as folder:
        log = Path(folder, "log")
        log.touch()
        try:
            code = run(command, log, library)
        except OSError as exc:
            print(f"record-compile-commands: {command[0]}: {exc.strerror}", file=sys.stderr)
            return 127 if isinstance(exc, FileNotFoundError) else 126
        rows = read_log(log.read_bytes())
    found = database(rows)
    if not found:
        print(f"record-compile-commands: the build compiled no C or C++ file, so {args.output} was not written. "
              "Start from a clean tree.", file=sys.stderr)
        return code
    result = database(rows, old)
    try:
        write(output, result)
    except OSError as exc:
        print(f"record-compile-commands: cannot write {args.output}: {exc.strerror}", file=sys.stderr)
        return code or 1
    print(f"record-compile-commands: {len(result)} entries in {args.output}, {len(found)} from this build",
          file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
