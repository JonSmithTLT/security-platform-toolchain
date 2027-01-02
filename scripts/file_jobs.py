#!/usr/bin/env -S python3.12 -I -B
"""Run a selected SPT file job in a private directory, without a container engine."""

import argparse
import difflib
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace


BASE = Path(__file__).resolve().parents[1]


class Problem(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def require(condition, message, code="INSTALLATION"):
    if not condition:
        raise Problem(code, message)


def path_argument(text):
    if not text.strip():
        raise argparse.ArgumentTypeError("provide a nonblank path")
    return Path(text)


def resolved(path):
    try:
        return path.resolve()
    except (OSError, RuntimeError) as exc:
        raise Problem("UNSAFE_PATH", "Use an accessible path with no link loops.") from exc


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if option_string and self.dest in parser.seen:
            parser.error(f"specify {option_string} only once")
        parser.seen.add(self.dest)
        setattr(namespace, self.dest, values)


class Parser(argparse.ArgumentParser):
    def __init__(self, **kw):
        self.works = ""
        super().__init__(allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter, **kw)
        self.seen = set()
        self.register("action", None, Once)
        self.register("type", Path, path_argument)

    def error(self, message):
        # argparse misses a required option first, also if it is there and mistyped.
        wrong = [word.partition("=")[0] for word in sys.argv if word.startswith("--") and word.partition("=")[0] not in self._option_string_actions]
        if wrong and "required" in message:
            close = difflib.get_close_matches(wrong[0], self._option_string_actions, 1)
            message = f"there is no option {wrong[0]}" + (f". Did you mean {close[0]}?" if close else "")
        raise Problem("INVALID_ARGUMENTS", f"{message}{'.' * (message[-1] != '?')} This works: {self.works}. All options: {self.prog} --help")


# The usual call of each job. This file travels without command_help.py, and checks its own parts before it loads one.
CALLS = {"convert": "--input report.sarif", "diff": "--input . --base HEAD~1", "validate": "--input results", "inventory": "--input package",
         "verify": "--input package --inventory inventory.jsonl --inventory-sha256 SHA256"}


def usual(name):
    return f"python3.12 {shlex.quote(sys.argv[0])} {name} {CALLS[name]} --artifacts out" if name in CALLS else f"python3.12 {shlex.quote(sys.argv[0])} {name} --help"


def load(path):
    return json.loads(path.read_bytes())


def place(guide):
    return BASE / guide if (BASE / guide).is_file() else f"{guide} in SPT's folder"


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def write(path, data):
    with path.open("x", encoding="utf-8") as output:
        json.dump(data, output, indent=2, allow_nan=False)
        output.write("\n")


def installed(options):
    """Authenticate before loading any selected module. Skip unrelated large components."""
    require(all((options.root, options.launcher, options.receipt)),
            "Use --root, --launcher and the independent --receipt together.", "INVALID_ARGUMENTS")
    receipt = load(options.receipt)
    trusted = receipt["data"]
    require(receipt["status"] == "ok" and trusted["kind"] == "file-jobs"
            and options.launcher.is_file() and not options.launcher.is_symlink()
            and sha(options.launcher) == trusted["launcher_sha256"]
            and sha(Path(__file__)) == trusted["runner_sha256"],
            "Restore the approved launcher, runner and independent receipt.", "TRUST_MISMATCH")
    spt = SimpleNamespace(**runpy.run_path(str(options.launcher)))
    root = options.root.absolute()
    try:
        active = spt.state(root)["active"]
        approved = trusted["component_sha256"]

        def verified(role):
            require(role in active and role in approved, f"Select {role} with its matching delivery first.",
                    "NOT_INSTALLED")
            item = active[role]
            require(spt.sha(spt.encode(item)) == approved[role],
                    f"Check the approved receipt for {role}. Review the active selection or roll back.",
                    "COMPONENT_MISMATCH")
            spt.check_installed(root, role, item)
            return spt.location(root, role, item)

        paths = {role: verified(role) for role in ("job-output", "reporting")}
        require(paths["job-output"] == BASE, "Resolve the active runner again with spt status.")
        roles = trusted["tasks"]
        require(roles.keys() == approved.keys() - paths.keys(),
                "Use the complete receipt for this selection.", "TRUST_MISMATCH")
        seen = {"list", "check"}
        for role, entry in roles.items():
            require(entry["commands"] and not seen.intersection(entry["commands"]),
                    "Use a delivery with unambiguous commands.", "TRUST_MISMATCH")
            seen.update(entry["commands"])
            if ((options.command in ("list", "check") and role in active)
                    or options.command in entry["commands"]):
                folder = verified(role)
                item = active[role]
                spt.relative(entry["module"])
                require(entry["module"] in item["files"] and entry["guide"] == item["guide"]
                        and "command-map.json" in item["files"]
                        and (folder / "command-map.json").read_bytes() == spt.encode(entry),
                        f"Restore the matching task receipt for {role}.", "TRUST_MISMATCH")
                paths[role] = folder
        if options.command not in seen and options.command in trusted["known_commands"]:
            raise Problem("NOT_INSTALLED", "Use a verified receipt covering this command and its installation.")
        return paths, roles
    except spt.Problem as exc:
        raise Problem(exc.code, str(exc)) from exc


def check_runtime(profile):
    """An installed receiver uses its approved reporting environment, even after a restart."""
    require(sys.version_info[:2] == (3, 12) and sys.implementation.name == "cpython",
            "Run file jobs with CPython 3.12.", "RUNTIME")
    for line in (profile / "requirements.txt").read_text(encoding="ascii").splitlines():
        name, expected = line.split()[0].split("==")
        try:
            actual = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            actual = None
        require(actual == expected, f"Use the verified reporting environment with {name} {expected}.", "RUNTIME")


class Job:
    def __init__(self, tool, component):
        self.tool, self.component = tool, component
        self.started = time.monotonic()
        self.log = None

    def prepare(self, args, schemas, protected):
        source = args.input
        output = args.artifacts.absolute()
        require(output == resolved(output) and not os.path.lexists(output),
                "Choose a new artifact directory without links or '..'.", "NEW_DIRECTORY")
        inputs = [source, getattr(args, "inventory", None)]
        for path in [p for p in inputs if p is not None] + protected:
            for folder in (path.absolute(), resolved(path)):
                require(not output.is_relative_to(folder) and not folder.is_relative_to(output),
                        "Keep outputs outside all inputs and the installation.", "OVERLAP")
        self.job_id = os.environ.get("JOB_ID") or "unknown"
        self.emitter = SimpleNamespace(**runpy.run_path(str(BASE / "common/emit-job-report.py")))
        require(self.emitter._HAS_JSONSCHEMA, "Install the reporting wheels before running a job.", "RUNTIME")
        self.schemas = schemas
        for name in ("job-report", "tool-result", "artifact-manifest"):
            require((schemas / f"{name}.schema.json").is_file(), f"Restore the {name} schema.")
        self.artifacts = output
        self.results = output / "results" / self.tool
        self.raw = self.results / "raw"
        self.log = output / "logs" / f"{self.tool}.log"
        output.mkdir(mode=0o700, parents=True)
        self.raw.mkdir(parents=True)
        self.log.parent.mkdir()
        self.log.touch()

    def path(self, relative):
        return self.component / relative

    def run(self, worker, *arguments):
        proc = subprocess.run([sys.executable, "-I", "-B", self.path(worker), *arguments],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8")
        if self.log is not None:
            with self.log.open("a", encoding="utf-8") as log:
                log.write(proc.stdout + proc.stderr)
        return proc

    def validate(self, name, value):
        try:
            self.emitter._validate(value, self.schemas / f"{name}.schema.json")
        except self.emitter.jsonschema.ValidationError as exc:
            raise ValueError(f"Invalid {name} at {exc.json_path}. Check the input and schema.") from exc

    def validate_result(self, value):
        self.validate("tool-result", value)

    def finish(self, code, target, *, result=None, message="", gaps=(), **extra):
        status = "failure" if code else "success"
        if result is None:
            result = {
                "schema_version": "1.0.0", "tool": self.tool, "target": str(target), "status": status,
                "summary": dict.fromkeys(("total", "critical", "high", "medium", "low", "info"), 0),
                "findings": [],
            }
            if message:
                result["error"] = message
        if message:
            with self.log.open("a", encoding="utf-8") as log:
                log.write(message + "\n")
        self.validate_result(result)
        report = self.emitter.build_report(
            tool=self.tool, job_id=self.job_id, status=status, results=result, manifest=None,
            extra=dict(duration_seconds=int(time.monotonic() - self.started), exit_code=code, **extra),
        )
        self.validate("job-report", report)
        write(self.results / "tool-result.json", result)
        receipt = self.artifacts / "job-report.json"
        # Something that a job did not accept, such as an invalid report, is its result, and an error for the program that asked.
        told = self.emitter.as_answer(report, gaps=gaps, error=("JOB_FAILED", message or f"Check {self.log}.") if code else None)
        write(receipt, told)

        # Publish the checked manifest last. An interrupted directory is not a completed job.
        manifest = self.artifacts / "manifest.json"
        with tempfile.TemporaryDirectory(dir=self.artifacts) as temporary:
            staged = Path(temporary) / "manifest.json"
            proc = subprocess.run([
                sys.executable, "-I", "-B", BASE / "common/emit-artifact-manifest.py",
                "--artifacts-dir", self.artifacts, "--output", staged, f"--job-id={self.job_id}",
            ], stdin=subprocess.DEVNULL, capture_output=True)
            # It names on stderr what it left out, such as a file that cannot be read.
            require(proc.returncode == 0 and b"[WARN] Not in the manifest" not in proc.stderr, "Manifest incomplete. Check access and retry in a new directory.",
                    "INCOMPLETE_JOB")
            self.validate("artifact-manifest", load(staged))
            staged.replace(manifest)
        # The report cannot name the manifest, which has the checksum of the report.
        files = {"report": str(receipt), "manifest": str(manifest), "manifest_sha256": sha(manifest)}
        return code, {**told, "data": {**told["data"], "files": files}}


def answer(data=None, error=None):
    """The one form of every SPT answer, as in commands/answer.py. That file is not checked yet when these are given."""
    return {"schema": "spt.answer/1", "data_schema": "spt.file-jobs/1" if data else None, "status": "error" if error else "ok",
            "gaps": [], "next": None, "data": data, "error": error}


def failure(code, message):
    return answer(error={"code": code, "message": message, "retry": "no"})


def execute():
    me = f"python3.12 {shlex.quote(sys.argv[0])}"
    parser = Parser(description=f"{__doc__}\n\nMost often\n  {me} list    the jobs that are here, and their guides\n"
                                f"  {me} inventory --help    the options of one job", prog=me,
                    epilog=f"Guide: {place('docs/tasks/file-jobs.md')}\nNext:  Each job prints where its report is.")
    parser.works = f"{me} list"
    parser.add_argument("--root", type=Path, help="private component selection root (default: this checkout)")
    parser.add_argument("--launcher", type=Path, help="retained spt launcher, with --root")
    parser.add_argument("--receipt", type=Path, help="separately trusted file delivery receipt, with --root")
    parser.add_argument("command", help="list, check or a command shown by list")
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    receiving = any((options.root, options.launcher, options.receipt))
    if receiving:
        paths, roles = installed(options)
    else:
        require((BASE / "scripts/spt").is_file(), "Use --root, --launcher and --receipt after transfer.", "INVALID_ARGUMENTS")
        roles = load(BASE / "catalog/file-jobs.json")["roles"]
        paths = dict.fromkeys(roles, BASE)
    commands = {name: role for role, info in roles.items() for name in info.get("commands", {})}
    name = options.command
    if name in ("list", "check"):
        if options.arguments:
            parser.error(f"{name} takes no extra arguments")
        require(any(role in paths for role in commands.values()),
                "Select a file job with its matching receipt.",
                "NO_SELECTED_JOB")
        if name == "check" and receiving:
            check_runtime(paths["reporting"] / "profile")
        return 0, answer({
            "mode": "installed" if receiving else "checkout",
            "reporting_versions_checked": receiving and name == "check",
            "commands": {key: {"component": role, "guide": str(paths[role] / roles[role]["guide"])}
                         for key, role in commands.items() if role in paths},
        })
    if name not in commands:
        close = difflib.get_close_matches(name, [*commands, "list", "check"], 1)
        if close:
            parser.works = usual(close[0])
        parser.error(f"there is no job {name}{f'. Did you mean {close[0]}?' if close else ''}")
    role = commands[name]
    require(role in paths, f"Select {role} and verify its matching receipt first.", "NOT_INSTALLED")
    entry = roles[role]
    module = runpy.run_path(str(paths[role] / entry["module"]))
    sub = Parser(prog=f"{me} {name}", description=f"{module['__doc__'].strip()}\n\nMost often\n  {usual(name)}",
                 epilog=f"Guide: {paths[role] / entry['guide']}\nNext:  The answer names the report. Its job-report.json says how the job ended.")
    sub.works = usual(name)
    sub.add_argument("--artifacts", type=Path, required=True, help="new directory outside all inputs")
    module["configure"](sub, name)
    args = sub.parse_args(options.arguments)
    args.command = name
    if receiving:
        check_runtime(paths["reporting"] / "profile")
    job = Job(entry["commands"][name], paths[role])
    protected = [options.root.absolute()] if receiving else []
    job.prepare(args, paths["reporting"] / "schemas", protected)
    return module["execute"](args, job)


def main():
    os.umask(0o077)
    try:
        code, response = execute()
    except Problem as exc:
        code, response = 2, failure(exc.code, str(exc))
    except (OSError, KeyError, TypeError, AttributeError, ValueError, ImportError, RuntimeError, OverflowError) as exc:
        code, response = 1, failure("INCOMPLETE_JOB", f"Check inputs and installation before retrying. {exc}")
    print(json.dumps(response, allow_nan=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
