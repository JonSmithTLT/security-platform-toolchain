#!/usr/bin/env -S python3.12 -I -B
"""Start a job of SPT, or look at the runs so far: `spt run`.

SPT works out the image, the user, the mounts and the folder for the results, and keeps a record of each run in its folder.
docs/tasks/runs.md is the guide.
"""

import argparse
import errno
import contextlib
import io
import json
import os
import re
import shlex
import shutil
import sys
import textwrap
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts"), str(ROOT / "common")]
import run_guard  # noqa: E402

if __name__ == "__main__":
    run_guard.enter()   # Before anything reads a variable of the caller.
import browser_tests  # noqa: E402
import run_jobs as jobs  # noqa: E402
import run_record as records  # noqa: E402
import run_repairs as repairs  # noqa: E402
import run_ticket as tickets  # noqa: E402
import terminal_ui as ui  # noqa: E402
from run_record import Problem  # noqa: E402

from commands import answer, command_help, spt_settings  # noqa: E402

RUN, RUNS, COMPARISON, TICKETS = "spt.run-result/1", "spt.runs/1", "spt.run-comparison/1", "spt.run-tickets/1"
HELP = """\
usage: spt run JOB [OPTIONS]
       spt run YOUR COMMAND

"npm: command not found"? Put spt run in front. The same for node, npx, cmake and make
  spt run npm test              It runs in SPT's image, which has the tools
  spt run ./check.sh            The same with a script of your own, as it is

Start a job in this folder's project. It knows the steps, and says what it found
  spt run build                 Build it and run its tests
  spt run build -- COMMAND      The same with a command of your own. The next builds take it too
  spt run web                   Build a web app, and run its unit tests and its browser tests
  spt run web --live            Show it while you work on it. Each change that you save is there at once
  spt run scan                  Look for secrets and known vulnerabilities, and list the packages
  spt run fuzz [PROGRAM]        Build a program for the fuzzer, and run it with odd inputs until it breaks
  spt run replay [fuzz 3]       Run the crashes of a campaign again, with the source of today
  spt run export PROGRAM        Write all that Ghidra sees in a program into files

Look at the runs so far
  spt run list                  All runs of this project, with how each ended
  spt run show build 3          One run: what it was done with, and where its results are
  spt run ticket [fuzz 3]       Write each bug of a campaign as a page for a ticket, with the files that show it
  spt run stop                  End what runs now, such as a live page
  spt run again build 3         Do it again with the same image and options. Add an option to change one thing
  spt run compare build 3 build 4
                                What was different between two runs
  spt run which PROGRAM         The run that made this program, also if it was copied, renamed or stripped

`spt run fuzz --help` has the options of a job. --json gives each answer in a form for a program.
"""
GUIDE = "docs/tasks/runs.md"
WHAT, WHERE = "What it does", "Where, and for a program"
# For each command: the usual calls, {title: options}, and what to do next. tests/commands.toml has the project on which each call works.
USE = {
    "build": ([("spt run build", "Build the project that you are in"), ("spt run build --compiler gcc16", "The same with GCC 16"),
               ("spt run build -- make release", "With a command of your own")],
              {"How it is built": ["--compiler"]},
              "spt run list shows all builds, and spt run fuzz looks for inputs that break the program."),
    "web": ([("spt run web", "Packages, unit tests, build and browser tests"), ("spt run web --live", "Show it while you work on it")],
            {WHAT: ["--live"]}, "spt run show web opens the results of the newest one. spt browser-tests has more options for Playwright."),
    "command": ([("spt run npm run lint", "A script of package.json"), ("spt run ./check.sh", "A script of your own, as it is"), ("spt run 'npm ci && npm test'", "A line for the shell")],
                {"Where it runs": ["--in"]}, "spt run web and spt run build know the steps themselves, and say what they found."),
    "scan": ([("spt run scan", "Scan the project that you are in")], {}, "spt run show scan has the folder with each list."),
    "fuzz": ([("spt run fuzz reader --time 10m", "Ten minutes, or go on with the campaign that is there"), ("spt run fuzz --cores all", "On every core, until Ctrl+C"),
              ("spt run fuzz --inputs seeds --time 30m", "Start with the files in seeds")],
             {"How long, and how fast": ["--time", "--cores"], "What it runs": ["program", "--inputs", "--new"],
              "How the program is built": ["--checks", "--compiler"]},
             "spt run replay runs the crashes again, and spt run ticket writes each bug as a page for a ticket."),
    "replay": ([("spt run replay", "The crashes of the newest campaign, with the source of today"), ("spt run replay fuzz 1", "Those of another campaign")],
               {"Which crashes": ["of"]}, "spt run compare replay 1 replay 2 says what a repair changed."),
    "export": ([("spt run export rev", "Write all about this program into files"), ("spt run export rev --time 12h", "Stop after twelve hours. The same call goes on from there")],
               {"What is exported": ["program", "--new"], "How long, and how fast": ["--time", "--cores"]},
               "spt run show export has the folder. docs/tasks/ghidra-verbose-export.md says what each file holds."),
    "list": ([("spt run list", "All runs of the project that you are in")], {}, "spt run show build 1 has all about one run."),
    "show": ([("spt run show build 1", "One run"), ("spt run show fuzz", "The newest one of a kind")], {"Which run": ["words"]}, "spt run again build 1 does it again."),
    "ticket": ([("spt run ticket", "The bugs of the newest campaign"), ("spt run ticket fuzz 1", "Those of another one")], {"Which campaign": ["words"]},
               "Paste the page into the ticket and attach the archive beside it."),
    "stop": ([("spt run stop", "End what runs now"), ("spt run stop web 1", "End this one, if several run")], {"Which run": ["words"]}, "spt run list shows what still runs."),
    "compare": ([("spt run compare build 1 build 2", "What was different: source, image, options, inputs and result")], {"Which runs": ["words"]},
                "spt run again build 1 does the older one again, as it was."),
    "which": ([("spt run which reader", "The run that made this file")], {"Which program": ["words"]}, "spt run show build 1 has its source, compiler and options."),
}
# What other programs, or a person in a hurry, call the same.
OTHER_WORDS = {"--timeout": "--time", "--duration": "--time", "--minutes": "--time", "--max-time": "--time", "-j": "--cores", "--jobs": "--cores", "--threads": "--cores",
               "--workers": "--cores", "--corpus": "--inputs", "--seeds": "--inputs", "--seed": "--inputs", "--input": "--inputs", "--sanitizer": "--checks",
               "--sanitizers": "--checks", "--cc": "--compiler", "--toolchain": "--compiler", "--fresh": "--new", "--restart": "--new", "--dir": "--project",
               "--folder": "--project", "--watch": "--live", "--dev": "--live"}
OTHER_COMMANDS = {"test": "build", "compile": "build", "fuzzer": "fuzz", "campaign": "fuzz", "reproduce": "replay", "crashes": "replay", "ghidra": "export",
                  "decompile": "export", "secrets": "scan", "sbom": "scan", "frontend": "web", "serve": "web", "runs": "list", "ls": "list", "status": "list", "kill": "stop",
                  "diff": "compare", "rerun": "again", "repeat": "again", "report": "ticket", "info": "show", "logs": "show"}


def time(text):
    spt_settings.seconds(text)
    return text


def long_time(text):
    if spt_settings.seconds(text) < 60:
        raise argparse.ArgumentTypeError(f"{text!r} is too short. An export needs at least 1m")
    return text


def folder(text):
    return str(Path(text).resolve())


COMPILER = ("--compiler", {"choices": list(jobs.COMPILERS), "help": "gcc is Rocky's GCC 8.5, and gcc16 GCC 16"}, "gcc")
CORES = ("--cores", {"type": spt_settings.cores, "metavar": "NUMBER", "help": "how many processor cores: all, half or a number (default: half)"}, None)
# Kind: (what it does, {option: (name, how argparse reads it, default)}). The record of a run has the same names.
OPTIONS = {
    "build": ("Build the project and run its tests, in a container.", {"compiler": COMPILER}),
    "scan": ("Look for secrets and known vulnerabilities in the project, and list its packages.", {}),
    "export": ("Write all that Ghidra sees in a program into files. One that was stopped or has gaps goes on.", {
        "program": ("program", {"type": folder, "help": "the program"}, None),
        "new": ("--new", {"action": "store_true", "help": "make another export, and keep the one that is there"}, False),
        "time": ("--time", {"type": long_time, "help": "the longest time, such as 12h (default: none)"}, None), "cores": CORES}),
    "fuzz": ("Build a program for the fuzzer and run it with odd inputs. If nothing changed since the last time, it goes on.", {
        "program": ("program", {"nargs": "?", "help": "its name (default: the only one that the build makes)"}, None),
        "time": ("--time", {"type": time, "help": f"how long, such as 30m, 12h or 3d (default: until Ctrl+C, or {jobs.UNATTENDED} if no person is there)"}, None), "cores": CORES,
        "inputs": ("--inputs", {"type": folder, "metavar": "FOLDER", "help": "small valid files to start with (default: the folder seeds or corpus of the project)"}, None),
        "checks": ("--checks", {"choices": jobs.CHECKS, "help": "address finds memory errors that do not crash by themselves (default), none is faster"}, "address"),
        "compiler": ("--compiler", {**COMPILER[1], "choices": [name for name, about in jobs.COMPILERS.items() if about[2]]}, "gcc"),
        "new": ("--new", {"action": "store_true", "help": "start from nothing, and keep the campaign that is there"}, False)}),
    "web": ("Install the packages of a web app, run its unit tests, build it, and test it in Chromium and Firefox.", {
        "live": ("--live", {"action": "store_true", "help": "only show it on this machine while you work on it. Without a person it goes on, and `spt run stop` ends it"}, False)}),
    "replay": ("Run each crash that a campaign found again, with the source of today.", {
        "of": ("of", {"nargs": "*", "metavar": "RUN", "help": "the campaign, such as: fuzz 3 (default: the newest)"}, None)}),
    "command": ("Run a command or a script of your own once, as it is, in SPT's image. Its exit status is the one of the command, or 125 if it was not started.", {
        "in": ("--in", {"choices": list(jobs.IMAGES), "help": "web has Node and the browsers, build the tools for C and C++ (default: the one that has what you call)"}, None)}),
}
COMMAND = ("build", "fuzz", "replay", "command")   # They take a command after --. For the first three it builds the project.
NOT_STARTED = 125   # As with Docker. Every other exit status is the one of a person's own command.


def parser(kind, argv, changes=False):
    """The options of a job. With `changes` only those that somebody gave are in the result, to change a run."""
    about, options = OPTIONS[kind]
    once = kind == "command" and not changes
    made = answer.parser(argv, prog=f"spt run {'again ' * changes}{kind}", description=about, allow_abbrev=False, **use(kind, changes), usage="spt run YOUR COMMAND" if once else None,
                         epilog="These options stand before the command, such as: spt run --in build ./check.sh. What follows it belongs to it." if once else
                         "The command that builds the project can follow after --, such as: -- make release" if kind in COMMAND else None)
    if once:
        made.about(as_typed=lambda words: " ".join(["spt run", *words, "npm run lint"]))
    for name, (flag, how, default) in options.items():
        if flag.startswith("--"):
            made.add_argument(flag, dest=name, default=argparse.SUPPRESS if changes else default, **how)
        elif not changes:
            made.add_argument(flag, default=default, **how) if "nargs" in how else made.add_argument(flag, **how)
    if changes:
        made.add_argument("--new-image", action="store_true", help="take SPT's image of today, and not the one of that run")
    common(made)
    return made


def use(kind, changes=False):
    """What the help of this command has beside its options."""
    calls, parts, then = USE[kind]
    if changes:
        calls, parts = [(f"spt run again {kind} 1", "The same again")], {**parts, "The image": ["--new-image"]}
    return {"calls": calls, "parts": {**parts, WHERE: ["--project", "--json"]}, "guide": GUIDE, "then": then, "meant": OTHER_WORDS}


def common(made):
    made.add_argument("--project", type=folder, metavar="FOLDER", help="the project (default: the one that this folder is in)")
    made.add_argument("--json", action="store_true", help="answer for a program, on standard output")


def project_of(args, kind=None):
    """The project that is meant, if this caller may use it."""
    found = meant(args, kind)
    run_guard.project(found)
    return found


def meant(args, kind):
    """The project: the one that is named, or the checkout that this folder is in. A web app can be a part of it."""
    if args.project:
        found = Path(args.project)
        if not found.is_dir():
            raise Problem("NO_FOLDER", f"{found} is no folder.")
        if kind != "command":
            return found
    here = Path(args.project or Path.cwd()).resolve()   # A command can be about a part of its project.
    root = records.checkout(here)
    if kind == "command" and not root:   # As npm finds the app from a folder in it. A home folder is no project.
        root = next((folder for folder in (here, *here.parents) if (folder / "package.json").is_file() and not Path.home().is_relative_to(folder)), None)
    root = root or here
    if kind == "web":
        above = (folder for folder in (here, *here.parents) if folder == root or root in folder.parents)
        return next((folder for folder in above if jobs.browser_tests.is_project(folder)), here)
    return root


# What a run found

def result(run):
    """What came out, in one line and in numbers. It is read from the files of the job each time, because the record does not have it."""
    try:
        counts, text = RESULTS[run.kind](run)
    except (*browser_tests.DAMAGED, ElementTree.ParseError):
        counts, text = {}, ""   # A job that was killed has left only a part of its files.
    if text and any(gap["code"] == "NOT_COPIED" for gap in run.data["gaps"]):
        text += ". Files that you can't read were not in the build"
    return {"text": text, "counts": counts}


def many(count, word):
    return f"{count:,} {word}{'' if count == 1 else 's'}"


def skipped(suite):
    """The tests of a report in JUnit's form that did not run. Its own count of tests has them too."""
    return sum(case.find("skipped") is not None or case.get("status") in ("notrun", "disabled") for case in suite.iter("testcase") if case.find("failure") is None)


def not_run(count):
    return f", {count} did not run" if count else ""


def of_command(run):
    """Its exit status. What that means, only the command knows."""
    line = " ".join(run.data["options"]["command"].split())
    line = line if len(line) <= 80 else f"{line[:77]}..."
    ended = run.data["ended"] or {}
    return ({}, line) if ended.get("message") or not ended else ({"exit_code": ended["exit_code"]}, f"{line} ended with {ended['exit_code']}")


def of_build(run):
    made, counts, said = len(run.data["made"]), {}, []
    if made:
        counts["programs"] = made
        said.append(f"{many(made, 'program')} made")
    with contextlib.suppress(FileNotFoundError):
        suite = ElementTree.fromstring(jobs.text_of(run.output / "tests.xml"))
        failed = [case.get("name", "") for case in suite.iter("testcase") if case.find("failure") is not None]
        counts["skipped"] = skipped(suite)
        counts["tests"], counts["failed"] = int(suite.get("tests", 0)) - counts["skipped"], int(suite.get("failures", 0))
        if counts["tests"] or counts["skipped"]:
            said.append((f"{counts['failed']} of {many(counts['tests'], 'test')} failed: {', '.join(failed[:5])}" if failed else f"{many(counts['tests'], 'test')} passed") + not_run(counts["skipped"]))
    return counts, ", ".join(said)


def report_of(path):
    """What a scanner itself wrote, which can be a list, or None."""
    try:
        return json.loads(jobs.text_of(path))
    except (OSError, ValueError, RecursionError):
        return None


def first_of(names):
    names = list(dict.fromkeys(names))
    return (": " + ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")) if names else ""


def secrets_in(rows):
    """Each place once, as the scan's own screen counts: one that is in a file now is in its commits too."""
    now = [f"{row['File']}:{row['StartLine']}" for row in rows if not row.get("Commit")]
    files = {(row["File"], row["RuleID"]) for row in rows if not row.get("Commit")}
    old = list(dict.fromkeys((row["File"], row["RuleID"]) for row in rows if (row["File"], row["RuleID"]) not in files))
    return len(now) + len(old), first_of([*now, *(f"{name} in an older commit" for name, _ in old)])


def lacking(run):
    """What a run lacks: what its record says, and what the tools in the images did not do. A count alone looks whole."""
    return [*run.data.get("gaps", ()), *undone(run)]


def undone(run):
    """What the tools in the images say that they did not do, each once, with the parts of the job that it is about."""
    found, gaps = {}, []
    for part in jobs.SCANS if run.kind == "scan" else ("",) if run.kind in ("fuzz", "replay") else ():
        told = jobs.loaded(run.output / part / "job-report.json").get("gaps")
        for gap in told if isinstance(told, list) else ():   # A program of the project can have written there.
            if '"INPUTS_TIMED_OUT"' not in (text := json.dumps(gap, sort_keys=True)):   # The result itself says these.
                found.setdefault(text, (gap, []))[1].append(part)
    for gap, parts in found.values():
        with contextlib.suppress(KeyError, TypeError, AttributeError, ValueError):
            count, at = gap.get("count"), gap.get("at")
            where = at[0] if count == 1 and at else f"{count:,}, such as {at[0]}" if count and at else f"{count:,}" if count else ""
            gaps.append({**gap, "message": f"{', '.join(parts)}{': ' if parts[0] else ''}{without_advice(run.kind, gap['message'])}{f' ({where})' if where else ''}"})
    return gaps


def without_advice(kind, text):
    """The message of a tool without the sentences that name an option of the tool which `spt run` does not have."""
    text, has = text.replace("--corpus", "--inputs"), {flag for flag, *_ in OPTIONS[kind][1].values()}
    return ". ".join(part for part in text.split(". ") if set(re.findall(r"--[a-z][a-z-]*", part)) <= has) or text


NO_MATTER = {"NOT_OPENED", "LEFT_OUT"}   # A scan that has only these has read all that it can. Its exit code says so too.


def of_scan(run):
    counts, more = {}, {}
    for part in jobs.SCANS:
        report = jobs.loaded(run.output / part / "job-report.json")
        if report and not report.get("error"):
            data = report["data"]
            counts[part] = data["component_count"] if part == "package-list" else data["results"]["summary"]["total"] if part == "libraries" else data["finding_count"]
            with contextlib.suppress(AttributeError, KeyError, TypeError):   # A report of another form leaves the count above.
                if part == "secrets":
                    counts[part], more[part] = secrets_in(report_of(run.output / part / "results/secrets/raw/gitleaks.json"))
                elif part == "libraries":
                    more[part] = first_of(row["title"].partition(": ")[0] for row in data["results"]["findings"])
                elif part == "package-list":
                    counts[part] = sum(one.get("type") not in ("file", "operating-system") for one in report_of(run.output / part / "sbom/sbom.cyclonedx.json")["components"])
    names = {"secrets": ("possible secret", "possible secrets"), "libraries": ("vulnerability in lockfiles (OSV)", "vulnerabilities in lockfiles (OSV)"),
             "packages": ("vulnerability in packages (Grype)", "vulnerabilities in packages (Grype)"), "package-list": ("package listed", "packages listed")}
    text = ", ".join(f"{counts[part]} {name[counts[part] != 1]}{more.get(part, '')}" if part in counts else f"{part} not scanned" for part, name in names.items())
    return counts, text + (". Not all could be read" if {gap["code"] for gap in undone(run)} - NO_MATTER else "")


# Ghidra goes on with the half of an analysis that it has, and can find less than in one go.
STOPPED = "Ghidra's analysis was stopped and went on, and can have missed functions. --new makes an export in one go."


def of_export(run):
    """The functions, and what the export itself says that nobody should trust in full."""
    if (run.data["ended"] or {}).get("how") == "failed":
        return {}, ""   # A later run can have made what is there now.
    folder = Path(run.data["results"])
    about, check = jobs.loaded(folder / "manifest.json"), jobs.loaded(folder / "check.json")
    if not about:
        return {}, "not complete yet. The same command goes on"
    missing = sum(len(about[name]) for name in ("timeouts", "errors", "decompile_errors"))
    doubts = [STOPPED] if any((part.get("analysis") or {}).get("cut_by") == "stop" for part in about.get("runs", ())) else []
    doubts += [row["text"] for row in check.get("findings", ())]
    counts = {"functions": about["counts"]["function"]["total"], "missing": missing, "doubts": doubts}
    return counts, many(counts["functions"], "function") + (f", {many(missing, 'item')} missing or without C" if missing else "") + (f". In doubt: {' '.join(doubts)}" if doubts else "")


SLOW = re.compile("(afl|libfuzzer|campaign-input)-hang|replay-timeout")   # The rules of findings about an input that takes too long.


def found_by(run, tool):
    """The different bugs, each once, with the line that it is in. And the findings about inputs that take too long, of which one endless loop
    can have many, so they are not counted as bugs."""
    rows = jobs.loaded(run.output / "results" / tool / "tool-result.json")["findings"]
    slow = [row for row in rows if SLOW.fullmatch(row.get("rule_id") or "")]
    return [named(row) for row in rows if row not in slow], slow


def named(row):
    place = row.get("location") or {}
    return {"what": row["title"].removeprefix("Program error: "), "file": place.get("file"), "line": place.get("line_start")}


def bug_list(bugs):
    return many(len(bugs), "bug") + ": " + ", ".join(f"{bug['what']} in {Path(bug['file'] or 'an unknown file').name}{':' + str(bug['line']) if bug['line'] else ''}" for bug in bugs[:4]) + (" ..." if len(bugs) > 4 else "")


def too_slow(rows, more=""):
    """The inputs that took too long for the fuzzer."""
    limit = (rows[0].get("input_time") or {}).get("allowed_seconds")   # An older image did not say it.
    return f"{many(len(rows), more + 'input')} that {f'took longer than {spt_settings.seconds_text(limit)}' if limit else not_ended(rows)}"


def still_slow(rows):
    """The inputs that take too long in a replay, which knows how long each one took, or that it had not ended when its time was over."""
    late, said = [row for row in rows if "took_seconds" in (row.get("input_time") or {})], []
    if late:
        limit, most = late[0]["input_time"]["allowed_seconds"], max(row["input_time"]["took_seconds"] for row in late)
        said.append(f"{many(len(late), 'input')} that still take{'s' if len(late) == 1 else ''} longer than the {spt_settings.seconds_text(limit)} that the fuzzer allows: "
                    f"{'up to ' if len(late) > 1 else ''}{spt_settings.seconds_text(most)}{places(late)}")
    if rest := [row for row in rows if row not in late]:
        said.append(f"{many(len(rest), 'input')} that {not_ended(rest)}{places(rest)}")
    return said


def not_ended(rows):
    waited = (rows[0].get("input_time") or {}).get("waited_seconds")
    return f"{'does' if len(rows) == 1 else 'do'}n't end {f'within {spt_settings.seconds_text(waited)}' if waited else 'in time'}"


def places(rows):
    found = list(dict.fromkeys(f"{Path(bug['file']).name}:{bug['line']}" for bug in map(named, rows) if bug["file"] and bug["line"]))
    return f"{', in ' if found else ''}{', '.join(found[:3])}"


def campaign_name(run):
    return records.Run(run.folder.parent, {}).name


def of_fuzz(run):
    (bugs, slow), known, late = found_by(run, "fuzzing"), [], set()
    if (bugs or slow) and run.goes_inside:   # A campaign can find a bug again, such as after a stop. The text names only those that are new.
        for part in jobs.parts(jobs.campaign(run)):
            if not part.problem and part.data["started"] < run.data["started"]:
                with contextlib.suppress(KeyError, TypeError, AttributeError):   # One that was killed has no list, or half of one.
                    earlier = found_by(part, "fuzzing")
                    known, late = known + earlier[0], late | {row["raw_source"] for row in earlier[1]}
    new, more = [bug for bug in bugs if bug not in known], [row for row in slow if row.get("raw_source") not in late]
    said = ", and ".join([*([bug_list(new)] if new else []), *([too_slow(more, "more " if run.goes_inside else "")] if more else [])])
    report = jobs.loaded(run.output / "job-report.json")
    if not said and not report.get("error") and report.get("data", {}).get("campaign", {}).get("fuzzed", True):   # Otherwise the error or a gap says why it did not.
        said = f"nothing new since {campaign_name(run)}" if run.goes_inside else "no bug found"
    return {"bugs": bugs, "hangs": len(slow)}, said


def of_replay(run):
    (bugs, slow), cases = found_by(run, "replay-runner"), run.data["inputs"][0]["files"]
    said = ", and ".join([*([bug_list(bugs)] if bugs else []), *still_slow(slow)])
    if not said:
        about = jobs.loaded(run.output / "results/replay-runner/normalized/replay-result.json")
        ran = [row["input"] for row in about.get("results", ())]   # Not all, if somebody stopped it.
        late, limit = sum(re.match(r"\d+-hang-", name) is not None for name in ran), about.get("slow_after_seconds") or about.get("timeout_seconds")
        said = f"none of {many(len(ran) if about else cases, 'input')} crashes it any more" + (
            f", and the {'one' if late == 1 else late} that took too long end{'s' if late == 1 else ''} within {spt_settings.seconds_text(limit)}" if late and limit else "")
    return {"bugs": bugs, "hangs": len(slow), "inputs": cases}, said


def of_web(run):
    """The unit tests, and the browser tests by their outcome. A test that failed first and then passed is flaky."""
    if run.data["options"].get("live"):
        address = jobs.address_of(run) if (there := jobs.is_live(run, run.data["project"])) else None
        return ({"address": address, "stop": f"spt run stop {run.name} --project {shlex.quote(run.data['project'])}"}, f"live at {address}") if address else ({}, "the live page is starting" if there else "the live page is closed")
    counts, said = {}, []
    with contextlib.suppress(FileNotFoundError):
        units = ElementTree.fromstring(jobs.text_of(run.output / "tests.xml"))
        failed = [f"{case.get('classname')}: {case.get('name')}" for case in units.iter("testcase") if case.find("failure") is not None]
        counts["unit"] = {"tests": int(units.get("tests", 0)) - (left := skipped(units)), "failed": failed, "skipped": left}
        said.append(f"unit tests: {outcome(counts['unit'])}{not_run(left)}")
    file = run.output / "browser-tests.json"
    if report := jobs.loaded(file):
        counts["browser"] = browser_tests.outcomes(Path(run.data["project"]), report, file, kept=run.output)
        said.append(f"browser tests: {browser_tests.told(counts['browser'])}")
    return counts, ", ".join(said)


def outcome(counts):
    failed = counts["failed"]
    return f"{len(failed)} of {counts['tests']} failed: {', '.join(failed[:3])}" if failed else f"{counts['tests']} passed"


RESULTS = {"web": of_web, "command": of_command, "build": of_build, "scan": of_scan, "export": of_export, "fuzz": of_fuzz, "replay": of_replay}


def described(run, alive=...):
    """A run for a program: its record, where it is, its state now and what came out."""
    state = records.state(run, alive)
    about = {"name": run.name, "folder": str(run.folder), "state": state, "problem": run.problem, "record": run.data or None, "result": None}
    if records.results_gone(run):
        about["problem"] = f"The results are not in {run.data['results']} any more"
    elif not run.problem:
        about["result"] = result(run)
    return about


# For a person

ROLES = {"finished": "good", "running": "accent", "failed": "bad", "damaged": "bad", "killed": "warn", "stopped": "warn", "unknown": "warn"}


def visible(text):
    """Text for a terminal. The name of a file can have characters that would change what stands there."""
    return "".join(one if one.isprintable() or one == "\n" else "?" for one in text)


def say(text):
    text = visible(text)
    with contextlib.suppress(OSError):   # The terminal can be gone, and a job that is being ended has still to write that down.
        print(ui.paint(f"  {text}", "accent", stream=sys.stderr) if ui.styled(sys.stderr) else f"  {text}", file=sys.stderr, flush=True)


def can_answer():
    """Whether a person is there. An agent can have a terminal too, and would say yes for the person."""
    return sys.stdin.isatty() and sys.stderr.isatty() and not run_guard.strict()


def pick(question, choices):
    """Let a person choose, or return None if nobody is there."""
    if not can_answer():
        return None
    question = visible(question)
    if choices == ["Yes", "No"]:
        print(f"\n  {question} [y/N]: ", end="", file=sys.stderr, flush=True)
        return "Yes" if sys.stdin.readline().strip().lower() in ("y", "yes") else "No"
    print("\n" + "\n".join(f"  {number}  {text}" for number, text in enumerate(map(visible, choices), 1)), file=sys.stderr)
    while True:
        print(f"  {question} Its number, or Enter to stop: ", end="", file=sys.stderr, flush=True)
        typed = sys.stdin.readline().strip()
        if not typed:
            return None
        if typed.isdecimal() and 1 <= int(typed) <= len(choices):
            return choices[int(typed) - 1]


def line(about):
    role = "warn" if about["problem"] and about["state"] == "finished" else ROLES[about["state"]]
    started = ((about["record"] or {}).get("started") or "")[:16].replace("T", " ")
    said = (((about["record"] or {}).get("ended") or {}).get("message"), (about["result"] or {}).get("text"))
    text = " ".join((about["problem"] or ". ".join(part for part in said if part)).split())   # A reason can have a line of its own for a command.
    sign, start = ui.sign("point" if role == "accent" else role), f"{about['name']:<12} {about['state']:<9} {started:<17} "
    return fold(f"  {ui.paint(sign, role)} {start}", 3 + ui.cells(sign + start), ui.cut(text, 300))


def fold(start, at, text):
    """`text` after `start`, which takes `at` columns, in lines that fit the window. With a longer path in it, it stays whole, so that somebody can copy that. Not in the menu:
    the second screen of a terminal cuts what is longer."""
    if not ui.styled() or not text:
        return start + text
    room = ui.size().columns - 1
    if room - at < 24:
        start, at = f"{start.rstrip()}\n    ", 4
    if not isinstance(sys.stdout, ui.Page) and max(map(ui.cells, text.split())) > room - at:
        return start + text
    return start + f"\n{' ' * at}".join(textwrap.wrap(text, max(room - at, 1), break_on_hyphens=False))


def page(about, gaps=()):
    """One run for a person, with what its result lacks."""
    print(f"\n{line(about)}\n")
    details(about)
    told(gaps)


def told(gaps):
    for gap in gaps:
        ui.note("warn", visible(gap["message"]))


def details(about):
    data = about["record"]
    if not data:
        return
    source = data["source"]
    shown = ", ".join(f"{name} {value}" for name, value in data["options"].items() if value not in (None, False, [], ""))
    edits = source["edits"]
    rows = [("Project", data["project"]), ("Commit", source["commit"] and source["commit"][:12] + (f" with {source['edits_total']} edited files: {', '.join(row['path'] for row in edits[:5])}{' ...' if len(edits) > 5 else ''}" if edits else "") or source["unknown"]),
            ("Options", shown), ("Compiler", data["compiler"]), *((f"Image to {row['for']}", f"{row['name']} {row['id'][7:19]}") for row in data["images"]),
            *(("Input", f"{row['path']}, {row['files']} files") for row in data["inputs"]), *((f"Data on {row['for']}", f"of {row['version']}") for row in data["data"]),
            *(("Made", f"{row['path']}  {row['sha256'][:12]}") for row in data["made"][:10]), ("SPT", data["spt"]["version"]),
            *((("Log", path) for path in sorted(Path(about["folder"]).glob("logs/*.log"))) if data["kind"] == "command" else [("Results", data["results"])]), ("Record", f"{about['folder']}/{records.FILE}")]
    for name, value in rows:
        if value:
            print(fold(f"    {name:<18} ", 23, str(value)))


# The commands

def job(kind, argv, project=None, again=None, meant=None):
    """Start a job, or do one again. Return the exit code of its answer. `meant` is what to say if a command is no program, and reads like the name of a job."""
    command, words = None, []
    if "--" in argv and kind in COMMAND:
        at = argv.index("--")
        argv, words = argv[:at], argv[at + 1:]
        # One word is a line for the shell in the container, as with ssh. Several are a program and its arguments.
        # Nothing after -- gives up the command of the last builds.
        command = words[0] if len(words) == 1 else jobs.shlex.join(words)
    args = parser(kind, argv, changes=again is not None).parse_args(argv)
    given = {name: value for name, value in vars(args).items() if name in OPTIONS[kind][1]}
    options = {**again.data["options"], **given} if again else given
    if kind in COMMAND:
        options["command"] = options.get("command") if command is None else command
        if command is not None:
            options.pop("command_from", None)
        elif again and options["command"] is not None and kind != "command":
            options["command_from"] = options.get("command_from") or again.name   # Nobody gave it now.
    if kind == "replay" and not again:
        options["of"] = " ".join(options["of"]) or None

    def work():
        try:
            if kind == "command" and not again:
                options["folder"] = args.project or str(Path.cwd().resolve())
                if " " in command and os.path.isfile(os.path.join(options["folder"], command)):   # Path.is_file() fails for a long line.
                    options["command"] = shlex.quote(command if "/" in command else f"./{command}")   # A script whose name has spaces, and no line for the shell.
            done, code = jobs.start(kind, project or project_of(args, kind), options, say=say, pick=(lambda *_: None) if args.json else pick, quiet=args.json, again=again,
                                    same_images=not getattr(args, "new_image", False), meant=meant)
        except (Problem, OSError) as problem:
            if (made := getattr(problem, "job", None)) and made.run:
                problem.data, problem.gaps = described(made.run), lacking(made.run)
            raise
        about, gaps = (described(done.run), lacking(done.run)) if done.run else (None, done.gaps)
        if args.json:
            if code == 130 and not about:
                print(json.dumps(answer.failed(RUN, "STOPPED", "It was stopped before it began", gaps=gaps)))
            elif about and about["state"] in ("failed", "stopped"):
                print(json.dumps(answer.failed(RUN, about["state"].upper(), (about["record"]["ended"] or {}).get("message") or (about["result"] or {}).get("text") or "", data=about, gaps=gaps)))
            else:
                print(json.dumps(answer.found(RUN, about, gaps=gaps)))
        elif about and kind == "command":   # Standard output has only what the command itself says.
            with contextlib.redirect_stdout(sys.stderr):
                print(f"\n{line(about)}")
                told(gaps)
        elif about:
            page(about, gaps)
            if kind == "web" and not options.get("live") and (more := own_scripts(done.project)):
                ui.note("dim", more)
        elif code == 130:
            print("Stopped before it began", file=sys.stderr)
        return code
    return answered(args.json or bool(meant) and "--json" in words, RUN, work, NOT_STARTED if kind == "command" else 2)


def own_scripts(project):
    """How somebody without npm runs the scripts of a web app in the image that has just tested it, or None. Without this, a script with npm in it is handed over that this machine can't run."""
    if shutil.which("npm"):
        return None
    here = Path.cwd().resolve()
    inside = here.is_relative_to(project)
    begin = "spt run " + ("" if inside else f"--project {shlex.quote(str(project))} ")
    for path in (*sorted(project.glob("*.sh")), *sorted(project.glob("scripts/*.sh"))):
        text = jobs.script_text(path, project) if any(word in path.stem for word in ("check", "test", "verif", "valid", "lint", "build", "ci")) else ""   # And not to deploy it.
        if jobs.calls(text, jobs.IMAGES["web"][2]) and not jobs.calls(text, "spt|docker|podman"):
            name = os.path.relpath(path, here if inside else project)
            return f"{path.name} calls npm, which this machine lacks. In the image it runs like this: {begin}{shlex.quote(name if name.startswith('../') else f'./{name}')}"
    name = next((name for name in ("lint", "typecheck", "check") if name in jobs.scripts_of(project)), None)
    return f"Your own scripts and npm commands run in the same image: {begin}{f'npm run {name}' if name else 'npm test'}"


def answered(as_json, schema, work, failed=2):
    """Do the work, and give a person or a program the reason if it was not possible."""
    try:
        return work()
    except KeyboardInterrupt:
        print("\nStopped", file=sys.stderr)
        return 130
    except BrokenPipeError:
        raise
    except (Problem, OSError) as problem:
        code, details = (problem.code, problem.details) if isinstance(problem, Problem) else ("NOT_POSSIBLE", {})
        text = str(problem)
        if getattr(problem, "errno", None) in (errno.ENOSPC, errno.EDQUOT):
            code, text = "NO_SPACE", f"The drive of {records.results()} is full, or your share of it. Make some room there, and start this again. Earlier results are still there."
        if as_json:
            print(json.dumps(answer.failed(schema, code, text, data=getattr(problem, "data", None), gaps=getattr(problem, "gaps", ()), **details)))
        else:
            print(f"{ui.sign('bad', stream=sys.stderr)} {text}", file=sys.stderr)
        return failed


def split(argv):
    """The words before the first option, and the rest."""
    at = next((number for number, word in enumerate(argv) if word.startswith("-")), len(argv))
    return argv[:at], argv[at:]


def looked(name, about, argv, schema, work, words=None):
    made = answer.parser(argv, prog=f"spt run {name}", description=about, allow_abbrev=False, **use(name))
    if words:
        free = words.startswith("[")
        made.add_argument("words", nargs="*" if free else "+", metavar=words.strip("[]"),
                          help="a file that a build made" if name == "which" else "its name, such as: build 3" + (" (default: the newest one, or the only one that runs)" if free else ""))
    common(made)
    args = made.parse_args(argv)
    return answered(args.json, schema, lambda: work(args))


def show_list(args):
    project = project_of(args)
    found = records.every(project, progress("runs", args.json))
    alive = records.living() if any(not run.problem and not run.data["ended"] for run in found) else set()
    rows = records.together(lambda run: described(run, alive), found, progress("results", args.json))
    if args.json:
        print(json.dumps(answer.found(RUNS, {"project": str(project), "runs": rows}, anything=bool(rows))))
    elif rows:
        print("\n" + "\n".join(line(row) for row in rows))
    else:
        print(f"  {project} has no runs yet. `spt run` says how to start one.")
    return 0


def progress(what, quiet=False):
    """Say how far a slow drive is, but only for a person, and only if it takes long."""
    began = last = records.time.monotonic()

    def tell(done, of):
        nonlocal last
        now = records.time.monotonic()
        if last > began and done == of:
            print(f"\r{'':60}\r", end="", file=sys.stderr, flush=True)
        elif now - began > 1 and now - last > 0.2 and not quiet and sys.stderr.isatty():
            last = now
            print(f"\r  {done:,} of {of:,} {what} read", end="", file=sys.stderr, flush=True)
    return tell


def show_one(args):
    run = records.find(args.words, project_of(args))
    about, gaps = described(run), lacking(run)
    print(json.dumps(answer.found(RUN, about, gaps=gaps))) if args.json else page(about, gaps)
    return 0


def stop(args):
    """End a run. Without a name it is the only one that works now."""
    project = project_of(args)
    if args.words:
        run = records.find(args.words, project)
    else:
        alive = records.living()
        now = [one for one in records.every(project) if not one.problem and (records.state(one, alive) == "running" or one.id in (alive or ()))]
        if not now:
            raise Problem("NOTHING_RUNS", f"Nothing of {project} runs now.")
        names = [one.name for one in now]
        name = names[0] if len(now) == 1 else None if args.json else pick("More than one runs. Which one should end?", [f"{one.name}, since {one.data['started'][11:16]} UTC" for one in now])
        if name is None:
            raise Problem("WHICH_RUN", f"More than one runs: {', '.join(names)}. Name one, such as: spt run stop {names[-1]}", choices=names)
        run = now[names.index(name.partition(",")[0])]
    was = jobs.stop(run, say)
    about, gaps = described(records.read(run.folder)), lacking(run)
    if args.json:
        print(json.dumps(answer.found(RUN, about, gaps=gaps)))
    else:
        if not was:
            say(f"{run.name.capitalize()} did not run any more")
        page(about, gaps)
    return 0


def ticket(args):
    """Write the bugs of a campaign for somebody who does not have SPT. Without a name it is the newest one with a bug."""
    project = project_of(args)
    if args.words:
        run = jobs.campaign(records.find(args.words, project))
        if run.kind != "fuzz":
            raise Problem("NO_CAMPAIGN", f"{run.name.capitalize()} is no fuzzing. Name one that is, such as: spt run ticket fuzz 3")
        found = tickets.bugs(run)
    else:
        campaigns = (one for one in reversed(records.every(project)) if one.kind == "fuzz" and not one.problem and not one.goes_inside)
        run, found = next(((one, its) for one in campaigns if (its := tickets.bugs(one))), (None, []))
    if not found:
        raise Problem("NO_BUGS", f"{run.name.capitalize() if run else f'No campaign of {project}'} found a bug with an input that shows it, so there is nothing to write.")
    gaps = []
    if len(found) > 1 and not args.json:
        names = ["Inputs that take too long" if kind == "hang" else f"{bug['what']} in {bug['file'] or 'an unknown file'}:{bug['line'] or '?'}" for bug, kind in ((named(one[0]), one[2]) for one in found)]
        names = [f"{name} ({number})" if names.count(name) > 1 else name for number, name in enumerate(names, 1)]
        if can_answer():
            chosen = pick("Which bug?", ["All of them", *names])
            if chosen is None:
                return 130
            found = found if chosen == "All of them" else [found[names.index(chosen)]]
    if len(found) > tickets.MOST:
        gaps.append(answer.gap("NOT_ALL", f"{run.name.capitalize()} has {len(found)} different bugs. These are the first {tickets.MOST}"))
    made, first = [], None
    for number, one in enumerate(found[:tickets.MOST], 1):
        try:
            made.append(tickets.write(run, one))
        except (Problem, OSError, ValueError, KeyError, TypeError, AttributeError) as problem:   # Its files come from a container, and can be damaged.
            if getattr(problem, "errno", None) in (errno.ENOSPC, errno.EDQUOT):
                raise
            text = f"Bug {number} of {run.name} has no ticket, because its files can't be read: {problem}"
            first = first or Problem("NOT_WRITTEN", text)
            gaps.append(answer.gap("NOT_WRITTEN", text))
    if first and not made:
        raise first
    if args.json:
        print(json.dumps(answer.found(TICKETS, {"run": run.name, "tickets": made}, gaps=gaps)))
        return 0
    for one in made:
        print(visible(f"\n  {ui.sign('good')} {one['title']}\n    {'Paste':<8} {one['page']}\n    {'Attach':<8} {one['files']}"))
    for gap in gaps:
        ui.note("warn", gap["message"])
    print("\n  Who gets the ticket needs no SPT to see the crash. The archive holds your program, and that has the names of your folders in it. So look at who can read the ticket.")
    return 0


def compare(args):
    project, words = project_of(args), args.words
    # "build 3 build 4", "build-3 build-4", "build 3 4" or two IDs.
    if len(words) == 3 and words[0] in records.KINDS:
        words = [words[0], words[1], words[0], words[2]]
    if len(words) not in (2, 4):
        raise Problem("TWO_RUNS", "Name two runs, such as: spt run compare build 3 build 4")
    half = len(words) // 2
    one, other = (records.find(part, project) for part in (words[:half], words[half:]))
    found, doubt = records.differences(one, other), records.doubt(one, other)
    unseen = None if doubt else records.unseen(one, other)
    if args.json:
        gaps = [answer.gap(code, text) for code, text in (("SOURCE_UNKNOWN", doubt), ("IGNORED_UNKNOWN", unseen)) if text]
        print(json.dumps(answer.found(COMPARISON, {"first": described(one), "second": described(other), "differences": found}, gaps=gaps)))
        return 0
    print(f"\n{line(described(one))}\n{line(described(other))}\n")
    for row in found:
        print(f"    {row['what']}")
        for name, side in ((one.name, "first"), (other.name, "second")):
            print(textwrap.indent(f"{name:<12} {plain(row[side])}", "      "))
    if doubt:
        ui.note("warn", f"Nobody can say whether the source was the same. {doubt}")
    elif not found and unseen:
        ui.note("warn", f"Both were done with the same files of Git, image, options and inputs. {unseen}")
    elif not found:
        print("    Both were done with the same source, image, options and inputs.")
    return 0


def plain(value):
    if isinstance(value, dict):
        return ", ".join(f"{name} {text if text in ('deleted', 'no edit') else text[:12]}" for name, text in value.items())
    return ", ".join(value) if isinstance(value, list) else "none" if value is None else str(value)


def which(args):
    if len(args.words) != 1:
        raise Problem("ONE_PROGRAM", "Name one program.")
    mine = project_of(args) if run_guard.strict() else None
    if mine:
        run_guard.guard.inside(args.words[0], "The program")
    found = records.made_by(Path(args.words[0]))
    if mine:
        found = [one for one in found if Path(one[0].data["project"]).is_relative_to(mine)]
    rows = [{"name": run.name, "folder": str(run.folder), "state": records.state(run), "problem": None, "record": run.data, "result": result(run)} for run, _, _ in found]
    if args.json:
        print(json.dumps(answer.found(RUNS, {"project": None, "runs": rows}, anything=bool(rows))))
        return 0
    if not found:
        print("  No run here made this program.")
    for about, (run, row, key) in zip(rows, found):
        print(f"{line(about)}\n      made it as {run.folder / 'tree' if run.data['options'].get('in_tree') else run.data['project']}/{row['path']}" + ("" if key == "sha256" else ". This copy has other bytes, such as after strip, and the same build ID"))
    return 0


def again(argv):
    words, rest = split(argv)
    before = rest[:rest.index("--")] if "--" in rest else rest   # After it comes a build command, whose -h is its own.
    as_json, asks = "--json" in before, bool({"-h", "--help"} & set(before))
    where = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    where.add_argument("--project", type=folder)
    known = where.parse_known_args(before)[0]
    if not words or asks and not (words[0] in OPTIONS and len(words) == 2):
        print("usage: spt run again RUN [OPTIONS]\n\nDo a run again with the same image, options and inputs, such as: spt run again build 3\n"
              "Options of its job change one thing, such as: spt run again build 3 --compiler gcc16\n--new-image takes SPT's image of today.")
        return 0 if asks else 2

    if asks:
        parser(words[0], before, changes=True).parse_args(["--help"])

    def work():
        run = records.find(words, project_of(known))
        if not Path(run.data["project"]).is_dir():
            raise Problem("PROJECT_GONE", f"The project of {run.name} is not in {run.data['project']} any more.")
        return job(run.kind, rest, Path(run.data["project"]), run)
    return answered(as_json, RUN, work)


LOOKS = {
    "list": ("Show all runs of the project, with how each ended.", RUNS, show_list, None),
    "show": ("Show what a run was done with, and where its results are.", RUN, show_one, "RUN"),
    "ticket": ("Write each bug of a campaign as a page for a ticket, with an archive to attach: the input, the log and the program.", TICKETS, ticket, "[RUN]"),
    "stop": ("End a run that works now, such as a live page. Without a name it is the only one.", RUN, stop, "[RUN]"),
    "compare": ("Say what was different between two runs.", COMPARISON, compare, "RUN"),
    "which": ("Find the run that made a program.", RUNS, which, "PROGRAM"),
}


def works(name, rest):
    """Whether the rest of the words is right for this command."""
    if name == "again" or name in LOOKS and LOOKS[name][3] and not split(rest)[0]:
        return name == "again" and bool(split(rest)[0])
    made = parser(name, [], False) if name in OPTIONS else None
    if made is None:
        return all(word == "--json" or not word.startswith("-") for word in rest)
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            made.parse_args(rest[:rest.index("--")] if "--" in rest else rest)
        except SystemExit:
            return bool({"-h", "--help"} & set(rest[:rest.index("--")] if "--" in rest else rest))
    return True


def names():
    """What can stand behind `spt run`, beside a command of the person's own."""
    return [*(kind for kind in OPTIONS if kind != "command"), *LOOKS, "again"]


def once(argv, meant=None):
    """Do a command of the person's own. The options of SPT stand before it."""
    at = 0
    while argv[at:] and argv[at].startswith("-") and argv[at] != "--":
        at += 2 if argv[at] in ("--in", "--project") else 1
    own, words = argv[:at], argv[at + (argv[at:at + 1] == ["--"]):]
    if words and words[0] in names() and "--" not in argv[:at + 1]:
        end = words.index("--") if "--" in words else len(words)
        return main([*words[:end], *own, *words[end:]])   # A job, with its options in front.
    try:
        return job("command", [*own, "--", *words], meant=meant)
    except SystemExit as wrong:   # A mistake in the options.
        return NOT_STARTED if wrong.code else 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    for stream in (sys.stdout, sys.stderr):
        # A file name on Linux can have bytes that are no text.
        getattr(stream, "reconfigure", lambda **_: None)(errors="backslashreplace")
    name, rest = (argv[0], argv[1:]) if argv else ("--help", [])
    try:
        repairs.leave_root()
    except Problem as problem:
        print(json.dumps(answer.failed(None, problem.code, str(problem)))) if "--json" in rest else print(problem, file=sys.stderr)
        return 2
    if name == "help" and rest and not rest[0].startswith("-"):
        name, rest = rest[0], ["--help"]
    if name in ("-h", "--help", "help"):
        print(HELP, end="")
        print(f"\nGuide: {command_help.guide_place(GUIDE)}")
        return 0
    if name == "web" and "--" in rest:
        at = rest.index("--")
        return once([*rest[:at], "--in", "web", *rest[at:]])
    if name in OPTIONS and (name != "command" or {"-h", "--help"} & set(rest)):
        return job(name, rest)
    if name in LOOKS:
        about, schema, work, words = LOOKS[name]
        return looked(name, about, rest, schema, work, words)
    if name == "again":
        return again(rest)
    right = OTHER_COMMANDS.get(name) or command_help.near(name, names())
    right = "web" if right == "build" and browser_tests.is_project(Path.cwd()) else right
    hint = right and f"Did you mean {right}? This works: {shlex.join(['spt', 'run', right, *rest]) if works(right, rest) else USE.get(right, USE['show'])[0][0][0]}"
    if name not in OTHER_COMMANDS or name == "ls" and set(rest) - {"--json"}:   # `ls -l` is the program.
        return once(argv, hint)
    text = f"There is no `spt run {name}`. It can be: {', '.join(names())}. {hint}"
    if "--json" in rest:
        print(json.dumps(answer.failed(None, "INVALID_ARGUMENTS", text)))
    else:
        print(text, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        code = main()
        if sys.stdout:   # None after `>&-`.
            sys.stdout.flush()
        sys.exit(code)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        sys.exit(141)
