#!/usr/bin/env -S python3.12 -I -B
"""Find the version and the commit that fixed a crash: `spt find-fix`.

It builds your fuzz target at several versions of your Git repository, replays saved crashes on each, and searches for
the commit from which on they are gone. Then it checks that this commit is the reason, before it calls it the fix.
docs/tasks/find-fix.md is the guide.
"""

import contextlib
import fcntl
import fnmatch
import functools
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import unicodedata
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "commands"), str(ROOT / "scripts")]
import answer  # noqa: E402
import command_help  # noqa: E402
import origin  # noqa: E402
import crash_report  # noqa: E402
import run_record  # noqa: E402
import terminal_ui as ui  # noqa: E402

SCHEMA = "spt.find-fix/1"
QA_IMAGE = "registry.internal/security-platform/spt-qa-native:latest"
RESULT = "results/replay-runner/normalized/replay-result.json"
RAW = "results/replay-runner/raw"
GUIDE = "docs/tasks/find-fix.md"
# How often a crash has to appear on the old version, and stay away at the commit that is called the fix.
TIMES = 3
# After so many versions side by side that say nothing, the search ends with a range.
MOST_SKIPPED = 10
MOST_ALIKE = 20
# So many built programs stay until the end, because the checks need the last ones again.
KEPT_PACKAGES = 5
SAME, UNCLEAR, OTHER, GONE, UNKNOWN = "same", "unclear", "other", "gone", "unknown"
CRASHES = (SAME, UNCLEAR, OTHER)
# What the fields of a version say to a person.
WORDS = {SAME: "crashes", UNCLEAR: "crashes, maybe in another way", OTHER: "crashes in another way", GONE: "gone", UNKNOWN: "not known"}
# A file in the output folder that says whose it is. The run that has it locked is the only one.
MARK = ".spt-find-fix"
# An input that is replayed beside the crashes. It shows whether the program runs at all.
CONTROL = "control"
# These would lead Git to another repository than the one that is named, for example inside a hook.
ELSEWHERE = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE",
             "GIT_PREFIX", "GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE", "GIT_REPLACE_REF_BASE",
             "GIT_INTERNAL_SUPER_PREFIX", "GIT_IMPLICIT_WORK_TREE", "GIT_EXTERNAL_DIFF", "GIT_DIFF_OPTS", "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS",
             "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS")
# Lists of what changed. Nearly every commit of some projects adds to one, so it hardly ever fits on another version.
# With an ending of a programming language it is another file, such as history.c.
NOTES = re.compile(r"(changelog|changes|news|history)([-._]?\d[\d.-]*)?(\.(md|markdown|rst|txt|adoc|old))?", re.IGNORECASE)
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)")


class Problem(Exception):
    """A message for the person, with a code for a program."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _environment(**more):
    return {**{key: value for key, value in os.environ.items() if key not in ELSEWHERE}, **more}


def clean(text):
    """Text of a repository or a program without characters that act on a terminal or change how a line reads."""
    return "".join(one if one == "\t" or unicodedata.category(one) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else "\ufffd" for one in text)


def many(count, one, more=None):
    return f"{count:,} {one if count == 1 else more or one + 's'}"


# The history

class Repository:
    """The user's repository. Nothing here changes it."""

    def __init__(self, folder):
        self.folder = folder
        if self.run("rev-parse", "--git-dir", missing=None) is None:
            raise Problem("NO_REPOSITORY", f"{folder} is not a Git repository that you can read.")
        # In a folder of the repository, Git would name files from there.
        self.folder = self.run("rev-parse", "--show-toplevel", missing=None) or folder
        if self.run("rev-parse", "--is-shallow-repository") == "true":
            raise Problem("SHALLOW_REPOSITORY", "This repository has only a part of its history. Run git fetch --unshallow --tags in it first.")

    def run(self, *command, missing=Problem, whole=False):
        # The settings of the user must not change what is read here.
        settings = ("core.quotePath=false", "color.ui=false", "log.showSignature=false", "grep.column=false", "grep.patternType=default", "diff.orderFile=/dev/null")
        done = subprocess.run(["git", "-C", str(self.folder), *(part for one in settings for part in ("-c", one)), *command], capture_output=True,
                              encoding="utf-8", errors="replace", env=_environment(LC_ALL="C", GIT_OPTIONAL_LOCKS="0"))
        if done.returncode and missing is Problem:
            raise Problem("GIT_FAILED", f"git {command[0]} failed: {clean(done.stderr.strip()[-500:])}")
        return missing if done.returncode else done.stdout if whole else done.stdout.strip()

    def lines(self, *command, **more):
        # Only at line feeds, because a title can hold other characters that Python takes for the end of a line.
        found = self.run(*command, **more)
        return found.split("\n") if found else []

    # A run asks the same about hundreds of tags again and again, and the answers stay true.
    @functools.cache
    def commit(self, name):
        found = self.run("rev-parse", "--verify", "--quiet", "--end-of-options", f"{name}^{{commit}}", missing=None)
        if not found:
            raise Problem("NO_VERSION", f"The repository has no version {name}. Is it a tag that you still have to fetch?")
        return found

    @functools.cache
    def parents(self, commit):
        return self.run("rev-list", "--parents", "-n", "1", commit).split()[1:]

    @functools.cache
    def tags(self, option, commit):
        """The tags that are `merged` into a commit, which it contains, or those that `contains` it."""
        return frozenset(self.lines("tag", "--list", f"--{option}", commit))

    @functools.cache
    def contains(self, commit, older):
        return self.run("merge-base", "--is-ancestor", older, commit, missing=None) is not None

    @functools.cache
    def way(self, older, newer):
        """The commits that hold `older`, up to `newer`, oldest first. Of a merge, only the merge, not what it brought.

        If `older` was on a branch that was merged later, the way goes along that branch until the merge.
        """
        parents = {row.split()[0]: row.split()[1:] for row in self.lines("rev-list", "--ancestry-path", "--parents", f"{older}..{newer}")}
        found, commit = [], newer
        while commit in parents:
            found.append(commit)
            commit = next((one for one in parents[commit] if one == older or one in parents), older)
        return found[::-1]

    def between(self, older, newer, paths=()):
        """The same, or only those that change one of these files."""
        way = self.way(older, newer)
        if not paths:
            return way
        touching = {commit for how in ("--first-parent", "--full-history") for commit in self.lines("rev-list", how, f"{older}..{newer}", "--", *paths)}
        return [commit for commit in way if commit in touching]

    def about(self, commit):
        author, date, subject = self.run("log", "-1", "--format=%an%x00%aI%x00%s", commit).split("\0")
        return {"commit": commit, "author": clean(author), "date": date, "title": clean(subject)}

    def releases(self, patterns, skipped):
        """The tags that match, in the order of their version numbers."""
        def fits(tag):
            return any(fnmatch.fnmatchcase(tag, one) for one in patterns) and not any(fnmatch.fnmatchcase(tag, one) for one in skipped)
        return [tag for tag in self.lines("tag", "--list", "--sort=v:refname") if fits(tag)]

    def last_of_each_line(self, tags):
        """Those tags that no other one of them contains, such as the last release of each branch."""
        if len(tags) < 2:
            return tags
        last = set(self.lines("merge-base", "--independent", *(f"{tag}^{{commit}}" for tag in tags)))
        found = []
        for tag in tags:
            if (commit := self.commit(tag)) in last:
                last.remove(commit)     # Two tags on one commit are one version.
                found.append(tag)
        return found

    def copies(self, commit):
        """The commit and those that took it over to another branch: they keep its author, the author's date and the title."""
        what = self.run("log", "-1", "--format=%an%x00%at%x00%s", commit)
        title = what.split("\0")[2]
        rows = self.lines("log", "--all", "--no-merges", "--fixed-strings", f"--grep={title}", "--format=%H%x00%an%x00%at%x00%s") if title else []
        found = [row.split("\0", 1)[0] for row in rows if row.split("\0", 1)[1] == what]
        return [commit, *(one for one in found if one != commit)]

    def changes(self, commit):
        """What a commit changes against its first parent: [(old path, new path, old start, old count, new start, new count, function, removed lines)]."""
        found, old, new, taken, added = [], None, None, 0, 0
        for line in self.lines("diff", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
                               "--inter-hunk-context=0", "-M", "-U0", self.parents(commit)[0], commit):
            # By the counts of the hunk, because a line of the code can look like a header.
            if taken or added:
                if line.startswith("-"):
                    taken -= 1
                    found[-1][-1].append(clean(line[1:].strip()))
                elif line.startswith("+"):
                    added -= 1
            elif line.startswith("--- "):
                old = line[6:].rstrip("\t") if line.startswith("--- a/") else None
            elif line.startswith("+++ "):
                new = line[6:].rstrip("\t") if line.startswith("+++ b/") else None
            elif hunk := HUNK.match(line):
                start, count, now, size, function = hunk.groups()
                taken, added = int(count or 1), int(size or 1)
                found.append((old, new, int(start), taken, int(now), added, function, []))
        return found

    def text(self, commit, path, line):
        rows = self.source(commit, path)
        return clean(rows[line - 1].strip()[:200]) if 0 < line <= len(rows) else ""

    @functools.cache
    def source(self, commit, path):
        return self.run("cat-file", "blob", f"{commit}:{path}", missing="", whole=True).split("\n")


# Crashes

def frames_of(log):
    """The program's own functions on the stack of the crash in this log: [(function, file, line)], the failure first."""
    report = crash_report.read_report(log)
    if report["main_event"] is None:
        return []
    event = next((one for one in report["events"] if one["index"] == report["main_event"]), None)
    if event is None:
        return []
    found = []
    for frame in crash_report.program_stack(report, event):
        place = re.fullmatch(r"(.+?):(\d+)(?::\d+)?", frame.place)
        found.append((frame.name, place[1] if place else frame.place, int(place[2]) if place else None))
    return found


def function_range(rows, name, line):
    """The first and last line of the function `name` that holds this line, by its braces. None if that is not clear."""
    name = re.escape(re.split(r"[(<]", name)[0].rpartition("::")[2])
    start = next((at for at in range(min(line, len(rows)), 0, -1) if name and re.search(rf"(?<![\w.>]){name}\s*\(", rows[at - 1]) and not rows[at - 1].rstrip().endswith(";")
                  and _braces(rows, at, line) is not None), None)
    return None if start is None else (start, _braces(rows, start, line))


def _braces(rows, start, line):
    """The line where the first block after `start` ends, if that block holds `line`."""
    text, depth, opened = "\n".join(rows[start - 1:]), 0, None
    # Comments, strings and characters can hold a brace that is none.
    for part in re.finditer(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|[{};]", text, re.S):
        at = start + text.count("\n", 0, part.start())
        if part[0] == "{":
            depth, opened = depth + 1, opened or at
        elif part[0] == "}" and opened:
            depth -= 1
            if not depth:
                return at if start <= line <= at else None
        elif part[0] == ";" and not opened:
            return None     # A declaration or a call.
    return None


def files_in_repository(places, tracked):
    """The files of the repository that a build calls by these names. A build folder can add or leave out leading folders."""
    by_name = {}
    for path in tracked:
        by_name.setdefault(path.rpartition("/")[2], []).append(path.split("/"))
    found = {}
    for place in places:
        parts, best = [part for part in place.split("/") if part not in ("", ".", "..")], (0, [])
        for path in by_name.get(parts[-1], []) if parts else []:
            common = 0
            while common < min(len(parts), len(path)) and parts[-1 - common] == path[-1 - common]:
                common += 1
            if common > best[0]:
                best = common, ["/".join(path)]
            elif common == best[0]:
                best[1].append("/".join(path))
        if len(best[1]) == 1:       # Of two files that fit as well, neither is known to be the one.
            found[place] = best[1][0]
    return found


# Builds and replays

class Lab:
    """Builds a version and replays the crashes on it. What was done once is kept in the output folder."""

    def __init__(self, args, repository, cases):
        self.args, self.repository, self.cases = args, repository, cases
        self.output, self.work = args.output, args.output / "work"
        self.script = args.output / "build-script"
        self.images = {name: self._image(name) for name in {args.qa_image, args.build_image} - {None}}
        shared = [self.script.read_bytes(), self.images.get(args.build_image, "")]
        self.build_key = _digest(shared)
        control = (self.output / "cases" / CONTROL).read_bytes()
        self.key_parts = [self.build_key, self.images[args.qa_image], args.target_arg, args.timeout, args.max_allocation_mb, control, sorted(cases)]
        self.baseline = self.bad = None
        self.control_crashes = False
        self.tried, self.packages = set(), []
        self.seconds, self.built, self.replays = [], 0, 0
        self.left_out = []

    @property
    def key(self):
        """What a replay depends on besides the version. All are compared with the bad one."""
        return _digest([*self.key_parts, self.bad])

    @staticmethod
    def _image(name):
        try:
            done = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", name], capture_output=True, text=True)
        except FileNotFoundError:
            raise Problem("NO_DOCKER", "Docker is not installed.") from None
        if done.returncode:
            raise Problem("NO_IMAGE", f"There is no image {name} here, or Docker does not answer: {done.stderr.strip()[-300:]}")
        return done.stdout.strip()

    def _run(self, command, log, **more):
        """Run a command with its output in a file. A container is stopped with it."""
        name = f"spt-find-fix-{uuid.uuid4().hex[:12]}"
        if command[:2] == ["docker", "run"]:
            command = [*command[:2], "--name", name, *command[2:]]
        with open(log, "ab") as stream:
            try:
                child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True, **more)
            except OSError as exc:
                raise Problem("BUILD_SCRIPT", f"{command[0]} cannot be started: {exc.strerror}. Is it executable, with a #! line?") from None
            try:
                return child.wait()
            except BaseException:
                for signum in (signal.SIGTERM, signal.SIGKILL):
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(child.pid, signum)
                    if command[:2] == ["docker", "run"]:
                        subprocess.run(["docker", "kill", name], capture_output=True)
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        child.wait(10)
                raise

    # The source

    def _git(self, folder, *command):
        # If the copy lost its .git, Git must not go up and find the repository of the user.
        done = subprocess.run(["git", "-C", str(folder), "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always",
                               "-c", "advice.detachedHead=false", "-c", "user.name=spt", "-c", "user.email=spt@localhost", *command],
                              capture_output=True, encoding="utf-8", errors="replace", env=_environment(LC_ALL="C", GIT_CEILING_DIRECTORIES=str(self.work)))
        return done.returncode == 0, (done.stdout + done.stderr).strip()

    def _source(self, commit, change):
        """Check the version out into a folder of its own. Return None, or why that is not possible.

        `left_out` then has the lists of changes that the added commit changes too, if it fits only without them."""
        self.left_out = []
        source = self.work / "source"
        if not (source / ".git").is_dir() or not (source / ".git/HEAD").is_file():
            _remove(source)
            self.work.mkdir(parents=True, exist_ok=True)
            # It borrows the objects of the repository, so it takes no time and no space.
            common = self.repository.run("rev-parse", "--path-format=absolute", "--git-common-dir")
            good, text = self._git(self.work, "clone", "--quiet", "--shared", "--no-checkout", common, "source")
            if not good:
                raise Problem("GIT_FAILED", f"The repository cannot be copied: {text[-500:]}")
        self._git(source, "reset", "--quiet", "--hard")
        good, text = self._git(source, "checkout", "--quiet", "--force", "--detach", commit)
        if good:
            good, text = self._git(source, "clean", "-ffdxq")
        if not good:
            return f"git could not check it out: {text[-300:]}"
        folders = [Path(self.repository.run("rev-parse", "--path-format=absolute", what)) for what in ("--git-dir", "--git-common-dir")]
        if problem := self._submodules(source, folders):
            return problem
        if change:
            what, other = change
            merge = ["-m", "1"] if len(self.repository.parents(other)) > 1 else []
            good, text = self._git(source, what, "--no-commit", *merge, other)
            if not good:
                self._git(source, "reset", "--quiet", "--hard")
                made, lists = self._without_notes(source, other)
                if not made or not self._git(source, what, "--no-commit", made)[0]:
                    self._git(source, "reset", "--quiet", "--hard")
                    return "CONFLICT"
                self.left_out = lists
            return self._submodules(source, folders)     # The change can be a new version of one.
        return None

    def _without_notes(self, source, commit):
        """Make a copy of a commit that leaves the lists of changes as they were. Return it, and the lists that the commit changes."""
        parent = self.repository.parents(commit)[0]
        good, text = self._git(source, "diff-tree", "-r", "-z", "--raw", "--no-abbrev", "--no-renames", parent, commit)
        rows, lists = text.split("\0"), {}
        for row, path in zip(rows[::2], rows[1::2]):
            old, new, blob = row.removeprefix(":").split()[:3]
            # A link, a program or a submodule with such a name is something else.
            if {old, new} <= {"100644", "000000"} and NOTES.fullmatch(path.rpartition("/")[2]):
                lists[path] = old, blob
        # A name that is no UTF-8 can't be given back to Git as it was.
        if not good or not lists or "\ufffd" in text:
            return None, []
        steps = [("read-tree", commit), *(("update-index", "--force-remove", "--", path) if old == "000000" else ("update-index", "--add", "--cacheinfo", f"{old},{blob},{path}")
                                          for path, (old, blob) in lists.items())]
        made = tree = None
        if all(self._git(source, *step)[0] for step in steps):
            good, tree = self._git(source, "write-tree")
            good, made = self._git(source, "commit-tree", "-p", parent, "-m", "without lists of changes", tree) if good else (False, None)
        self._git(source, "reset", "--quiet", "--hard")
        return (made, list(lists)) if good and made else (None, [])

    def _submodules(self, source, folders):
        """Take submodules from what the user's repository has of them, never from the network."""
        good, text = self._git(source, "config", "--file", ".gitmodules", "-z", "--get-regexp", r"^submodule\..*\.path$")
        for row in text.split("\0") if good else []:
            key, _, path = row.partition("\n")
            if not path:
                continue
            name = key.removeprefix("submodule.").removesuffix(".path")
            tracked, listed = self._git(source, "ls-files", "--stage", "--", path)
            if not tracked or not listed.startswith("160000 "):
                continue
            theirs = next((git / "modules" / name for git in folders if (git / "modules" / name).is_dir()), None)
            if theirs is None or ".." in Path(name).parts:
                return f"the submodule {path} is not in your repository. Run git submodule update --init --recursive there"
            self._git(source, "config", f"submodule.{name}.url", str(theirs))
            good, text = self._git(source, "submodule", "--quiet", "update", "--init", "--force", "--", path)
            if not good:
                return f"your copy of the submodule {path} does not have the commit that this version needs. Run git fetch in it"
            self._git(source / path, "clean", "-ffdxq")
            if problem := self._submodules(source / path, [theirs]):
                return problem
        return None

    # One version

    def _build(self, name, commit, folder, change):
        """Return the package, or None and the reason."""
        package, log = folder / "package", folder / "build.log"
        problem = self._source(commit, change)
        if problem:
            return None, problem
        build = self.work / "build"
        _remove(build)
        _remove(package)
        build.mkdir(parents=True)
        log.unlink(missing_ok=True)
        # The script must never write into the user's folders, and a container must see the same paths.
        made = self.work / "package"
        _remove(made)
        values = {"SPT_PACKAGE": str(made), "SPT_BUILD": str(build), "SPT_VERSION": name, "SPT_COMMIT": commit}
        source = self.work / "source"
        if self.args.build_image:
            objects = self.repository.run("rev-parse", "--path-format=absolute", "--git-common-dir")
            command = ["docker", "run", "--rm", "--init", "--pull=never", "--network=none", *_user(), *(f"--env={key}={value}" for key, value in values.items()),
                       "-v", f"{self.work}:{self.work}", "-v", f"{self.script}:{self.script}:ro", "-v", f"{objects}:{objects}:ro",
                       "-w", str(source), self.args.build_image, "build", "--", str(self.script)]
            code = self._run(command, log)
        else:
            code = self._run([str(self.script)], log, cwd=source, env=_environment(GIT_CEILING_DIRECTORIES=str(self.work), **values))
        if code:
            return None, f"the build script ended with exit code {code}. Its output is in {log.relative_to(self.output)}"
        if not (made / "fuzz-package.json").is_file():
            return None, "the build script made no package in $SPT_PACKAGE"
        shutil.move(made, package)
        return package, None

    def _replay(self, package, folder, turn):
        out = folder / f"replay-{self.key}-{turn}"
        _remove(out)
        out.mkdir()
        command = ["docker", "run", "--rm", "--init", "--pull=never", "--network=none", "--read-only", *_user(), "--cap-drop=ALL",
                   "--security-opt=no-new-privileges", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1g", "--env=JOB_ID=find-fix",
                   "-v", f"{package}:/workspace/package:ro", "-v", f"{self.output / 'cases'}:/workspace/cases:ro", "-v", f"{out}:/artifacts",
                   *(["-v", f"{self.baseline}:/workspace/baseline.json:ro"] if self.baseline else []),
                   self.args.qa_image, "replay", "--package", "package", "--cases", "cases", "--settings=none", f"--timeout={self.args.timeout}",
                   *([f"--max-allocation-mb={self.args.max_allocation_mb}"] if self.args.max_allocation_mb is not None else []),
                   *(["--baseline", "baseline.json"] if self.baseline else []), *(f"--target-arg={one}" for one in self.args.target_arg)]
        self._run(command, folder / "replay.log")
        try:
            rows = json.loads((out / RESULT).read_text(encoding="utf-8"))["results"]
        except (OSError, ValueError, KeyError):
            text = (folder / "replay.log").read_text(errors="replace").strip()[-600:]
            raise Problem("REPLAY_FAILED", f"The replay gave no result. {folder / 'replay.log'} ends with:\n{text}") from None
        found, exits = {}, set()
        for number, row in enumerate(rows, 1):
            key, reason = row.get("crash_key") or {}, row["outcome_reason"] or ""
            state = {"not_reproduced": GONE, "environment_error": UNKNOWN}.get(row["status"], # The bad version has nothing to be compared with.
                                                                                           {"same": SAME, "changed": OTHER}.get(row["comparison"], UNCLEAR) if self.baseline else SAME)
            found[row["input"]] = {"state": state, "key": key.get("value"), "kind": key.get("kind"), "functions": [clean(one) for one in (key.get("stacks") or [[]])[0]],
                                   "reason": reason, "log": f"{out.name}/{RAW}/case-{number:04d}.stderr.log"}
            exits.add(reason if state == GONE and reason.startswith("nonzero_exit") else state)
        if set(found) != {*self.cases, CONTROL}:
            raise Problem("REPLAY_FAILED", f"The replay ended before its last input. See {folder / 'replay.log'}")
        problem = None
        if exits - {UNKNOWN} and not exits & {*CRASHES, GONE}:
            # A program that cannot start ends like one that turns an input away.
            codes = ", ".join(sorted(one.partition(":")[2] for one in exits if one != UNKNOWN))
            problem = (f"the program ended with exit code {codes} for every input, so it is not known whether it read them. "
                       "Give an input that it reads without an error with --control")
        elif self.baseline and found[CONTROL]["state"] in ((OTHER, UNCLEAR) if self.control_crashes else CRASHES):
            problem = "the program crashes there with the control input too, so nothing is known about the others"
        return found, problem

    def version(self, name, commit, *, change=None, times=1, tell=lambda text: None):
        """What each crash does at this version, from an earlier run if there is one.

        `change` is ("cherry-pick" or "revert", commit).
        """
        label = commit[:12] + (f"-{change[0]}-{change[1][:12]}" if change else "")
        folder = self.output / "versions" / label
        folder.mkdir(parents=True, exist_ok=True)
        kept = folder / f"result-{self.key}.json"
        result = _read(kept)
        if result and result["problem"] and (self.args.retry or commit == self.bad) and str(kept) not in self.tried:
            result = None
        if result and result["problem"] == "CONFLICT" and "left_out" not in result:
            result = None       # From a version of SPT that gave up at a list of changes.
        self.tried.add(str(kept))
        result = result or {"name": name, "commit": commit, "folder": str(folder.relative_to(self.output)), "turns": [], "problem": None, "left_out": []}
        if result["problem"] or len(result["turns"]) >= times:
            return result
        package, ready = folder / "package", folder / f"built-{self.build_key}"
        if not (ready.is_file() and (package / "fuzz-package.json").is_file()):
            tell("build")
            began = time.monotonic()
            for old in folder.glob("built-*"):
                old.unlink()
            made, problem = self._build(name, commit, folder, change)
            self.built += 1
            self.seconds.append(time.monotonic() - began)
            result["left_out"] = self.left_out
            if made is None:
                result["problem"] = problem
                _write(kept, result)
                return result
            _write(ready, {"left_out": self.left_out})
        # The package can be from a run with other inputs. Older versions left this file empty.
        result["left_out"] = (_read(ready) or {}).get("left_out", [])
        while len(result["turns"]) < times:
            tell("replay")
            self.replays += 1
            turn, result["problem"] = self._replay(package, folder, len(result["turns"]) + 1)
            result["turns"].append(turn)
            _write(kept, result)
            if result["problem"]:
                break
        self.packages = [one for one in self.packages if one != package] + [package]
        if not self.args.keep_packages:
            while len(self.packages) > KEPT_PACKAGES:
                _drop(self.packages.pop(0))
        return result

    def tidy(self):
        """Remove what only a search needs. The results and logs stay."""
        shutil.rmtree(self.work, ignore_errors=True)
        for package in [] if self.args.keep_packages else (self.output / "versions").glob("*/package"):
            with contextlib.suppress(OSError):
                _drop(package)


def _user():
    return ["--user", f"{os.getuid()}:{os.getgid()}"]


def _digest(values):
    whole = hashlib.sha256()
    for value in values:
        whole.update(hashlib.sha256(value if isinstance(value, bytes) else json.dumps(value).encode()).digest())
    return whole.hexdigest()[:12]


def _remove(path):
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def _drop(package):
    """Remove a built program. Its mark goes first, so that nobody takes half of it for a whole one."""
    for mark in package.parent.glob("built-*"):
        mark.unlink()
    _remove(package)


def _read(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write(path, data):
    new = path.with_name(path.name + ".new")
    new.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    new.replace(path)


def state_of(result, inputs):
    """What a bug does at a version. One of its inputs that still crashes is enough to say that it is there."""
    if result["problem"]:
        return UNKNOWN
    states = {turn[one]["state"] for turn in result["turns"] for one in inputs}
    return next(state for state in (SAME, UNCLEAR, UNKNOWN, OTHER, GONE) if state in states)


# The search

def search(commits, ask, tell=lambda left: None):
    """Find where a crash ends. `commits` are in order. The version before the first has it, and it is gone at the last.

    `ask` says True if it is there, False if it is not and None if that is not known. Return the last place that has
    it, -1 for the version before the first, and the first place where it is gone. `tell` hears how many are left. They are neighbors, unless nothing
    is known about those between them.
    """
    low, high = -1, len(commits) - 1
    unknown = set()
    while high - low > 1:
        middle = (low + high) // 2
        places = sorted((place for place in range(low + 1, high) if place not in unknown), key=lambda place: abs(place - middle))
        for place in places[:MOST_SKIPPED]:
            tell(high - low - 1)
            found = ask(commits[place])
            if found is None:
                unknown.add(place)
                continue
            low, high = (place, high) if found else (low, place)
            break
        else:
            break
    return low, high


class Quiet:
    """Shows nothing."""

    def __enter__(self):
        return self

    def __exit__(self, *error):
        pass

    def at(self, step):
        pass

    def ended(self, result, bugs, again=False):
        pass


class Hunt:
    """All questions about the bugs of one set of crashes."""

    def __init__(self, repository, lab, bad, patterns=(), skipped=(), newest="HEAD", versions=(), only_versions=False, every=False, tell=None, say=lambda text: None, hint=lambda text: None):
        self.repository, self.lab, self.only_versions = repository, lab, only_versions
        self.bad_name, self.bad = bad, repository.commit(bad)
        self.newest_name, self.newest = newest, repository.commit(newest)
        if self.newest != self.bad and repository.contains(self.bad, self.newest):
            raise Problem("NEWEST_IS_OLDER", f"{newest} is from before {bad}, so it can't show a fix. Name newer code with --newest, such as --newest origin/main.")
        self.releases = self._later(repository.releases(patterns, skipped)) if patterns else []
        self.asked, self.every = list(dict.fromkeys(versions)), every
        self.hint = hint
        self.tell, self.say, self.step = tell or (lambda *_: Quiet()), say, ""
        self.names, self.shown, self.said = {}, set(), set()
        self.versions, self.bugs, self.unsteady, self.gaps = {}, [], [], []

    def _later(self, tags):
        """The releases after the bad version, by their numbers. An older line can have newer dates."""
        before = self.repository.tags("merged", self.bad)
        near = self.bad_name if self.bad_name in tags else None
        if near is None:
            older = [tag for tag in tags if tag in before]
            near = older[-1] if older else None
        later = tags[tags.index(near) + 1:] if near else tags
        return [tag for tag in later if tag not in before]

    def name(self, commit):
        return self.names.get(commit) or commit[:10]

    def look(self, commit, name=None, **more):
        if name:
            self.names.setdefault(commit, name)
        with self.tell(self.name(commit), more.get("change"), self.step) as line:
            result = self.lab.version(self.name(commit), commit, tell=line.at, **more)
            # What this run has said already is not said again.
            line.ended(result, self.bugs, again=(commit, more.get("change")) in self.shown)
        self.shown.add((commit, more.get("change")))
        if not more.get("change"):
            known = self.versions.get(commit)
            if known is None or len(result["turns"]) >= len(known["turns"]):
                self.versions[commit] = result
        return result

    def begin(self):
        """Replay on the bad version first. What crashes there is what all others are compared with."""
        self.lab.bad = self.bad
        first = self.look(self.bad, self.bad_name, times=TIMES)
        if first["problem"]:
            raise Problem("BAD_VERSION_NOT_BUILT", f"{self.bad_name} could not be built and run, so there is nothing to compare with: {first['problem']}.")
        folder = self.lab.output / first["folder"]
        self.lab.baseline = folder / f"replay-{self.lab.key}-1" / RESULT
        self.lab.control_crashes = any(turn[CONTROL]["state"] in CRASHES for turn in first["turns"])
        if first["turns"][0][CONTROL]["reason"].startswith("nonzero_exit"):
            self.hint("The program ends with an error for the control input. If a version ends like that for all inputs, nothing can be said about it. "
                      "To avoid that, name an input that it reads without an error with --control.")
        groups = {}
        for name in self.lab.cases:
            runs = [turn[name] for turn in first["turns"]]
            crashed = [run for run in runs if run["state"] not in (GONE, UNKNOWN)]
            if len(crashed) < len(runs):
                self.unsteady.append({"input": self.lab.cases[name], "crashed": len(crashed), "of": len(runs)})
                continue
            groups.setdefault(runs[0]["key"] or name, []).append(name)
        if not groups:
            raise Problem("NO_CRASH", (
                f"No input crashes every time on {self.bad_name}, so nothing can be said about other versions. "
                "Use the same compiler, sanitizers and options as the build that found the crash. If the crash depends on memory that nobody "
                f"set, build with -ftrivial-auto-var-init=pattern, which GCC 16 and Clang know. See {GUIDE}."))
        for number, inputs in enumerate(sorted(groups.values(), key=lambda one: (-len(one), one)), 1):
            run = first["turns"][0][inputs[0]]
            stack = frames_of(folder / run["log"])
            self.bugs.append({"id": f"bug-{number}", "kind": run["kind"] or "unknown", "crash_key": run["key"], "functions": run["functions"], "inputs": inputs,
                              "stack": stack, "verdict": None, "commit": None, "checks": [], "changes": [], "releases": []})
        tracked = self.repository.lines("ls-tree", "-r", "--name-only", self.bad)
        for bug in self.bugs:
            bug["files"] = files_in_repository(dict.fromkeys(place for _, place, _ in bug["stack"] if place), tracked)

    def table(self):
        """The versions that were asked for, the last release of each line and the newest code."""
        wanted = {}
        for name in [*self.asked, *(self.releases if self.every else self.repository.last_of_each_line(self.releases)), self.newest_name]:
            wanted.setdefault(self.repository.commit(name), name)
        wanted.pop(self.bad, None)
        for number, (commit, name) in enumerate(wanted.items(), 1):
            self.step = f"{number} of {len(wanted)}"
            self.look(commit, name)
        self.step = ""

    def there(self, bug, commit, wanted, **more):
        """Whether the crash is still there. `wanted` has the states that count as that."""
        state = state_of(self.look(commit, **more), bug["inputs"])
        return None if state == UNKNOWN or (state == UNCLEAR and UNCLEAR not in wanted) else state in wanted

    def find(self, bug):
        """Set the verdict of a bug, and the commit if there is one."""
        order = [self.newest, *(self.repository.commit(name) for name in reversed([*self.asked, *self.releases]) if self.repository.commit(name) in self.versions)]
        # A version from before the bad one can be without the crash, but nothing was fixed there.
        order = [commit for commit in dict.fromkeys(order) if not self.repository.contains(self.bad, commit)]
        states = {commit: state_of(self.versions[commit], bug["inputs"]) for commit in order}
        bug["newest"] = state_of(self.versions[self.newest], bug["inputs"])
        end = next((commit for state in (GONE, OTHER) for commit in order if states[commit] == state), None)
        if end is None:
            known = [commit for commit in order if states[commit] != UNKNOWN]
            bug["verdict"] = "still_there" if known else "unknown"
            return
        bug["gone_at"] = end
        if self.only_versions:
            bug["verdict"] = "gone" if states[end] == GONE else "changed"
            return
        if bug["id"] not in self.said:
            self.said.add(bug["id"])
            self.say(bug)
        # Where this crash was seen last before that. A version in between can crash in another way, and that alone does not
        # say whether this mistake is still there: another one that comes first hides it.
        seen = [commit for commit, result in self.versions.items() if state_of(result, bug["inputs"]) == SAME and self.repository.contains(end, commit)]
        start = next((one for one in seen if not any(one != other and self.repository.contains(other, one) for other in seen)), None)
        start = start or self.repository.run("merge-base", self.bad, end, missing=None)
        if not start:
            bug.update(verdict="not_found", reason=f"{self.bad_name} and {self.name(end)} have no common history")
            return
        state = state_of(self.look(start), bug["inputs"])
        if state != SAME:
            split = f"where {self.bad_name} and {self.name(end)} split"
            bug.update(verdict="not_found", reason={
                GONE: f"the inputs do not crash {split}. The bug can have come into each line by itself, or only into the one of {self.bad_name}",
                UNKNOWN: f"it is not known whether the bug was there {split}",
            }.get(state, f"the inputs crash {split}, but it is not known to be the same crash"))
            return
        low, high = self._narrow(bug, start, end)
        bug["after"], bug["until"] = low, high
        bug["then"] = state_of(self.versions[high], bug["inputs"])
        if self.repository.parents(high)[:1] != [low]:
            bug.update(verdict="between", count=len(self.repository.between(low, high)))
            return
        bug["commit"] = high
        fork = self.repository.run("merge-base", self.bad, end, missing=None)
        arrived = next((one for one in self.repository.way(fork, end) if self.repository.contains(one, high)), high) if fork else high
        bug["merge"] = arrived if arrived != high else None
        self._check(bug, low, high, end, bug["then"])

    def _narrow(self, bug, low, high):
        """The last version with the crash and the first without it."""
        def ask(commit):
            return self.there(bug, commit, (SAME,))

        def left(count):
            self.step = f"{many(count, 'commit')} left"

        def step(commits):
            nonlocal low, high
            before, after = search(commits, ask, left)
            self.step = ""
            low, high = commits[before] if before >= 0 else low, commits[after]

        # A release in between can have been replayed already.
        known = [commit for commit in self.repository.between(low, high) if commit in self.versions]
        high = next((commit for commit in known if state_of(self.versions[commit], bug["inputs"]) in (GONE, OTHER)), high)
        # Most fixes change a file on the crash's stack, and those are few commits. The next step shows whether this one did.
        if files := sorted(set(bug["files"].values())):
            touching = self.repository.between(low, high, files)
            if touching:
                step([*touching, *([high] if touching[-1] != high else [])])
        while True:
            # The way from `low` to `high`. It comes in by another parent if `low` was on a branch.
            near = next((parent for parent in self.repository.parents(high) if self.repository.contains(parent, low)), low)
            if near == low:
                break
            state = ask(near)
            if state:
                low = near
                break
            if state is None:
                step(self.repository.between(low, high))
                break
            high = near
            step(self.repository.between(low, high))
        # Go into a merge: the fix is a commit of the branch that it brought in.
        while (parents := self.repository.parents(high)) and len(parents) == 2 and parents[0] == low:
            fork = self.repository.run("merge-base", *parents, missing=None)
            commits = self.repository.between(fork, parents[1]) if fork and fork != parents[1] else []
            if not commits or ask(parents[1]) is not False or not self.there(bug, fork, (SAME,)):
                break
            merge, start = high, low
            low, high = fork, parents[1]
            step(commits)
            if self.repository.parents(high)[:1] != [low]:
                low, high = start, merge
                break
        return low, high

    def _check(self, bug, before, commit, end, then):
        """Is this commit the reason? Only then call it the fix."""
        checks = bug["checks"]

        def add(name, good, text, left_out=()):
            if left_out:
                text += (f". It does not fit there with its part for {' and '.join(map(clean, left_out[:3]))}"
                         f"{f' and {len(left_out) - 3} more' if len(left_out) > 3 else ''}, so that was left out")
            checks.append({"check": name, "passed": good, "text": text, "left_out": [clean(one) for one in left_out]})
            return good

        def changed(version, how):
            result = self.look(version, change=(how, commit))
            return state_of(result, bug["inputs"]), result.get("left_out", [])

        steady = self.there(bug, before, (SAME,)) is True and all(
            state_of({"problem": None, "turns": [turn]}, bug["inputs"]) == then for turn in self.look(commit, times=TIMES)["turns"])
        if not self._holds(bug, before, commit, then):
            return
        add("switch", steady, f"The version just before it has this crash. This one {'does not crash' if then == GONE else 'crashes in another way'}, in {TIMES} runs of {TIMES}" if steady else
            f"In {TIMES} runs, this one did not do the same every time")
        moved = False
        if then == GONE:
            state, left_out = changed(self.bad, "cherry-pick")
            moved = add("added", {GONE: True, SAME: False}.get(state), {
                GONE: f"Added to {self.bad_name}, it stops the crash", SAME: f"Added to {self.bad_name}, it does not stop the crash alone",
                UNKNOWN: f"It cannot be added to {self.bad_name}: the code around it differs, or that does not build or gives no answer",
            }.get(state, f"Added to {self.bad_name}, the inputs crash in another way, or that is not clear"), left_out)
            if not moved and end != commit:
                state, left_out = changed(end, "revert")
                moved = add("removed", {SAME: True, GONE: False}.get(state), {
                    SAME: f"Taken out of {self.name(end)}, the crash is back", GONE: f"Taken out of {self.name(end)}, the crash stays away",
                    UNKNOWN: f"It cannot be taken out of {self.name(end)}: later changes build on it, or that does not build or gives no answer",
                }.get(state, f"Taken out of {self.name(end)}, the inputs crash, but it is not known to be the same crash"), left_out)
        level, bug["changes"] = self._touched(bug, before, commit) if steady else (None, [])
        add("place", level in ("line", "function"), {
            "line": "It changes a line on the crash's call stack", "function": "It changes the function that crashes",
            "caller": "It changes a function that leads to the one that crashes, but not the line of the call. It can be the fix, or only turn these inputs away",
            "file": "It changes a file on the crash's call stack, but not in a function that is known to be there",
            None: "It changes nothing on the crash's call stack" if steady else "So it is not known whether it changes the place of the crash"}[level])
        passed = {check["check"]: check["passed"] for check in checks}
        if then != GONE:
            bug["verdict"] = "changed"
        else:
            bug["verdict"] = "fixed" if passed["switch"] and passed["place"] and moved else "stopped"

    def _holds(self, bug, before, after, then):
        """Whether the versions around the end still say what they said. Each run more can change that."""
        for commit, wanted in ((before, SAME), (after, then)):
            if state_of(self.versions[commit], bug["inputs"]) != wanted:
                problem = self.versions[commit]["problem"]
                why = f"{self.name(commit)} could not be built and run again: {problem}" if problem else f"the inputs do not do the same in every run at {self.name(commit)}"
                bug.update(verdict="not_found", reason=why, commit=None, merge=None, changes=[], checks=[])
                return False
        return True

    def _touched(self, bug, before, commit):
        """How near the change is to the crash, and which lines it changes there."""
        result = self.versions[before]
        log = next(turn[one]["log"] for turn in result["turns"] for one in bug["inputs"] if turn[one]["state"] == SAME)
        stack = frames_of(self.lab.output / result["folder"] / log)
        tracked = self.repository.lines("ls-tree", "-r", "--name-only", before)
        files = files_in_repository(dict.fromkeys(place for _, place, _ in stack if place), tracked)
        ranges = {}
        for number, (function, place, line) in enumerate(stack):
            if place in files:
                block = function_range(self.repository.source(before, files[place]), function, line) if line else None
                ranges.setdefault(files[place], []).append((line, block, number == 0))
        order, found = ("line", "function", "caller", "file"), []
        for old, new, start, count, now, size, _, removed in self.repository.changes(commit):
            if old not in ranges:
                continue
            level, line = "file", start
            # Without removed lines, `start` is the line before the new ones.
            last = start + max(count, 1) - 1
            for number, block, inner in ranges[old]:
                if number and count and start <= number <= last:
                    level, line = "line", number
                    break
                if block and start <= block[1] - (not count) and last >= block[0]:
                    level = min(level, "function" if inner else "caller", key=order.index)
            found.append({"near": level, "removed": removed, "before": {"path": old, "line": line, "lines": count, "text": self.repository.text(before, old, line)},
                          "after": None if new is None else {"path": new, "line": now, "lines": size, "text": self.repository.text(commit, new, now) if size else ""}})
        best = min((one["near"] for one in found), key=order.index, default=None)
        return best, [one for one in found if one["near"] == best]

    def spread(self, bug):
        """Where else the fix went, and replay the release that has it first and the one before that."""
        tags = self.releases
        for copy in self.repository.copies(bug["commit"]):
            holds = [tag for tag in tags if tag in self.repository.tags("contains", copy)]
            row = {**self.repository.about(copy), "first_release": holds[0] if holds else None, "before": None, "seen": None}
            if holds:
                parent = self.repository.parents(copy)[0]
                older = [tag for tag in tags if tag != holds[0] and tag in self.repository.tags("merged", parent)]
                row["before"] = older[-1] if older else None
                states = [None if name is None else state_of(self.look(self.repository.commit(name), name), bug["inputs"]) for name in (row["before"], holds[0])]
                row["seen"] = states[1] in ((GONE,) if bug["verdict"] != "changed" else (GONE, OTHER)) and states[0] in (None, SAME)
            bug["releases"].append(row)

    def affected(self, bug):
        """Sort the releases: the crash was seen there, by the history it is probably there, or that is not known.

        The others were run without a crash, or have a fix that was seen to work.
        """
        tags = self.repository.tags
        seen = {commit: state_of(result, bug["inputs"]) for commit, result in self.versions.items()}
        crashed, has_it, gone = ({commit for commit, state in seen.items() if state in states} for states in (CRASHES, (SAME,), (GONE, OTHER, UNCLEAR)))
        copies = [row["commit"] for row in bug["releases"] if bug["verdict"] == "fixed" and row["seen"]]
        # Where the crash was seen in spite of a fix, that one was taken back, or it was not enough.
        broken = {one for one in copies if any(self.repository.contains(commit, one) for commit in crashed)}
        fixed, doubtful = (set().union(*(tags("contains", one) for one in group)) for group in (set(copies) - broken, broken))
        later = set().union(*(tags("contains", commit) for commit in has_it))
        after_gone = set().union(*(tags("contains", commit) for commit in gone))
        found, unknown, unseen, other = [], [], [], []
        for tag in self.releases:
            state = seen.get(self.repository.commit(tag), UNKNOWN)
            if state == SAME:
                found.append({"release": tag, "replayed": True})
            elif state in (OTHER, UNCLEAR):
                other.append(tag)
            elif state == UNKNOWN and tag in fixed:
                unseen.append(tag)
            elif state == UNKNOWN:
                # It holds a version with the crash, and nothing after which the crash was gone.
                if tag in later and tag not in after_gone and tag not in doubtful and bug["verdict"] in ("fixed", "still_there"):
                    found.append({"release": tag, "replayed": False})
                else:
                    unknown.append(tag)
        return found, unknown, unseen, other

    def alike(self, bug):
        """Lines that the fix took out near the crash and that are still elsewhere in the newest code. Only a hint."""
        taken, plain_return = {}, re.compile(r"return\s+-?\w+\s*(\(\s*[A-Z0-9_]*\s*\))?\s*;")    # Those are everywhere.
        for change in bug["changes"]:
            path, start = change["before"]["path"], change["before"]["line"]
            for text in change["removed"]:
                if len(text) >= 12 and re.search(r"\w\s*\(|[=+*/-]", text) and not text.startswith(("//", "/*", "*", "#include")) and not plain_return.fullmatch(text):
                    taken.setdefault(text, path)
        found = []
        for at in dict.fromkeys((bug["commit"], self.newest)):
            for text, path in taken.items():
                rows = self.repository.lines("grep", "-n", "-I", "-F", "-e", text, at, "--", path, missing="")
                same = [row.split(":", 3) for row in rows]
                found += [{"commit": at, "path": row[1], "line": int(row[2]), "text": text} for row in same if len(row) == 4 and row[3].strip() == text]
        return found[:MOST_ALIKE]

    def disagree(self, bug):
        """Pairs where an older version is without the crash and a newer one, which contains it, has it again."""
        states = {commit: state_of(result, bug["inputs"]) for commit, result in self.versions.items()}
        crashed = [commit for commit, state in states.items() if state == SAME]
        # Without the crash before the bug existed is nothing that could come back.
        gone = [commit for commit, state in states.items() if state == GONE and any(self.repository.contains(commit, one) for one in crashed)]
        return [(old, new) for new, state in states.items() if state == SAME for old in gone if self.repository.contains(new, old)]

    def open(self, bug):
        """Whether the newest version still has it, or that is not known, and the verdict alone does not say so."""
        return bug["newest"] in (SAME, UNCLEAR, UNKNOWN) and bug["verdict"] not in ("still_there", "unknown") or (
            bug["newest"] == OTHER and bug["verdict"] not in ("changed", "still_there", "unknown"))

    def run(self):
        self.begin()
        self.table()
        fresh, before = [dict(bug) for bug in self.bugs], None
        # The runs for one bug replay the inputs of all, so they can change what was said about another. So go on until a
        # round adds nothing. A second round is quick, because it knows all versions of the first.
        def known():
            return self.lab.replays, len(self.versions), sum(bool(result["problem"]) for result in self.versions.values())

        while before != known():
            before = known()
            for number, bug in enumerate(self.bugs):
                bug.clear()
                bug.update(fresh[number], checks=[], changes=[], releases=[])
                self.find(bug)
                if bug["commit"]:
                    if self.releases:
                        self.spread(bug)
                    bug["alike"] = self.alike(bug)
                bug["newest"] = state_of(self.versions[self.newest], bug["inputs"])
                bug["affected"], bug["not_known"], bug["with_fix"], bug["other_crash"] = self.affected(bug)


# What came of it

def ranges(tags, order):
    """The releases as ranges of neighbors: "v1.0 to v1.3, v2.0 to v2.1"."""
    found, places = [], sorted(order.index(tag) for tag in tags)
    for place in places:
        if found and place == found[-1][1] + 1:
            found[-1][1] = place
        else:
            found.append([place, place])
    return ", ".join(order[first] if first == last else f"{order[first]} to {order[last]}" for first, last in found)


def place_of(change):
    return f"{change['path']}:{change['line']}"


def headline(bug):
    where = " < ".join(bug["functions"][:3]) or "a function without a name"
    return f"{bug['id']}: {bug['kind']} in {where}, {many(len(bug['inputs']), 'input')}"


def sentences(hunt, bug):
    """What is known about a bug, as (role, text) for a person: the answer first."""
    name, verdict, rows = hunt.name, bug["verdict"], []
    if hunt.open(bug):
        rows.append(("bad", {
            SAME: f"It still crashes at {name(hunt.newest)}, the newest version that was asked for. So what follows is no fix for it.",
            UNCLEAR: f"The inputs still crash at {name(hunt.newest)}, the newest version that was asked for. Whether it is the same crash is not known.",
            OTHER: f"The inputs crash in another way at {name(hunt.newest)}, the newest version that was asked for.",
            UNKNOWN: f"Whether it still crashes at {name(hunt.newest)}, the newest version, is not known."}[bug["newest"]]))

    def commit(one):
        about = hunt.repository.about(one)
        return f"{one[:10]} \"{about['title']}\" ({about['author']}, {about['date'][:10]})"

    if verdict == "fixed":
        rows.append(("good", f"Fixed by {commit(bug['commit'])}."))
    elif verdict == "stopped":
        rows.append(("warn", f"The crash is gone from {commit(bug['commit'])} on, but it is not shown that this commit is the fix."))
    elif verdict == "changed":
        rows.append(("warn", f"The same inputs crash in another way at {name(bug['gone_at'])}." if not bug["commit"] else
                     f"With {commit(bug['commit'])} this crash gives way to another one. The commit can have fixed this mistake, with a second one behind it, or brought one that comes first."))
        if bug["commit"] and bug["newest"] == GONE:
            rows.append(("dim", f"At {name(hunt.newest)} they do not crash. What ended the other crash was not searched for."))
        elif bug["commit"] and bug["newest"] == OTHER:
            rows.append(("dim", f"At {name(hunt.newest)} they crash in another way too."))
    elif verdict == "gone":
        rows.append(("good", f"The inputs do not crash at {name(bug['gone_at'])}. The commit was not searched for."))
    elif verdict == "between":
        rows.append(("warn", f"{'The crash ends' if bug['then'] == GONE else 'This crash gives way to another one'} between {name(bug['after'])} and {name(bug['until'])}. Which of these {many(bug['count'], 'commit')} did it is not known. "
                     + ("Of the versions between them that were tried, none gave a clear answer." if bug["count"] > 1 else "It is a merge, and what it brought together did it.")))
    elif verdict == "still_there":
        rows.append(("bad", f"Not fixed: it still crashes at {name(hunt.newest)}." if bug["newest"] == SAME else
                     f"No fix is known. The inputs still crash at {name(hunt.newest)}. Whether it is the same crash is not known." if bug["newest"] == UNCLEAR else
                     f"No fix is known. {name(hunt.newest)}, the newest version, gave no answer."))
        if hunt.releases:
            rows.append(("dim", f"None of the releases after {hunt.bad_name} that were tried is known to be without it."))
    elif verdict == "not_found":
        at_end = {GONE: f"The inputs do not crash at {name(bug['gone_at'])}. ", OTHER: f"The inputs crash in another way at {name(bug['gone_at'])}. "}
        rows.append(("warn", f"{at_end.get(state_of(hunt.versions[bug['gone_at']], bug['inputs']), '')}No commit can be named: {bug['reason']}."))
    else:
        rows.append(("warn", f"Not known: no version after {hunt.bad_name} was tried and gave an answer."))
    for change in bug["changes"][:3]:
        before, after = change["before"], change["after"]
        if before["text"] and before["lines"]:
            rows.append(("dim", f"Before: {place_of(before)}\n    {before['text']}"))
        if after and after["text"] and after["lines"]:
            rows.append(("dim", f"After: {place_of(after)}\n    {after['text']}"))
    if hunt.releases:
        order = [hunt.bad_name, *hunt.releases]
        seen = [row["release"] for row in bug["affected"] if row["replayed"]]
        likely = [row["release"] for row in bug["affected"] if not row["replayed"]]
        rows.append(("dim", f"Seen to crash: {ranges([hunt.bad_name, *seen], order)}. Versions before {hunt.bad_name} were not looked at."))
        if likely:
            rows.append(("dim", f"Probably affected, by the history: {ranges(likely, order)}. They were not run. To run them, add --every-release."))
        if bug["other_crash"]:
            rows.append(("dim", f"Seen to crash in another way, or not known to be the same crash: {ranges(bug['other_crash'], order)}."))
        if bug["not_known"]:
            rows.append(("warn", f"Not known for {ranges(bug['not_known'], order)}. They were not run or could not be built, and the history does not tell. --every-release runs all."))
        if bug["with_fix"]:
            rows.append(("dim", f"Not run, but the fix is in their history: {ranges(bug['with_fix'], order)}. A later change can have brought the crash back there."))
    with_it = [row for row in bug["releases"] if row["first_release"]]
    if with_it:
        rows.append(("dim", f"First releases with {'the fix' if verdict == 'fixed' else 'this commit'}: " + ", ".join(
            f"{row['first_release']} ({row['commit'][:10]}{'' if row['seen'] else ', where the replay did not confirm it'})" for row in with_it) + "."))
    if verdict in ("stopped", "changed", "fixed"):
        rows += [("good" if check["passed"] else "warn", check["text"] + ".") for check in bug["checks"]]
    if bug.get("alike"):
        rows.append(("warn", "Possibly the same mistake, still there. These lines are the same as one that the fix took out, and nobody tried them:\n" + "\n".join(
            f"    {row['path']}:{row['line']} at {name(row['commit'])}  {row['text']}" for row in bug["alike"])))
    if pairs := hunt.disagree(bug):
        old, new = pairs[0]
        rows.append(("warn", f"It came back: it is gone at {name(old)} and there again at {name(new)}, which is newer. There can be more than one fix."))
    return rows


def plain(text):
    """Text that Markdown shows as it is."""
    return re.sub(r"([\\`*_\[\]<>|#~&])", r"\\\1", clean(text).replace("\t", " "))


def report(hunt, results):
    """The page for a person."""
    lines = [f"# What fixed the crashes of {plain(hunt.bad_name)}", ""]
    for bug, rows in results:
        lines += [f"## {plain(headline(bug))}", ""]
        for _, text in rows:
            first, *code = text.split("\n")
            fence = "`" * max(3, 1 + max((len(run) for run in re.findall("`+", "".join(code))), default=0))
            lines += [f"- {plain(first)}", *(["", f"  {fence}text", *(f"  {line.strip()}" for line in code), f"  {fence}", ""] if code else [])]
        lines += ["", "Inputs: " + ", ".join(plain(hunt.lab.cases[one]) for one in bug["inputs"][:20])
                  + (f" and {len(bug['inputs']) - 20:,} more" if len(bug["inputs"]) > 20 else ""), ""]
    lines += ["## Versions", "", "| Version | Commit | " + " | ".join(bug["id"] for bug in hunt.bugs) + " |", "|---|---|" + "---|" * len(hunt.bugs)]
    for commit, result in shown_versions(hunt):
        cells = [f"not run: {result['problem']}"] * len(hunt.bugs) if result["problem"] else [WORDS[state_of(result, bug["inputs"])] for bug in hunt.bugs]
        name = hunt.names.get(commit) or hunt.repository.about(commit)["title"][:60]
        lines.append(f"| {plain(name)} | {commit[:10]} | " + " | ".join(plain(cell) for cell in cells) + " |")
    if hunt.unsteady:
        lines += ["", "Left out, because they don't crash every time: " + ", ".join(f"{plain(row['input'])} ({row['crashed']} of {row['of']})" for row in hunt.unsteady)]
    return "\n".join([*lines, "", "All of this is about these inputs. Another input can still reach the same mistake in another way.", ""])


def shown_versions(hunt):
    """The bad version, then the releases in their order, then the commits of the search by date."""
    order = {hunt.repository.commit(name): number for number, name in enumerate([*hunt.releases, *hunt.asked])}
    dates = {commit: int(hunt.repository.run("log", "-1", "--format=%ct", commit)) for commit in hunt.versions}
    return sorted(hunt.versions.items(), key=lambda row: (row[0] != hunt.bad, row[0] not in order, order.get(row[0], 0), dates[row[0]]))


def reply(hunt):
    """The answer to a program, in the form of docs/tasks/answers.md."""
    gaps = []
    failed = [hunt.name(commit) for commit, result in hunt.versions.items() if result["problem"]]
    if failed:
        gaps.append(answer.gap("VERSIONS_NOT_BUILT", "These versions could not be built and run, so nothing is known about them.", count=len(failed), at=failed))
    if hunt.unsteady:
        gaps.append(answer.gap("INPUTS_NOT_STEADY", "These inputs don't crash every time and were left out.", count=len(hunt.unsteady),
                               at=[row["input"] for row in hunt.unsteady]))
    unclear = [bug["id"] for bug in hunt.bugs if bug["verdict"] in ("between", "changed", "not_found", "unknown", "stopped")]
    if unclear:
        gaps.append(answer.gap("FIX_NOT_KNOWN", "For these bugs no commit is shown to be the fix.", count=len(unclear), at=unclear))
    if back := [bug["id"] for bug in hunt.bugs if hunt.disagree(bug)]:
        gaps.append(answer.gap("CAME_BACK", "These crashes are gone at a version and there again at a newer one. There can be more than one fix.",
                               count=len(back), at=back))
    if open_ones := [bug["id"] for bug in hunt.bugs if hunt.open(bug) or bug["verdict"] == "still_there" and bug["newest"] != SAME]:
        gaps.append(answer.gap("NEWEST_NOT_FIXED", "What is said about these bugs does not hold for the newest version: the inputs still crash there, or that is not known.",
                               count=len(open_ones), at=open_ones))
    if unclear := sorted({tag for bug in hunt.bugs for tag in bug["not_known"]}, key=hunt.releases.index):
        gaps.append(answer.gap("RELEASES_NOT_KNOWN", "For a bug, nothing is known about these releases. They were not run or could not be built, and the history does not tell.",
                               count=len(unclear), at=unclear))
    bugs = []
    for bug in hunt.bugs:
        bugs.append({
            "id": bug["id"], "verdict": bug["verdict"], "kind": bug["kind"], "crash_key": bug["crash_key"], "functions": bug["functions"],
            "inputs": [hunt.lab.cases[one] for one in bug["inputs"]],
            "commit": hunt.repository.about(bug["commit"]) if bug["commit"] else None, "merge": bug.get("merge"),
            "changes": [{key: change[key] for key in ("near", "before", "after")} for change in bug["changes"]],
            "range": {"after": bug["after"], "until": bug["until"], "commits": bug["count"]} if bug["verdict"] == "between" else None,
            "reason": bug.get("reason"), "checks": bug["checks"], "newest": bug["newest"], "affected": bug["affected"], "not_known": bug["not_known"], "with_fix": bug["with_fix"],
            "other_crash": bug["other_crash"],
            "releases": bug["releases"], "alike": bug.get("alike", [])})
    versions = [{"name": hunt.name(commit), "commit": commit, "problem": result["problem"],
                 "bugs": {bug["id"]: state_of(result, bug["inputs"]) for bug in hunt.bugs}} for commit, result in shown_versions(hunt)]
    return answer.found(SCHEMA, {"bad": {"name": hunt.bad_name, "commit": hunt.bad}, "newest": {"name": hunt.newest_name, "commit": hunt.newest}, "repository": origin.of(hunt.repository.folder),
                                 "bugs": bugs, "versions": versions}, gaps=gaps)


class Line:
    """One line of the screen for one version. It appears when there is something to wait for or something new."""

    def __init__(self, name, change, step):
        what = {None: name, "cherry-pick": f"{name} with the fix", "revert": f"{name} without it"}[change and change[0]]
        self.progress, self.used = ui.Progress(f"{what}, {step}" if step else what), False

    def __enter__(self):
        return self

    def __exit__(self, *error):
        if self.used:
            self.progress.__exit__(*error)

    def at(self, step):
        if not self.used:
            self.used = True
            self.progress.__enter__()
        self.progress.text = {"build": "building", "replay": "replaying the crashes"}[step]

    def ended(self, result, bugs, again=False):
        if again and not self.used:
            return
        if not self.used:
            self.progress.__enter__()
        self.progress.__exit__()
        if result["problem"]:
            self.progress.result(False, "the code around it differs too much" if result["problem"] == "CONFLICT" else result["problem"])
            return
        states = {}
        for bug in bugs:
            states.setdefault(state_of(result, bug["inputs"]), []).append(bug["id"])
        # The first version has no bugs yet: its replay finds them.
        told = "; ".join(f"{WORDS[state]}: {', '.join(names) if len(names) < 6 else many(len(names), 'bug')}" for state, names in states.items())
        self.progress.result(True, (told or "replayed") + ("" if self.used else " (from an earlier run)"))


def collect(path, output, control):
    """Copy the inputs next to the results, once each. Return {name of the copy: the user's name}."""
    files = [path] if path.is_file() else sorted(one for one in path.rglob("*") if one.is_file() and one.name != "README.txt") if path.is_dir() else []
    if not files:
        raise Problem("NO_INPUTS", f"There is no crash input in {path}")
    found, folder = {}, output / "cases"
    _remove(folder)
    folder.mkdir(parents=True)
    for file in files:
        name = hashlib.sha256(file.read_bytes()).hexdigest()[:16]
        if name not in found:
            shutil.copyfile(file, folder / name)
            found[name] = clean(file.name if path.is_file() else file.relative_to(path).as_posix())
    (folder / CONTROL).write_bytes(control.read_bytes() if control else b"")
    return found


def arguments(argv=None):
    parser = answer.parser(argv, prog="spt find-fix", description="Find the version and the commit that fixed a crash.", allow_abbrev=False, guide="docs/tasks/find-fix.md",
                           calls=[(f"spt find-fix --cases crashes --bad v1.0 --build build.sh --build-image {command_help.IMAGES}native-rocky8:latest", "Which commit fixed these crashes, and since when"),
                                  (f"spt find-fix --cases crashes --bad v1.0 --build build.sh --build-image {command_help.IMAGES}native-rocky8:latest --releases 'v*' --only-versions", "Only which releases have them")],
                           parts={"The crash, and how to build": ["--repo", "--cases", "--bad", "--build", "--build-image"],
                                  "Which versions it tries": ["--releases", "--skip", "--version", "--every-release", "--newest", "--only-versions"],
                                  "How an input is run": ["--control", "--target-arg", "--timeout", "--max-allocation-mb", "--qa-image"],
                                  "The result, and another run": ["--output", "--keep-packages", "--retry", "--json"]},
                           then="Give the answer of --json to commands/finding_report.py build --find-fix, for a report with the versions in it.",
                           epilog=(
        "Exit code 0: there is an answer for every bug, also when it is \"not fixed\". 3: an answer with gaps. 1: no answer. 130: you stopped it. "
        "The same command again goes on where it stopped."))
    parser.add_argument("--repo", type=Path, default=Path("."), help="your Git repository (default: this folder). It is not changed")
    parser.add_argument("--cases", type=Path, required=True, help="a crash input, or a folder of them, such as results/fuzzing/evidence/crashes of a campaign")
    parser.add_argument("--bad", required=True, metavar="VERSION", help="the version that crashes: a tag, branch or commit")
    parser.add_argument("--build", type=Path, required=True, metavar="SCRIPT", help="your script that builds the fuzz target in the folder where it starts, and packs it with spt-fuzz-package --output \"$SPT_PACKAGE\"")
    parser.add_argument("--build-image", metavar="IMAGE", help="run the script in this build image, without a network. Otherwise it runs on this machine, and can start its own containers")
    parser.add_argument("--output", type=Path, metavar="FOLDER", help="where the results go. The same one again goes on (default: a folder of its own for these inputs and this version, in SPT's folder)")
    parser.add_argument("--releases", action="append", default=[], metavar="PATTERN", help="tags that are releases, such as 'v*'. Tries the last one of each line, and says which are affected. Can be repeated")
    parser.add_argument("--skip", action="append", default=[], metavar="PATTERN", help="tags to leave out of --releases, such as '*-rc*'. Can be repeated")
    parser.add_argument("--version", action="append", default=[], metavar="VERSION", dest="versions", help="one more version to try. Can be repeated")
    parser.add_argument("--every-release", action="store_true", help="try every release, not only the last of each line. That takes longer and leaves nothing to the history")
    parser.add_argument("--newest", default="HEAD", metavar="VERSION", help="the newest code to look at (default: what is checked out)")
    parser.add_argument("--only-versions", action="store_true", help="only say at which versions it crashes, and do not search for the commit")
    parser.add_argument("--keep-packages", action="store_true", help="keep the built programs, so that other inputs need no new build")
    parser.add_argument("--retry", action="store_true", help="build the versions again whose build failed in an earlier run")
    parser.add_argument("--control", type=Path, metavar="FILE", help="an input that your program reads without an error (default: an empty file). It shows that the program runs")
    parser.add_argument("--target-arg", action="append", default=[], help="an argument of your program, as for qa-native. Can be repeated")
    parser.add_argument("--timeout", default="15", metavar="TIME", help="time for one input, such as 30 or 2m (default: 15 seconds)")
    parser.add_argument("--max-allocation-mb", type=int, help="the limit for one memory request (default: that of qa-native, 1024 MB)")
    parser.add_argument("--qa-image", default=QA_IMAGE, help="the image that replays (default: %(default)s)")
    parser.add_argument("--json", action="store_true", help="print the answer as JSON, and the progress on standard error")
    return parser.parse_args(argv)


def own_folder(args):
    """The results folder when nobody names one: the same again for the same inputs and version, so that the same command goes on."""
    files = sorted(path for path in ([args.cases] if args.cases.is_file() else args.cases.rglob("*")) if path.is_file())
    sums = sorted(hashlib.sha256(path.read_bytes()).hexdigest() for path in files)
    mark = hashlib.sha256("\n".join([str(args.repo.resolve()), args.bad, *sums]).encode()).hexdigest()[:8]
    folder = run_record.results() / run_record.place_of(args.repo) / f"find-fix-{mark}"
    ui.note("dim", f"The results go to {folder}")
    return folder


def prepare(args):
    if not os.getuid():
        raise Problem("ROOT", "Run this as an ordinary user who may use Docker, not as root. The images don't work as root.")
    args.repo, args.cases, args.build = (path.expanduser().absolute() for path in (args.repo, args.cases, args.build))
    args.output = args.output.expanduser().absolute() if args.output else own_folder(args)
    if not args.build.is_file():
        raise Problem("BUILD_SCRIPT", f"There is no build script {args.build}")
    if ":" in str(args.output):
        raise Problem("OUTPUT_FOLDER", "Docker cannot mount a folder with a colon in its name. Use another --output.")
    repository = Repository(args.repo)
    if args.control and not args.control.expanduser().is_file():
        raise Problem("NO_INPUTS", f"There is no control input {args.control}")
    if args.output.exists() and any(args.output.iterdir()) and not (args.output / MARK).is_file():
        raise Problem("OUTPUT_FOLDER", f"{args.output} has other files. Use a new folder, or the one of an earlier run.")
    args.output.mkdir(parents=True, exist_ok=True)
    args.output = args.output.resolve()
    if args.cases.resolve().is_relative_to(args.output) or args.output.is_relative_to(args.cases.resolve()):
        raise Problem("OUTPUT_FOLDER", "The inputs and the output folder must not be in each other. Use another --output.")
    args.lock = open(args.output / MARK, "a")   # Until this run ends.
    try:
        fcntl.flock(args.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Problem("OUTPUT_IN_USE", f"Another run uses {args.output} now.") from None
    script = args.output / "build-script"
    shutil.copyfile(args.build, script)
    script.chmod(0o755)
    return repository, collect(args.cases, args.output, args.control and args.control.expanduser())


def stop(*_):
    raise KeyboardInterrupt


def main(argv=None):
    args = arguments(argv)
    out = sys.stdout
    if args.json:
        sys.stdout = sys.stderr
    for signum in (signal.SIGHUP, signal.SIGTERM):
        if signal.getsignal(signum) is not signal.SIG_IGN:
            signal.signal(signum, stop)
    try:
        repository, cases = prepare(args)
        lab = Lab(args, repository, cases)
        hunt = Hunt(repository, lab, args.bad, args.releases, args.skip, args.newest, args.versions, args.only_versions, args.every_release, Line,
                    lambda bug: ui.heading(f"Searching for the fix of {headline(bug)}"), lambda text: ui.note("warn", text))
        ui.heading(f"Replaying {many(len(cases), 'crash', 'crashes')} on other versions of {args.repo.name}")
        ui.note("dim", "Each line is one version. It is built, then the crashes run on it. You can stop with Ctrl+C and go on later with the same command.")
        hunt.run()
        whole = reply(hunt)
        results = [(bug, sentences(hunt, bug)) for bug in hunt.bugs]
        lab.tidy()
        _write(args.output / "result.json", whole)
        (args.output / "report.md").write_text(report(hunt, results), encoding="utf-8")
        for bug, rows in results:
            ui.heading(headline(bug))
            for role, text in rows:
                ui.note(role, text)
        print()
        if hunt.unsteady:
            ui.note("warn", f"{many(len(hunt.unsteady), 'input')} left out, because they don't crash every time on {hunt.bad_name}: "
                    + ", ".join(f"{row['input']} ({row['crashed']} of {row['of']} runs)" for row in hunt.unsteady[:5]))
        time_each = f", {sum(lab.seconds) / len(lab.seconds):.0f} s for each build" if lab.seconds else ""
        ui.note("dim", f"{many(len(hunt.versions), 'version')} tried{time_each}. The report: {args.output / 'report.md'}")
        if args.json:
            print(json.dumps(whole, ensure_ascii=False), file=out)
        return 3 if whole["gaps"] else 0
    except (Problem, OSError) as exc:
        ui.note("bad", str(exc))
        if args.json:
            print(json.dumps(answer.failed(SCHEMA, getattr(exc, "code", "FILES"), str(exc))), file=out)
        return 1
    except KeyboardInterrupt:
        print("\nStopped. What is done is kept: the same command goes on from here.")
        if args.json:
            print(json.dumps(answer.failed(SCHEMA, "STOPPED", "Stopped. The same command goes on from here.", retry=answer.SAME)), file=out)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
