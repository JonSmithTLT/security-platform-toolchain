#!/usr/bin/env -S python3.12 -I -B
"""Run the browser tests of a web project in Chromium and Firefox, without internet: `spt browser-tests [FOLDER]`.

It installs the packages if that is needed, builds, and tests, all in the frontend image. The page is started by the
tests themselves, or is one that runs already: --address with what you type in your own browser.
docs/tasks/frontend-images.md says what the image promises, and has the plain docker command.
"""

import functools
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / part) for part in ("common", "commands", "scripts")]
import answer  # noqa: E402
import spt_version  # noqa: E402
import terminal_ui as ui  # noqa: E402

SCHEMA = "spt.browser-tests/1"
REGISTRY = "registry.internal/security-platform"
IMAGE = os.environ.get("SPT_FRONTEND_IMAGE") or f"{REGISTRY}/spt-frontend:latest"
OLD_SETTINGS = ("SPT_FRONTEND_NODE_IMAGE", "SPT_FRONTEND_BROWSER_IMAGE")
# Docker gives a container 64 MB, and a browser keeps large pictures there.
MEMORY = "1g"
# A range of versions in package.json, and no tag, file or address.
RANGE = re.compile(r"\s*|[\^~<>=v\s]*(\d|[xX*](?![a-zA-Z]))[^:/]*")
CONFIGS = [f"playwright.config.{end}" for end in ("ts", "mts", "cts", "js", "mjs", "cjs")]

# Playwright ends well if each test was skipped. It gives the number of tests only to a reporter.
COUNT = """const { writeFileSync } = require("node:fs");
module.exports = class {
  onBegin(_, suite) { this.suite = suite; }
  onEnd() {
    const all = this.suite.allTests(), skipped = all.filter((test) => test.outcome() === "skipped").length;
    writeFileSync(FILE, JSON.stringify({ ran: all.length - skipped, skipped }));
  }
  printsToStdio() { return false; }
};
"""


@functools.cache   # once
def say_old_settings():
    """Somebody who chose two images of their own must not get SPT's without a word."""
    for name in OLD_SETTINGS:
        if os.environ.get(name) and not os.environ.get("SPT_FRONTEND_IMAGE"):
            print(f"{name} has no effect since 2.2.1. SPT_FRONTEND_IMAGE names the one image, and without it SPT takes {IMAGE}.", file=sys.stderr)


ELSEWHERE = "docs/tasks/frontend-develop.md has the usual repairs for an app that was made elsewhere."


class Problem(Exception):
    """A message for the person, with a code for a program."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def packages(package):
    """The names that package.json asks for, with their ranges. A person may have written anything there."""
    return {name: wanted for kind in ("devDependencies", "dependencies") if isinstance(package.get(kind), dict) for name, wanted in package[kind].items()}


def is_project(folder):
    """Is this a web project, and not only some folder with a package.json?"""
    try:
        package = read(folder / "package.json")
    except Problem:
        return False
    named = packages(package)
    return any((folder / name).is_file() for name in ("index.html", *CONFIGS)) or not named.keys().isdisjoint(("@playwright/test", "playwright", "vite"))


def read(path, theirs=False):
    """What a file in JSON says, or {} if there is none. One that the tests could write too is `theirs`: no link is followed there, and no more than MOST is read."""
    try:
        with spt_version.opened(path, links=not theirs) as stream:   # A container can put a pipe there, and that would never answer.
            found = json.loads(stream.read(MOST if theirs else -1).decode("utf-8"))
    except (FileNotFoundError, NotADirectoryError):
        return {}
    except (OSError, ValueError, RecursionError) as error:
        raise Problem("UNREADABLE", f"{path} can't be read: {error}") from None
    return found if isinstance(found, dict) else {}


def installed_version(place):
    """The version that an installed package names itself. Some have a file that is no clean text, and npm takes them."""
    try:
        return read(place / "package.json").get("version")
    except Problem:
        return None


def lockfile(folder):
    """The name of the lockfile, and what it has. npm takes the first of its own two."""
    for name in ("npm-shrinkwrap.json", "package-lock.json"):
        if found := read(folder / name):
            return name, found
    return next(((name, {}) for name in ("pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb") if (folder / name).is_file()), (None, {}))


def listed(lock):
    """The packages of a lockfile of npm by their places. npm 6 and older wrote another form, without places, which gives None."""
    found = lock.get("packages")
    return {name: about for name, about in found.items() if isinstance(about, dict)} if isinstance(found, dict) else None


def install(folder, package):
    """What brings the packages of the project into node_modules, as (command, what it replaces), or None.
    What is replaced is (place, version in the lockfile, installed version) for each package that differs."""
    if not packages(package) and not package.get("workspaces"):
        return None
    lock, installed = lockfile(folder)[1], folder / "node_modules"
    command = ["npm", "ci" if lock else "install", "--ignore-scripts"]
    # Vite and Vitest leave a folder with a dot there, also without an install.
    if not installed.is_dir() or not any(not one.name.startswith(".") for one in installed.iterdir()):
        return command, []
    record, other = listed(read(installed / ".package-lock.json")) or {}, []
    for place, about in (listed(lock) or {}).items():
        if "node_modules/" not in place:
            continue
        if about.get("link"):
            if not (folder / place).exists():
                other.append((place, about.get("resolved"), None))
            continue
        # npm keeps no record of what is in the folder of a workspace, and other programs keep none at all.
        has, itself = record.get(place) or {}, installed_version(folder / place)
        now, wanted = has.get("version") or itself, about.get("version")
        if now is None and about.get("optional"):
            continue
        # A folder that somebody replaced keeps its line in the record.
        if now == wanted and itself and plain(itself) != plain(wanted):
            now = itself
        if now and wanted and plain(now) == plain(wanted):
            now = wanted
        # Another copy from Git or an archive often has the same version.
        if now == wanted and has and another_copy(has, about):
            now, wanted = (f"{now} from {one.get('resolved')} ({str(one.get('integrity'))[:16]})" for one in (has, about))
        if now != wanted:
            other.append((place, wanted, now))
    return (command, other) if other else None


def is_range(wanted):
    """Does package.json ask for versions, and not for a tag, a file or an address?"""
    wanted = str(wanted)
    return bool(RANGE.fullmatch(wanted.rpartition("@")[2] if wanted.startswith("npm:") else wanted))


def plain(version):
    """npm writes v1.2.3 as 1.2.3. What follows a plus is no part of the version, and some registries leave it out."""
    return str(version).strip().lstrip("v=").partition("+")[0]


def another_copy(one, other):
    """Do two lines of a lockfile for the same version name different contents?"""
    origins = [str(line.get("resolved")) for line in (one, other)]
    if all(origin.startswith("git") and "#" in origin for origin in origins):
        # The commit says it all. The address has several forms, and the sum is that of a copy that npm packed.
        return len({origin.rpartition("#")[2] for origin in origins}) > 1
    sums = [dict(part.split("-", 1) for part in str(line.get("integrity") or "").split() if "-" in part) for line in (one, other)]
    shared = sums[0].keys() & sums[1].keys()
    if shared:
        return any(sums[0][kind] != sums[1][kind] for kind in shared)
    return any(origin.startswith("file:") for origin in origins) and len(set(origins)) > 1


def upwards(place, name):
    """Where the package at `place` looks for `name`: in its own node_modules, and then further up."""
    while place:
        yield f"{place}/node_modules/{name}"
        place = place.rpartition("/node_modules/")[0]
    yield f"node_modules/{name}"


def found_from(folder, place, name):
    return next((here for here in upwards(place, name) if (folder / here).exists()), None)


def runs_here(place, about):
    """Is an optional package made for the system of the image? Not every lockfile says it, so the name counts too."""
    machine = {"x86_64": "x64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())
    for kind, ours in (("os", "linux"), ("cpu", machine), ("libc", "glibc")):
        named = about.get(kind) or []
        named = [named] if isinstance(named, str) else named
        if f"!{ours}" in named or any(not one.startswith("!") for one in named) and not {ours, "any"} & set(named):
            return False
    return not re.search("musl|wasm32", place)


def asks(package, *kinds):
    """(name, what is asked for) in these parts of a package.json."""
    return [pair for kind in kinds if isinstance(package.get(kind), dict) for pair in package[kind].items()]


def workspaces(folder, package):
    """The folders of the workspaces that package.json names, as places, and the patterns that SPT can't read. As npm does it, `!` takes away what came before."""
    named = package.get("workspaces")
    named = named.get("packages") if isinstance(named, dict) else named
    found, unread = set(), []
    for written in named if isinstance(named, list) else []:
        if not isinstance(written, str):
            continue
        takes_away, patterns = written.startswith("!"), [written.lstrip("!").removeprefix("./").strip("/")]
        while braces := next((match for one in patterns if (match := re.search(r"\{([^{}]*,[^{}]*)\}", one))), None):
            patterns = [one.replace(braces[0], choice) for one in patterns for choice in (braces[1].split(",") if braces[0] in one else [""])]
        for pattern in filter(None, patterns):
            try:
                if set("{}()|") & set(pattern) or ".." in pattern.split("/"):
                    raise ValueError(pattern)
                here = {one.parent.relative_to(folder).as_posix() for one in folder.glob(f"{pattern}/package.json") if "node_modules" not in one.relative_to(folder).parts}
            except (ValueError, NotImplementedError):
                unread.append(written)
                break
            found = found - here if takes_away else found | here
    return sorted(found), unread


def not_compared(folder, package):
    """The packages of which SPT can't say whether they are the right ones, as (place, why). Nothing if the lockfile is not in npm's form: that is said as a whole."""
    file, lock = lockfile(folder)
    places, every = listed(lock), ("dependencies", "devDependencies", "optionalDependencies")
    if file and places is None:
        return []
    places, record, unsure = places or {}, listed(read(folder / "node_modules/.package-lock.json")) or {}, {}

    def asked(place, pairs, known):
        """What a package.json asks for, where no lockfile says what is right."""
        for name, wanted in pairs:
            here = found_from(folder, place, name)
            by = f" by {place}" if place else ""
            if here is None:
                unsure.setdefault(f"{place}/node_modules/{name}".lstrip("/"), f"{name} {wanted}, which is asked for{by}, is not installed")
            elif lock and name in dict(known):
                unsure.setdefault(here, f"{name} {wanted} is asked for{by}, and {file} has {dict(known)[name]}")
            elif place and lock:
                unsure.setdefault(here, f"{name} {wanted} is asked for{by}, and {file} doesn't say so")
            elif not is_range(wanted) and not (folder / here).is_symlink():
                unsure.setdefault(here, f"{name} comes from {wanted}, and no lockfile says which copy is right")
            elif place and str(wanted).strip() not in ("", "*") and not (folder / here).is_symlink():
                unsure.setdefault(here, f"{name} {wanted} is asked for{by}, and no lockfile says which version is right")

    # npm compares what the package.json of the project asks for, but for an optional package it says nothing.
    folders, unread = workspaces(folder, package)
    for pattern in unread:
        unsure["package.json"] = f"SPT can't read {pattern} in workspaces, so it doesn't know what the workspaces ask for"
    addressed = set()
    for place in ("", *folders):
        now, known = package if not place else read(folder / place / "package.json"), places.get(place, {})
        kinds = every if place or not lock else every[2:]
        was = asks(known, *every)
        pairs = [(name, wanted) for name, wanted in asks(now, *kinds) if not lock or (name, wanted) not in was]
        addressed |= {name for name, wanted in asks(now, *every) if str(wanted).startswith(("http:", "https:"))}
        if not place and not lock:
            # Those that npm names as missing are in a gap of their own.
            pairs = [(name, wanted) for name, wanted in pairs if name not in packages(package) or found_from(folder, "", name)]
        asked(place, pairs, was)
    for place, about in places.items():
        if "node_modules/" not in place or about.get("link"):
            continue
        name, here = place.rpartition("node_modules/")[2], (folder / place).exists()
        if here and place not in record and (name in addressed or str(about.get("resolved")).startswith(("git", "file:"))):
            unsure.setdefault(place, f"{name} comes from {about['resolved']}, and npm's own record of the install is gone")
    # An optional package may be missing because it is for another system. So may what only such a package needs.
    for place, about in places.items():
        if place and not about.get("link") and not (folder / place).exists():
            continue
        for name, _ in asks(about, *every):
            wanted = next((one for one in upwards(place, name) if one in places), None)
            needs = places.get(wanted, {})
            if needs.get("optional") and not (folder / wanted).exists() and runs_here(wanted, needs):
                unsure.setdefault(wanted, f"{name} {needs.get('version')} is optional and not installed")
    return sorted(unsure.items())


def asked_for(folder, package, doubted):
    """What package.json asks for and node_modules lacks, in the form of `install`, or None if npm can't say it.
    npm decides what fits a range. It knows a tag, a file or a Git address only by its own record, which a copied folder has no more, so what it says of an address goes into `doubted`, as from `not_compared`."""
    # It only reads, so it gets the project without the right to write.
    line = [f"{word},readonly" if word.startswith("type=bind,") else word
            for word in container(folder, IMAGE, ["npm", "ls", "--json", "--depth=0", "--include=dev"], "--network", "none", "--cap-drop=ALL", "--security-opt=no-new-privileges")]
    done = subprocess.run(sealed(line, line.index(IMAGE)), capture_output=True, text=True)
    started(done.returncode, done.stderr)
    other = []
    try:
        found = json.loads(done.stdout)["dependencies"]
        for name, wanted in sorted(packages(package).items()):
            about = found.get(name, {})
            if about.get("missing") or about.get("invalid") and is_range(wanted):
                other.append((f"node_modules/{name}", wanted, about.get("version")))
            elif about.get("invalid") and set(":/") & set(str(wanted).removeprefix("npm:@").removeprefix("npm:")):
                doubted[f"node_modules/{name}"] = f"npm doesn't find what {wanted} gives in {name} {about.get('version')}"
    except (ValueError, KeyError, AttributeError):
        print(done.stderr, file=sys.stderr)
        return None
    return other


def other_packages(file, other, repair):
    """What the answer lacks if the tests ran with other packages than `file` names."""
    place, version, now = other[0]
    name = place.removeprefix("node_modules/")
    first = f"{name} {now} instead of {version}" if now else f"{name} {version} is missing"
    return answer.gap("OTHER_PACKAGES", f"node_modules is not what {file} names: {first}{f', and {len(other) - 1} more' if len(other) > 1 else ''}. "
                      f"The result is about what is installed. {repair}", count=len(other), at=[place for place, _, _ in other])


def left(path):
    """The same of a report that the tests could write too, and that the answer can do without. {} also for a link, a pipe or half a file."""
    try:
        return read(path, theirs=True)
    except Problem:
        return {}


def network(address):
    """The options with which a container reaches a page by the address that a person uses."""
    host = urlsplit(address).hostname
    if not host or urlsplit(address).scheme not in ("http", "https"):
        raise Problem("INVALID_ADDRESS", f"{address} is no address. Give what you type in your browser, such as http://localhost:3000.")
    if host not in ("localhost", "127.0.0.1", "::1", socket.gethostname()):
        # The name of a container is known only in its own network.
        about = ["docker", "container", "inspect", "--format", "{{json .NetworkSettings.Networks}}"]
        found = subprocess.run([*about, host], capture_output=True, text=True)
        if found.returncode:   # Docker Compose gives its containers other names, and their network knows that of the service.
            boxes = subprocess.run(["docker", "container", "ls", "--quiet", "--filter", f"label=com.docker.compose.service={host}"], capture_output=True, text=True).stdout.split()
            found = subprocess.run([*about, *boxes], capture_output=True, text=True) if len(boxes) == 1 else found
        networks = {name: about["IPAddress"] for name, about in json.loads(found.stdout).items() if about.get("IPAddress")} if found.returncode == 0 else {}
        for name, number in networks.items():
            # In Docker's first network nobody knows the others by name.
            return ["--network", name, *(["--add-host", f"{host}:{number}"] if name == "bridge" else [])]
    return ["--network", "host"]


def settings(folder, address, serve, places, count, tries=None):
    """A Playwright configuration that takes the one of the project, and adds only what is missing. It writes into `places` where the results go,
    and `count` is one more reporter. `tries` is a file for Playwright's JSON report, which has each try of a test."""
    own = next((name for name in CONFIGS if (folder / name).is_file()), None)
    served = {"command": "vite preview --port 4173 --strictPort --host 127.0.0.1", "url": "http://127.0.0.1:4173"} if serve else None
    # Without settings Playwright takes *.test.js too, which are the unit tests in most projects.
    where = next((name for name in ("e2e", "tests/e2e") if (folder / name).is_dir()), None)
    found = {} if own else {"testDir": where} if where else {"testMatch": "**/*.{spec,browser}.{js,mjs,cjs,ts,mts,cts,jsx,tsx}"}
    return own, f"""// Written by `spt browser-tests` for one run.
import {{ writeFileSync }} from "node:fs";
{f'import * as read from "./{own}";' if own else 'const read = {};'}
let own = read.default ?? {{}};
own = own.default ?? own;
const address = {json.dumps(address)};
const served = own.webServer ?? (own.use?.baseURL || address ? undefined : {json.dumps(served)} ?? undefined);
const named = own.reporter === undefined ? [["list"]] : typeof own.reporter === "string" ? [[own.reporter]] : own.reporter;
const shown = named.some(([name]) => name === "html") ? named : [...named, ["html", {{ open: "never", outputFolder: "playwright-report" }}]];
const reporter = [...shown, {f'["json", {{ outputFile: {json.dumps(str(tries))} }}], ' if tries else ''}[{json.dumps(str(count))}]];
const use = {{ screenshot: "only-on-failure", ...own.use }};
if (address) use.baseURL = address;
else if (!own.webServer && served) use.baseURL ??= served.url;
const both = ["chromium", "firefox"].map((name) => ({{ name, use: {{ browserName: name }} }}));
const projects = (own.projects ?? both).map((one) => (address ? {{ ...one, use: {{ ...one.use, baseURL: address }} }} : one));
const html = shown.find(([name]) => name === "html")[1]?.outputFolder ?? process.env.PLAYWRIGHT_HTML_OUTPUT_DIR ?? "playwright-report";
const results = projects.map((one) => one.outputDir ?? own.outputDir ?? "test-results");
if (process.env.TEST_WORKER_INDEX === undefined) writeFileSync({json.dumps(str(places))}, JSON.stringify({{ html, results }}));
export default {{ ...{json.dumps(found)}, ...own, use, projects, reporter, webServer: address ? undefined : served }};
"""


def reporters(more):
    """The numbers of the words after -- that name reporters."""
    return [number for number, one in enumerate(more) if one.startswith("--reporter=") or number and more[number - 1] == "--reporter"]


def with_count(more, count):
    """Reporters on the command line take the place of those in the settings, so those that SPT needs are added there too."""
    found = reporters(more)
    return [f"{one}{'' if 'json' in re.split('[=,]', one) else ',json'},{count}" if number in found else one for number, one in enumerate(more)]


def sealed(line, _at):
    """`spt run` puts a check of its own here when an agent starts it."""
    return line


def container(folder, image, command, *options):
    """A step as this user, in the folder of the project."""
    return ["docker", "run", "--rm", "--init", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", *options,
            *mount(folder), "-w", str(folder), image, *command]


def started(code, said="The line above says why."):
    if code == 125:
        raise Problem("DOCKER_FAILED", f"Docker could not start the image. {said}")


def run(folder, image, command, *options):
    """Run a step. What it says goes to the terminal, and to standard error for a program that reads the answer."""
    terminal = ["-t"] if sys.stdout.isatty() and sys.stderr.isatty() else []
    done = subprocess.run(container(folder, image, command, *terminal, *options), stdout=sys.stderr)
    started(done.returncode)
    return done.returncode


def mount(folder):
    """A folder under its own name, which can have a colon or a comma."""
    place = str(folder).replace('"', '""')
    return ["--mount", f'type=bind,"source={place}","target={place}"']


def written(folder, named, begin):
    """Where this run wrote, and not an earlier one. The project's own code says the name, and can name what is not in the project."""
    place = Path(os.path.normpath(folder / named))
    return str(place) if place.exists() and place.resolve().is_relative_to(folder.resolve()) and place.stat().st_mtime >= begin else None


# What can go wrong with a report that the tests of the project changed.
DAMAGED = (KeyError, TypeError, ValueError, AttributeError, IndexError, OSError, RecursionError)
MOST = 256 << 20   # bytes of a report that SPT reads
LONGEST = 1000   # characters of a reason in an answer


def kept_as(folder, report):
    """{folder with results: its name in a run}. A project can have one folder for each browser."""
    try:
        places = list(dict.fromkeys(os.path.normpath(folder / one["outputDir"]) for one in report["config"]["projects"]))
    except DAMAGED:
        return {}
    places = [one for one in places if not any(one != other and Path(one).is_relative_to(other) for other in places)]
    if len(places) == 1:
        return {places[0]: "screenshots"}
    found = {}
    for number, one in enumerate(places, 1):
        name = f"screenshots/{re.sub(r'[^A-Za-z0-9._-]+', '-', os.path.relpath(one, folder)).strip('.-') or 'results'}"
        while name in found.values():
            name += f"-{number}"
        found[one] = name
    return found


def short(reason):
    """A reason as part of a line."""
    pair = [re.search(rf"^{word}[\w ]*: +(\S.*)$", reason, re.MULTILINE) for word in ("Expected", "Received")]
    text = f"expected {pair[0][1]}, received {pair[1][1]}" if all(pair) else next((one.strip().removeprefix("Error: ") for one in reason.splitlines() if one.strip()), "no reason was given")
    return text if len(text) <= 160 else f"{text[:160]}..."


def outcomes(folder, report, whole, kept=None):
    """What Playwright's JSON report says of each browser test that did not simply pass. A test that failed first and then passed is flaky. `whole` is the file
    that has each reason in full. `kept` is the folder of a run with copies of the results, which the next run does not write over."""
    found = {"expected": [], "flaky": [], "unexpected": [], "skipped": []}
    reasons, copies = [], kept_as(folder, report) if kept else {}

    def place(path):
        path = Path(os.path.normpath(path))
        if kept:
            path = next((kept / name / path.relative_to(source) for source, name in copies.items() if path.is_relative_to(source)), None)
        try:
            return str(path) if path and path.is_file() and path.resolve().is_relative_to((kept or folder).resolve()) else None
        except OSError:   # A name that no file can have.
            return None

    def why(name, results):
        last = next((one for one in reversed(results) if one.get("errors") or one.get("error")), None)
        if not last:
            return
        error = last.get("error") or last["errors"][0]
        text = re.sub(r"\x1b\[[\d;]*m", "", str(error.get("message") or error.get("value") or "")).strip()
        if len(text) > LONGEST:
            text = f"{text[:LONGEST]}... Cut after {LONGEST} of {len(text)} characters. {whole} has all of it."
        at = error.get("location")
        reasons.append({"test": name, "reason": text, "at": f"{os.path.relpath(at['file'], folder)}:{at['line']}" if at else None,
                        "files": [there for one in last.get("attachments", []) if one.get("path") and (there := place(one["path"]))]})

    def walk(suite, file):
        for spec in suite.get("specs", []):
            for test in spec["tests"]:
                name = f"{file}:{spec['line']} {spec['title']} ({test['projectName']})"
                found[test["status"]].append(name)
                if test["status"] == "unexpected":
                    why(name, test["results"])
        for inner in suite.get("suites", []):
            walk(inner, file)
    for suite in report.get("suites", []):
        walk(suite, suite["file"])
    return {"tests": sum(len(found[one]) for one in ("expected", "flaky", "unexpected")), "failed": found["unexpected"], "flaky": found["flaky"], "skipped": len(found["skipped"]),
            "skipped_tests": found["skipped"], "reasons": reasons}


def some(names, most=3):
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def told(tests):
    """The same in one line for a person."""
    why = {one["test"]: short(one["reason"]) for one in tests.get("reasons", [])}
    failed = [f"{name}: {why[name]}" if name in why else name for name in tests["failed"]]
    parts = [(f"{len(failed)} of {tests['tests']} failed" if failed else f"{tests['tests']} passed", "Failed", "; ".join(failed[:3]) + (f"; and {len(failed) - 3} more" if len(failed) > 3 else "")),
             (f"{tests['skipped']} did not run" if tests["skipped"] else "", "Did not run", some(tests.get("skipped_tests", []))),
             (f"{len(tests['flaky'])} only at another try" if tests["flaky"] else "", "At another try", some(tests["flaky"]))]
    # The numbers come first, because a list cuts a long line.
    return ". ".join([", ".join(number for number, _, _ in parts if number), *(f"{word}: {names}" for _, word, names in parts if names)])


def ready(folder, step, say, ask, lacks):
    """Bring the packages of the project, or say what differs. Gives back its package.json. `step(name, folder, image, command, *options)` runs a container."""
    package = read(folder / "package.json")
    needed, (file, lock) = install(folder, package), lockfile(folder)
    wrong, changes, repair = file, "", "Remove node_modules and run this again to test with the right packages."
    by_hand = f"`npm install --ignore-scripts` in the image {IMAGE}"
    others = file and not lock and file.partition("-")[0].partition(".")[0]  # pnpm, yarn or bun
    if needed and others:
        # The next run must still know whose project it is.
        needed[0].append("--no-package-lock")
    doubted = {}
    if not needed and packages(package):
        say("Comparing the installed packages with package.json")
        other = asked_for(folder, package, doubted)
        if other is None:
            lacks(answer.gap("PACKAGES_NOT_COMPARED", "npm could not say whether node_modules has what package.json asks for, so the result can be about other packages."))
        elif other:
            needed, wrong = (["npm", "install", "--ignore-scripts"], other), "package.json"
            if lock:
                # An install from the lockfile alone is refused if it lacks what package.json asks for.
                changes, repair = f" This changes {file} too.", f"Run this in a terminal and answer yes, or run {by_hand}. Both change {file} too."
            if others:
                repair = f"Install with {others}, and then run this again."
    if needed and needed[1] and (others or not ask(f"node_modules in {folder} is not what {wrong} names. Replace it?{changes}")):
        lacks(other_packages(wrong, needed[1], repair))
        needed = None
    if (others or not needed) and file and listed(lock) is None and (packages(package) or package.get("workspaces")):
        lacks(answer.gap("PACKAGES_NOT_COMPARED", f"SPT can't compare {file} with node_modules, so the result can be about other packages. " +
                         (f"It reads only the lockfiles of npm. Now npm installs what fits package.json. Install with {others} for the versions of {file}." if needed else
                          f"It reads only the lockfiles of npm. Install with {others} if the file is newer." if others else
                          f"The file has the form of npm 6 or older. {by_hand} writes the new one.")))
    if needed and step("Installing the packages of the project", folder, IMAGE, needed[0], "--network", "none"):
        raise Problem("INSTALL_FAILED", f"The packages could not be installed. The lines above say why. {ELSEWHERE}" +
                      (f" If {file} doesn't fit package.json, {by_hand} changes it." if "ci" in needed[0] else ""))
    if unsure := sorted({**({} if needed else doubted), **dict(not_compared(folder, package))}.items()):
        lacks(answer.gap("PACKAGES_NOT_COMPARED", f"SPT can't say whether node_modules has the right packages: {unsure[0][1]}{f', and {len(unsure) - 1} more' if len(unsure) > 1 else ''}. "
                         f"The result is about what is installed. To be sure, remove node_modules and run {by_hand}.", count=len(unsure), at=[place for place, _ in unsure]))
    return package


def names_api(folder):
    """Whether the settings of Vite send calls on. This only reads them, so it can be wrong both ways, and nothing but a line for a person depends on it."""
    try:
        return any(re.search(r"\bproxy\b", one.read_text(encoding="utf-8", errors="replace")) for one in folder.glob("vite.config.*") if one.is_file())
    except OSError:
        return False


def tested(folder, address, more, say, ask, gaps, *, start=lambda _name, *asked: run(*asked), installed=lambda _package: None, kept=None):
    """Run the steps. What the answer will lack goes into `gaps`, also if a later step fails. `spt run web` uses this too: `start` then
    runs a step with its name, `installed` is called once the packages are there, and the folder `kept` gets the JSON report."""
    say_old_settings()
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        raise Problem("NO_IMAGE", f"The image {IMAGE} is not here, or Docker doesn't answer. `spt` says which, and how to get it.")
    steps = []

    def step(name, *asked):
        say(name)
        code = start(name, *asked)
        steps.append({"step": name, "exit_code": code})
        return code

    def lacks(gap):
        gaps.append(gap)
        say(gap["message"])

    package = ready(folder, step, say, ask, lacks)
    installed(package)
    built = False
    if not address:
        scripts = package.get("scripts")
        build = ["npm", "run", "build"] if isinstance(scripts, dict) and "build" in scripts else ["vite", "build"] if (folder / "index.html").is_file() else None
        if build and step("Building the page", folder, IMAGE, build, "--network", "none"):
            raise Problem("BUILD_FAILED", f"The page could not be built. The lines above say why. {ELSEWHERE}")
        # A script of the project's own can build anything. Where Vite put its page, only its settings know.
        built = (folder / "dist").is_dir() or bool(build) and (build[0] == "vite" or any(folder.glob("vite.config.*")))
        if names_api(folder):
            say("The browser tests have no network, so they reach no API. Let them answer for it, or test the live page with --address")
    # Beside the project's own settings, so that every relative path in them stays right. A new file, whatever is there.
    with tempfile.TemporaryDirectory(prefix="spt-browser-tests-") as notes, \
            tempfile.NamedTemporaryFile("w", dir=folder, prefix=".spt-playwright-", suffix=".config.mjs", encoding="utf-8") as ours:
        places, counts, count, tries = (Path(notes) / name for name in ("places.json", "tests.json", "count.cjs", "browser-tests.json"))
        tries = kept / tries.name if kept else tries
        count.write_text(COUNT.replace("FILE", json.dumps(str(counts))), encoding="utf-8")
        own, text = settings(folder, address, built, places, count, tries)
        ours.write(text)
        ours.flush()
        begin = int(time.time())
        named = reporters(more)   # Without one, the settings above say where the report goes. A person who asks for JSON gets it where they want it.
        own_json = not named or any("json" in re.split("[=,]", more[number]) for number in named)
        code = step("Testing in the browsers", folder, IMAGE, ["playwright", "test", "--config", Path(ours.name).name, *with_count(more, str(count))],
                    *(network(address) if address else ["--network", "none"]), "--shm-size", MEMORY, "-e", "PLAYWRIGHT_HTML_OPEN=never", *([] if own_json else ["-e", f"PLAYWRIGHT_JSON_OUTPUT_FILE={tries}"]), *mount(notes), *(mount(kept) if kept else []))
        # The code of the project could write there too.
        wrote, tests, all_said = read(places, theirs=True), read(counts, theirs=True), left(tries)
        if wrote and not (isinstance(wrote.get("html"), str) and isinstance(wrote.get("results", []), list) and all(isinstance(one, str) for one in wrote.get("results", []))) or \
                tests and not all(isinstance(tests.get(name), int) for name in ("ran", "skipped")):
            raise Problem("UNREADABLE", "What the browser tests wrote about themselves is not in the form that SPT knows. Something in the project changed it.")
    if code == 3:
        raise Problem("OTHER_PLAYWRIGHT", "The Playwright of the project doesn't fit the browsers. The lines above say what to run.")
    if code == 0 and not tests:
        lacks(answer.gap("TESTS_NOT_COUNTED", "Playwright ended well, and SPT can't say whether a test ran, because an option after -- took the place of its settings."))
    elif code == 0 and not tests["ran"]:
        lacks(answer.gap("NO_TEST_RAN", f"No test ran: all {tests['skipped']} were skipped." if tests["skipped"] else "Playwright ended well, and no test ran."))
    report = written(folder, f"{wrote['html']}/index.html", begin) if wrote else None
    results = [place for named in dict.fromkeys(wrote.get("results", [])) if (place := written(folder, named, begin))]
    try:
        found = outcomes(folder, all_said, report or "The output above") if all_said.get("config") else None
    except DAMAGED:
        found = None
    return {"folder": str(folder), "passed": code == 0 and tests.get("ran") != 0, "steps": steps, "address": address, "settings": own, "report": report,
            "results": results[0] if results else None, "all_results": results, "tests": found}, code


def main():
    parser = answer.parser(prog="spt browser-tests", description="Run the browser tests of a web project in Chromium and Firefox, without internet.",
                           calls=[("spt browser-tests", "All tests of the project in this folder, in both browsers"), ("spt browser-tests -- --project firefox", "Only one browser")],
                           parts={"What is tested": ["folder", "--address"], "For a program": ["--json"]}, guide="docs/tasks/frontend-develop.md", meant={"--url": "--address", "--base-url": "--address"},
                           then="spt run web builds the app too, runs its unit tests, and keeps a record of the run.",
                           epilog="Options after -- go to Playwright, such as -- --project firefox.")
    parser.add_argument("folder", nargs="?", default=".", help="the web project (default: this folder)")
    parser.add_argument("--address", help="test a page that runs already, such as http://localhost:3000")
    parser.add_argument("--json", action="store_true", help="answer for a program, on standard output")
    argv, more = sys.argv[1:], []
    if "--" in argv:
        at = argv.index("--")
        argv, more = argv[:at], argv[at + 1:]
    args = parser.parse_args(argv)
    folder = Path(args.folder).resolve()

    def ask(question):
        if args.json or not (sys.stdin.isatty() and sys.stderr.isatty()):
            return False
        print(f"{question} [y/N]: ", end="", file=sys.stderr, flush=True)
        return sys.stdin.readline().strip().lower() in ("y", "yes")

    gaps = []
    try:
        if not folder.is_dir():
            raise Problem("NO_FOLDER", f"{folder} is no folder.")
        if not any((folder / name).is_file() for name in ("package.json", "index.html", *CONFIGS)):
            raise Problem("NO_PROJECT", f"{folder} has no package.json, no index.html and no settings for Playwright. Name the folder of the web project.")
        data, code = tested(folder, args.address, more, lambda text: print(ui.paint(f"  {text}", "accent"), file=sys.stderr, flush=True), ask, gaps)
    except KeyboardInterrupt:
        print("\nStopped", file=sys.stderr)
        return 130
    except (Problem, OSError) as problem:
        if not isinstance(problem, Problem):
            problem = Problem("NOT_POSSIBLE", f"{problem.filename or folder}: {problem.strerror or problem}")
        if args.json:
            print(json.dumps(answer.failed(SCHEMA, problem.code, str(problem), gaps=gaps)))
        else:
            print(f"{ui.sign('bad')} {problem}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(answer.found(SCHEMA, data, gaps=gaps) if code == 0 else
                         answer.failed(SCHEMA, "TESTS_FAILED", "A test failed, or none was found.", data=data, gaps=gaps)))
    else:
        counted = all(gap["code"] != "TESTS_NOT_COUNTED" for gap in gaps)
        role, text = ("good", "The browser tests passed") if data["passed"] and counted else ("bad", "Not all browser tests passed") if code else ("warn", "No browser test ran" if counted else "Playwright ended well")
        print(f"\n  {ui.paint(ui.sign(role), role)} {text}")
        if data["tests"]:
            print("    Tests        " + "".join(one if one.isprintable() else "?" for one in told(data["tests"])))
        for gap in gaps:
            ui.note("warn", gap["message"])
        if data["report"]:
            print(f"    Report       {data['report']}")
        for place in data["all_results"]:
            print(f"    Screenshots  {place}")
    return code


if __name__ == "__main__":
    sys.exit(main())
