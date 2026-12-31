"""What a person sees of a scan: its steps while it works, then the result and what to do about it.

    python3 -I scan_screen.py COMMAND [ARGUMENT...]

spt_screen in logging.sh starts it, only when the output is a terminal. It runs the same command again without one, so a
scan does the same with and without this screen. The command says its steps through a pipe (log_step, log_step_note and
log_watch_start in logging.sh), and the result comes from the files that it wrote. The exit code is the command's.
"""

import signal

# First of all, so that Ctrl+C or `docker stop` in the first moments reaches the command too, and its report says so.
STOPPED = []
STOPS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
for stop in STOPS:
    signal.signal(stop, lambda *_: STOPPED.append(True))

import collections
import contextlib
import json
import os
import re
import selectors
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import terminal_ui as ui
from result_screen import ROWS, SCREEN, Progress, band, cut, fact, fit, host_path, many, note, out, paint, rest, sign, title, width

FINDINGS = 10
INCOMPLETE = 30  # nothing found, but not everything could be scanned
# A line of SPT's own log.
LINE = re.compile(r"(?:\S+ )?\[(DEBUG|INFO|WARN|ERROR) *\]")
LEVELS = ("critical", "high", "medium", "low")
ROLES = {"critical": "bad", "high": "bad", "medium": "warn", "low": "dim"}


MISSED = []  # what the scan could not look at, from its not-scanned.jsonl
CLOSED = []  # archives of a kind that the scan does not open
LEFT = []  # what the project's list leaves out, from there too


def clean(text, beside=""):
    """The band of a scan that found nothing. It is not green if something was not looked at."""
    if MISSED:
        band("warn", text + " IN WHAT WAS SCANNED" if text.startswith("NO ") else text, "but not everything could be scanned")
    else:
        left = f"without the {many(len(LEFT), 'thing')} that your list leaves out" if LEFT else ""
        if CLOSED:
            text += " IN WHAT WAS SCANNED" if text.startswith("NO ") else ""
            beside = f"{many(len(CLOSED), 'archive')} not opened" + (f", and {left}" if left else "")
        band("good", text, beside or left)


def missed(folder):
    """Name what was not looked at, after the result."""
    listed(folder, "Not scanned", MISSED, "warn")
    listed(folder, "Not opened, unpack to scan", CLOSED, "warn")
    listed(folder, "Left out by your list", LEFT, "dim")


def listed(folder, heading, items, role):
    if not items:
        return
    title(heading, many(len(items), "thing"))
    for item in items[:ROWS]:
        path = (item["path"] or "a file without a name") + (f" in commit {item['commit']}" if "commit" in item else "")
        room = max((width() - 6) // 2, 10)
        out(f"  {paint(sign('dim'), role)} {fit(path if len(path) <= room else sign('more') + cut(path[len(path) + 1 - room:], room), room, 2)}"
            + paint(cut(item["why"], room), "dim"))
    rest(len(items) - ROWS, "in results/" + folder.name + "/not-scanned.jsonl")
    out()


def severities(counts, fixable):
    """A table of severities with a bar for each. counts and fixable have the names of LEVELS."""
    out(f"  {'':<12}{'Found':>7}   {'Fix exists':>10}")
    most, room = max(counts.values()), min(34, width() - 42)
    for level in LEVELS:
        count, fixes, role = counts[level], fixable[level], ROLES[level] if counts[level] else "dim"
        name = paint(f"{'Low or less' if level == 'low' else level.capitalize():<12}", role, *(["bold"] if role == "bad" else []))
        found, closed = f"{count:>7,}", f"{fixes or sign('dot'):>10}"
        line = f"  {name}{paint(found, 'bold' if count else 'dim')}   {paint(closed, 'good' if fixes else 'dim')}"
        if count and room >= 8:
            block = "█" if ui.rich(sys.stderr) else "#"
            line += f"   {paint(block * max(1, round(count / most * room)), role)}"
        out(line)
    out()


# Versions

def numbers(version):
    """1.2.10 as numbers to compare. None for a version with anything else in it."""
    if not re.fullmatch(r"\d+(\.\d+)*", version or ""):
        return None
    parts = list(map(int, version.split(".")))
    while parts and not parts[-1]:
        parts.pop()
    return tuple(parts)


def limit(version):
    """The end of a range, for comparing with a version of only numbers: 2.0.0-rc.1 comes after 1.9 and before 2.0.0."""
    return numbers(re.sub(r"(-(alpha|beta|rc|dev|pre|next|canary|0)\b.*|\.?(a|b|rc|dev)\d+)$", "", version or "", flags=re.IGNORECASE))


def holds(span, version):
    """Whether a range of (first, fixed, last) has this version. None when that can't be compared."""
    first, fixed, last = span
    ends = [end if end is None else limit(end) for end in (first, fixed, last)]
    if None in [one for end, one in zip(span, ends) if end is not None]:
        return None
    first, fixed, last = ends
    return first <= version and (fixed is None or version < fixed) and (last is None or version <= last)


def fixes_of(installed, spans):
    """The versions that end the ranges which hold the installed one. None of them when one such range has no end."""
    have = numbers(installed)
    mine = [span for span in spans if have is None or holds(span, have) in (True, None)]
    if have is None:
        # Which range counts is not known here, so any end that is not the installed version does.
        return [fixed for _, fixed, _ in mine if fixed and fixed != installed]
    if any(not fixed for _, fixed, _ in mine):
        return []
    return [fixed for _, fixed, _ in mine]


def update_to(installed, fixed):
    """The lowest version that all of these findings are fixed in, or None when that can't be compared.

    And whether no record of them says otherwise.
    """
    have = numbers(installed)
    if have is None:
        return None, False
    if any(finding["spans"] is None for finding in fixed):
        # Grype names versions with a fix and no ranges. Each finding needs the lowest one above the installed version.
        wanted = [min((fix for fix in finding["fixes"] if numbers(fix) and numbers(fix) > have), key=numbers, default=None)
                  for finding in fixed]
        return None if None in wanted else max(wanted, key=numbers), False
    ends = {fix for finding in fixed for _, fix, _ in finding["spans"] if fix and numbers(fix) and numbers(fix) > have}
    good = [version for version in sorted(ends, key=numbers) if not any(version in finding["versions"] for finding in fixed)]
    for sure in (True, False):
        for version in good:
            # A record without any end can be one that no one has completed since the fix. All the others count.
            if all(holds(span, numbers(version)) is False for finding in fixed for span in finding["every"]
                   if sure or span in finding["spans"] or span[1] or span[2]):
                return version, sure
    return None, False


def updates(findings):
    """What to update, worst first: (package, installed, update_to(), its findings with a fix, all its findings)."""
    packages = collections.defaultdict(list)
    for finding in findings:
        packages[finding["package"], finding["installed"], finding["kind"]].append(finding)
    rows = []
    for (package, installed, _), its in packages.items():
        fixed = [finding for finding in its if finding["fixes"]]
        if fixed:
            rows.append((min(LEVELS.index(finding["level"]) for finding in fixed), -len(fixed), package, installed,
                         update_to(installed, fixed), len(fixed), len(its)))
    return [row[2:] for row in sorted(rows, key=lambda row: row[:4])]


def vulnerabilities(findings, beside_clean, checked):
    """The part that the two vulnerability scans share. checked: the version to update to was compared with the ranges."""
    if not findings:
        clean("NO KNOWN VULNERABILITIES", beside_clean)
        return
    fixable = [finding for finding in findings if finding["fixes"]]
    band("bad", many(len(findings), "KNOWN VULNERABILITY", "KNOWN VULNERABILITIES"),
         "none has a fix" if not fixable else "a fix exists for all" if len(fixable) == len(findings) else
         f"{len(fixable):,} {'has' if len(fixable) == 1 else 'have'} a fix")
    severities({level: sum(finding["level"] == level for finding in findings) for level in LEVELS},
               {level: sum(finding["level"] == level for finding in fixable) for level in LEVELS})
    rows = updates(findings)
    if rows:
        title("Fix now")
        for package, installed, (version, sure), closes, total in rows[:ROWS]:
            what = "the only one" if total == 1 else f"all {total}" if closes == total else f"{closes} of {total}"
            old, new = cut(installed, 20), cut(version or "the newest version", 18)
            # Without the ranges, a version is only the lowest that can be right.
            beside = f"  fixes {what}" if sure else f"  a fix exists for {what}"
            new += "" if checked or not version else " or newer"
            verb = "Update " if width() - len(f"  > Update  {old} to {new}") >= 8 else ""
            room = width() - len(f"  > {verb} {old} to {new}")
            beside = beside if room - len(beside) >= min(len(package), 16) else ""
            out(f"  {paint(sign('point'), 'good')} {verb}{paint(cut(package, max(room - len(beside), 8)), 'bold')} {old} to "
                f"{paint(new, 'good', 'bold') if version else new}{paint(beside, 'dim')}")
        rest(len(rows) - ROWS, "packages to update")
        out()
    open_ = collections.defaultdict(dict)
    for finding in findings:
        if finding["level"] in LEVELS[:2] and not finding["fixes"]:
            open_[finding["id"]].setdefault(finding["package"])
    if open_:
        title("Critical or high, no fix")
        together = collections.defaultdict(list)
        for name, packages in open_.items():
            together[tuple(packages)].append(name)
        rows, half = sorted(together.items(), key=lambda row: (-len(row[1]), row[0])), (width() - 6) // 2
        for packages, names in rows[:ROWS]:
            more = f" and {len(names) - 2} more" if len(names) > 2 else ""
            out(f"  {paint(sign('dim'), 'bad')} {fit(', '.join(packages), half, 2)}{paint(cut(', '.join(names[:2]) + more, half), 'dim')}")
        rest(sum(len(packages) for packages, _ in rows[ROWS:]), "packages")
        out()


# The scans. Each takes the folder of the results, draws the outcome and returns the path to show.

def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def level_of(name):
    name = str(name or "").lower()
    return name if name in LEVELS else "low"


def image_scan(folder):
    findings, unknown = [], 0
    for match in load(folder / "results/image-scanner/raw/grype.json")["matches"]:
        found, package = match["vulnerability"], match["artifact"]
        fix = found.get("fix") or {}
        unknown += str(found.get("severity") or "Unknown").lower() == "unknown"
        findings.append({"id": found["id"], "level": level_of(found.get("severity")), "package": package["name"],
                         "installed": package.get("version") or "",
                         "kind": package.get("type"), "spans": None,
                         "fixes": (fix.get("versions") or ["?"]) if fix.get("state") == "fixed" else []})
    vulnerabilities(findings, "", checked=False)
    packages = collections.Counter(finding["package"] for finding in findings)
    if len(packages) > 1:
        name, count = packages.most_common(1)[0]
        if count * 10 >= len(findings):
            fact("Tip", f"{count:,} of the {len(findings):,} are in {cut(name, 40)}. If nothing needs it, leave it out.")
    if unknown:
        fact("Note", f"{many(unknown, 'vulnerability has no severity yet, and counts', 'vulnerabilities have no severity yet, and count')} as low or less.")
    return folder


def same_package(one, other):
    """OSV gives npm and PyPI packages of one name in one advisory. A distribution can have its release behind the name."""
    kinds = [(package.get("ecosystem") or "").partition(":")[0] for package in (one, other)]
    names = [package.get("name") or "" for package in (one, other)]
    if kinds[0] == "PyPI":
        names = [re.sub(r"[-_.]+", "-", name).lower() for name in names]
    return kinds[0] == kinds[1] and names[0] == names[1]


def spans_of(package, vulnerability):
    """The affected ranges of a package as (first, fixed, last), and the versions that are named one by one."""
    spans, versions = [], set()
    for affected in vulnerability.get("affected") or []:
        if not same_package(package, affected.get("package") or {}):
            continue
        versions.update(affected.get("versions") or [])
        for span in affected.get("ranges") or []:
            first = None
            for event in (span.get("events") or []) if span.get("type") != "GIT" else []:
                if "introduced" in event:
                    if first is not None:
                        spans.append((first, None, None))
                    first = event["introduced"]
                elif first is not None and ("fixed" in event or "last_affected" in event):
                    spans.append((first, event.get("fixed"), event.get("last_affected")))
                    first = None
            if first is not None:
                spans.append((first, None, None))
    return spans, versions


def lockfile_scan(folder):
    raw = {}
    for result in load(folder / "results/osv-scanner/raw/osv-scanner.json")["results"] or []:
        for entry in result.get("packages") or []:
            package = entry["package"]
            for vulnerability in entry.get("vulnerabilities") or []:
                raw[package["name"], package.get("version"), package.get("ecosystem"), vulnerability["id"]] = spans_of(package, vulnerability)
    findings, unknown = [], 0
    for finding in load(folder / "results/osv-scanner/tool-result.json")["findings"]:
        package, installed = finding["raw"]["package"], finding["raw"]["package"].get("version") or ""
        # The same vulnerability can have several records, and not all of them name the fix.
        fixes, spans, every, versions = [], [], [], set()
        for identity in (finding["raw"].get("group") or {}).get("ids") or [finding["rule_id"]]:
            its, named = raw.get((package["name"], package.get("version"), package.get("ecosystem"), identity), ([], set()))
            every, versions = every + its, versions | named
            if found := fixes_of(installed, its):
                fixes, spans = fixes + found, spans + its
        unknown += not finding["severity_known"]
        findings.append({"id": finding.get("cve") or finding["rule_id"], "level": level_of(finding["severity"]),
                         "package": package["name"], "installed": installed, "kind": package.get("ecosystem"),
                         "fixes": fixes, "spans": spans, "every": every, "versions": versions})
    job = load(folder / "job-report.json")["data"]
    vulnerabilities(findings, f"{many(job['package_count'], 'package')} checked", checked=True)
    if left := job.get("not_compared_count"):
        fact("Note", f"{many(left, 'more package was', 'more packages were')} found but not compared: without a version, "
                     "without a package manager that the database knows, a local module, or Go itself.")
    if unknown:
        fact("Note", f"{many(unknown, 'vulnerability has no score, and counts', 'vulnerabilities have no score, and count')} as medium.")
    return folder


# Rules that match a certain form. generic-api-key only sees a name such as "key" and a random text.
SECRETS = {"github-pat": "GitHub token", "github-fine-grained-pat": "GitHub token", "gitlab-pat": "GitLab token",
           "private-key": "Private key", "aws-access-token": "AWS key", "jwt": "Web token (JWT)",
           "generic-api-key": "Possible key"}


def secret_scan(folder):
    current, history = {}, {}
    for found in load(folder / "results/secrets/raw/gitleaks.json"):
        place = found["File"], found["RuleID"]
        if found.get("Commit"):
            history.setdefault(place, []).append(found["Commit"])
        else:
            current.setdefault(place, []).append(found["StartLine"])
    count, older = sum(map(len, current.values())), {place: commits for place, commits in history.items() if place not in current}
    if not current and not older:
        clean("NO SECRETS FOUND")
        return folder
    # The values are redacted, so whether two findings are the same secret is not known. Files can be counted.
    files = many(len({path for path, _ in older}), "file")
    if current:
        band("bad", many(count, "POSSIBLE SECRET", "POSSIBLE SECRETS") + " IN YOUR FILES", f"more in older commits, in {files}" if older else "")
    else:
        band("bad", "POSSIBLE SECRETS IN OLDER COMMITS", f"in {files}, none in your files now")

    names = {rule: SECRETS.get(rule, rule) for _, rule in [*current, *older]}
    first = min(max(len(name) for name in names.values()), 24, width() // 3) + 2
    # Beside a path is in how many commits it is, where that fits.
    beside = 22 if width() >= 56 else 0
    room = max(width() - first - 4 - beside, 10)

    def rows(places):
        ordered = sorted(places, key=lambda place: (place[1] == "generic-api-key", place))
        for path, rule in ordered[:ROWS]:
            role = "warn" if rule == "generic-api-key" else "bad"
            lines = places[path, rule] if places is current else []
            at = ":" + str(min(lines)) + (f" and {len(lines) - 1:,} more" if len(lines) > 1 else "") if lines else ""
            path_ = path if len(path) + len(at) <= room else sign("more") + cut(path[len(path) + len(at) + 1 - room:], room)
            found = history.get((path, rule), [])
            commits = len(set(found))
            # In a file that is gone, more findings than commits are more than one secret.
            seen = f"{'also ' if lines else f'{len(found):,} ' if len(found) > commits else ''}in {many(commits, 'commit')}" if found and beside else ""
            out((f"  {paint(sign('dim'), role)} {paint(fit(names[rule], first, 2), role)}{fit(path_ + at, room)}  "
                 + paint(seen, "dim")).rstrip())
        rest(len(ordered) - ROWS, "places")
        out()

    if current:
        title("In your files")
        rows(current)
    if older:
        title("In older commits", "in files that were changed, moved or deleted since")
        rows(older)
    if any(place in history for place in current):
        fact("Note", "Older commits can hold other secrets in the same files. The full report has each one with its commit.")
    fact("Next", "If one is real, replace it where it is used."
         + (" Git keeps the old one, so removing it here is not enough." if history else ""))
    return folder


KINDS = {"npm": "npm", "pypi": "Python", "rpm": "RPM", "deb": "Debian", "maven": "Java", "golang": "Go", "cargo": "Rust",
         "gem": "Ruby", "nuget": ".NET", "github": "GitHub Actions", "conan": "Conan (C/C++)", "composer": "PHP"}


def package_list(folder):
    path = next((folder / "sbom").glob("sbom.*"))
    if path.name != "sbom.cyclonedx.json":
        clean("PACKAGE LIST WRITTEN", os.environ.get("SBOM_FORMAT", ""))
        return path
    parts = [part for part in load(path).get("components") or [] if part.get("type") not in ("file", "operating-system")]
    if not parts:
        band("warn", "NO PACKAGES FOUND", "the list is empty")
        fact("Note", "It knows package managers and their lockfiles. A library that you compiled in is not in the list.")
        return path
    kinds = collections.Counter(KINDS.get(kind, kind) if (kind := (part.get("purl") or "").removeprefix("pkg:").split("/")[0]) else "Other"
                                for part in parts)
    clean(many(len(parts), "PACKAGE", "PACKAGES") + " LISTED")
    rows = kinds.most_common()
    for start in range(0, len(rows[:ROWS]), 4):
        across = rows[:ROWS][start:start + 4]
        room = (width() - 2) // 4
        out("  " + "".join(paint(f"{count:<{room},}", "bold") for _, count in across).rstrip())
        out("  " + "".join(paint(fit(name, room, 2), "dim") for name, _ in across).rstrip())
    out()
    return path


def database(_folder):
    folder = Path(os.environ["GRYPE_DB_CACHE_DIR"])
    built = load(folder / "grype-db-manifest.json")["built"]
    band("good", "VULNERABILITY DATA IS READY", f"from {built[:10]}")
    where = host_path(folder)
    fact("Next", f"Mount {where or 'this folder'} at /grype-db for every scan, with -v and :ro.")
    return folder


# The name of a command: its name for a person, what it works on, what a problem means, and what draws its result.
SCANS = {
    "run-image-scanner": ("Image Scanner", "IMAGE_SCAN_TARGET", "DID NOT SCAN", image_scan),
    "run-osv-scanner": ("Lockfile Scanner", "TARGET_REPO", "DID NOT SCAN", lockfile_scan),
    "run-secrets": ("Secret Scanner", "TARGET_REPO", "DID NOT SCAN", secret_scan),
    "run-sbom": ("Package List", "TARGET_REPO", "NO LIST", package_list),
    "import-grype-db": ("Vulnerability Data", None, "NOT IMPORTED", database),
}

PLACES = {"run-image-scanner": "image-scanner", "run-osv-scanner": "osv-scanner", "run-secrets": "secrets", "run-sbom": "sbom"}


def subject(variable):
    """What is scanned, in the words of the host."""
    target = os.environ.get(variable or "", "")
    _, _, path = target.rpartition(":")
    if not path.startswith("/"):
        return target
    return host_path(path) or ("" if path == "/workspace" else path)


class Steps(Progress):
    """The steps that a scan says through its pipe, and its warnings."""

    def __init__(self):
        super().__init__()
        self.ready = False  # It has said something, so it is past the start and can be stopped with a report.
        # What the command and its tool warned of, each once.
        self.said = {"warn": {}, "error": {}, "tool": {}}

    def tell(self, line):
        kind, _, text = line.partition("\t")
        self.ready = True
        if kind == "about":
            out("  " + paint(cut(text, width() - 3), "dim"))
        elif kind == "end":
            self.end()
        elif kind == "plan":
            self.plan = text.split("\x1f")
        elif kind in self.said:
            if kind == "error":
                # Before the first step, or after log_step_end, it is about none.
                self.wrong, self.failed = bool(self.name), True
            if len(self.said[kind]) < 1000:
                self.said[kind].setdefault(text)
        elif kind == "step":
            self.begin(text)
        elif kind == "note":
            # The numbers of the steps are for lines without this screen.
            text = re.sub(r"^step \d+ of \d+: ", "", text)
            self.text = re.sub(r"(?<![\d.,])1 (commit|day|ecosystem|file|package)s\b", r"1 \1", text)
            if text.endswith(" MB written"):
                self.text = re.sub(r"\b\d{4,}\b", lambda number: f"{int(number[0]):,}", text)

def warnings(lines):
    if lines:
        for line in lines[:ROWS]:
            if line.startswith("  "):
                out("      " + paint(cut(line.strip(), width() - 7), "dim"))
            else:
                note("warn", line)
        rest(len(lines) - ROWS, "lines in the log")
        out()


def run(command, steps):
    """Run the command without a terminal. Return its exit code, the end of what it printed, and whether it was stopped."""
    read, write = os.pipe()
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             pass_fds=(write,), env={**os.environ, "SPT_STEPS": str(write)}, start_new_session=True)
    os.close(write)

    started, passed_on = time.monotonic(), False
    printed, told = bytearray(), b""
    with selectors.DefaultSelector() as ready:
        for stream in (read, child.stdout.fileno()):
            os.set_blocking(stream, False)
            ready.register(stream, selectors.EVENT_READ)
        ended = False
        while not ended:
            # A process that the command left behind can hold the pipes, so its own end counts.
            ended = child.poll() is not None
            for key, _ in ready.select(0 if ended else 0.1):
                while True:
                    try:
                        data = os.read(key.fd, 65536)
                    except BlockingIOError:
                        break
                    if not data:
                        ready.unregister(key.fd)
                        break
                    if key.fd == read:
                        *lines, told = (told + data).split(b"\n")
                        for line in lines:
                            steps.tell(line.decode("utf-8", "replace"))
                    else:
                        printed += data
                        # What matters is at the end, and the log has all of it.
                        del printed[:-1_000_000]
            if ended:
                continue
            # Before the command is ready for it, a stop would end it without a report.
            if STOPPED and not passed_on and (steps.ready or time.monotonic() - started > 2):
                child.terminate()
                passed_on = True
            steps.draw()
    os.close(read)
    child.stdout.close()
    # The scan has ended, so a signal from here on changes nothing: its result is shown and its exit code given.
    stopped = bool(STOPPED)
    for number in STOPS:
        signal.signal(number, signal.SIG_IGN)
    return child.returncode, printed.decode("utf-8", "replace"), stopped


def failed(name, text, said, stopped):
    band("warn" if stopped else "bad", "STOPPED" if stopped else SCANS[name][2], "there is no result")
    if stopped:
        return
    errors, more = list(said["error"]), list(said["tool"])[-3:]
    own = [line.removeprefix(f"{name}: ") for line in text.splitlines() if line.strip() and not LINE.match(line)]
    if not errors:
        # A command that fails in a way of its own: its last line says the most.
        errors = own[-1:]
    elif not more and any("unexpectedly" in line for line in errors):
        more = own[-3:]
    for line in errors[:ROWS]:
        note("bad", line.removeprefix("Did not scan: ").removeprefix("No list: "))
    rest(len(errors) - ROWS, "lines in the log")
    for line in more:
        note("dim", re.sub(r"^\[\d+\]\s*", "", line.strip()))
    if errors:
        out()


def main(command):
    name = Path(command[1] if command[0] == "bash" else command[0]).name
    SCREEN.start()
    with ui.window(SCANS[name][0], SCREEN):
        return show(name, command)


def show(name, command):
    heading, variable, _, result = SCANS[name]
    on = subject(variable)
    with contextlib.suppress(OSError):
        ui.heading(heading.upper() + (f"  {on}" if on else ""), stream=SCREEN)
    steps = Steps()
    out("\x1b[?25l", end="")
    try:
        code, text, stopped = run(command, steps)
    finally:
        out("\x1b[?25h", end="")
    # A signal after the end of a scan that has a result did not stop it.
    good = code in (0, FINDINGS, INCOMPLETE)
    steps.stopped = stopped and not good
    steps.end(good)
    SCREEN.finish()
    folder = Path(os.environ.get("ARTIFACTS_DIR", "/artifacts"))
    where = folder
    try:
        if good:
            place = folder / "results" / PLACES.get(name, "")
            if (place / "not-scanned.jsonl").is_file():
                for line in (place / "not-scanned.jsonl").read_text(encoding="utf-8").splitlines():
                    item = json.loads(line)
                    {"LEFT_OUT": LEFT, "NOT_OPENED": CLOSED}.get(item["code"], MISSED).append(item)
            where = result(folder)
            missed(place)
            # What Grype says of itself, such as a distribution without support, before what it logs as a warning.
            tool = sorted(steps.said["tool"], key=lambda line: line.startswith("WARN")) if name != "import-grype-db" else []
            warnings([*steps.said["warn"], *tool])
        else:
            failed(name, text, steps.said, stopped)
            warnings(list(steps.said["warn"]))
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, StopIteration) as error:
        # The scan is what counts, so its own words and its exit code still get through.
        out(cut(f"This screen could not show the result ({type(error).__name__}). The scan itself said:", 200))
        for line in text.splitlines():
            out(cut(line, 2000))
    if name != "import-grype-db" and folder.is_dir() and not any("Cannot write to ARTIFACTS_DIR" in line for line in steps.said["error"]):
        path = host_path(where)
        fact("Results", path or f"{where}, in the folder that you mounted at {folder}", "accent")
    out()
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
