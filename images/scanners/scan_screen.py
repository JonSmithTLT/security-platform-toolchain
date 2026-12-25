"""What a person sees of a scan: its steps while it works, then the result and what to do about it.

    python3 -I scan_screen.py COMMAND [ARGUMENT...]

spt_screen in logging.sh starts it, only when the output is a terminal. It runs the same command again without one, so a
scan does the same with and without this screen. The command says its steps through a pipe (log_step, log_step_note and
log_watch_start in logging.sh), and the result comes from the files that it wrote. The exit code is the command's.
"""

import collections
import contextlib
import json
import os
import re
import selectors
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay_command as mounts
import terminal_ui as ui

FINDINGS = 10
LINE = re.compile(r"(?:\S+ )?\[(WARN|ERROR) *\] ?(.*)")
# These lists are in the result below, in fewer words.
LISTED = re.compile(r"Secrets found: |Vulnerabilities found: ")
AMOUNT = re.compile(r"([\d,]+) of (?:about )?([\d,]+)\b")
LEVELS = ("critical", "high", "medium", "low")
ROLES = {"critical": "bad", "high": "bad", "medium": "warn", "low": "dim"}
ROWS = 8  # of one list. The files have all of it.


def out(text=""):
    print(text, file=sys.stderr, flush=True)


def paint(text, *roles):
    return ui.paint(text, *roles, stream=sys.stderr)


def cut(text, room):
    return ui.cut(str(text), room, sys.stderr)


def sign(name):
    return ui.sign(name, sys.stderr)


def width():
    return ui.width(sys.stderr)


def many(count, one, more=None):
    return f"{count:,} {one if count == 1 else more or one + 's'}"


def took(seconds):
    minutes, rest = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{rest:02d}"
    return f"{minutes}:{rest:02d}" if minutes else f"{rest} s"


# The pieces of a screen

def title(text, about=""):
    out(f"  {paint(cut(text, width() - 4), 'bold')}" + (f"  {paint(cut(about, width() - len(text) - 6), 'dim')}" if about else ""))


def band(role, text, beside=""):
    """The outcome, in a bar that can be seen from a distance."""
    room = width() - 4
    text = cut(f" {text} ", room)
    beside = f"{beside} " if beside and len(text) + len(beside) + 2 <= room else ""
    out()
    out("  " + paint(text + " " * (room - len(text) - len(beside)) + beside, role, "bold", "reverse"))
    out()


def fact(name, text, role=None):
    """A name and a sentence or a path. A path stays whole, so that it can be copied."""
    text = ui.cut(text, 4000)
    lines = [text] if role else textwrap.wrap(text, max(width() - 13, 20), break_long_words=False, break_on_hyphens=False)
    for number, line in enumerate(lines):
        label = f"{'' if number else name:<9}"
        out(f"  {paint(label, 'accent')}{paint(line, role) if role else line}")


def rest(count, what):
    if count > 0:
        out(f"    {paint(f'and {count:,} more {what}', 'dim')}")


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
    return tuple(map(int, version.split("."))) if re.fullmatch(r"\d+(\.\d+)*", version or "") else None


def first_fix(installed, fixes):
    """The lowest of these versions that is newer than the installed one, or None when that can't be compared."""
    have = numbers(installed)
    newer = [fix for fix in fixes if have and numbers(fix) and numbers(fix) > have]
    return min(newer, key=numbers) if newer else None


def updates(findings):
    """What to update, worst first: (package, installed, version or None, findings that it closes, all its findings)."""
    packages = collections.defaultdict(list)
    for finding in findings:
        packages[finding["package"], finding["installed"]].append(finding)
    rows = []
    for (package, installed), its in packages.items():
        fixed = [finding for finding in its if finding["fixes"]]
        if fixed:
            wanted = [first_fix(installed, finding["fixes"]) for finding in fixed]
            version = None if None in wanted else max(wanted, key=numbers)
            rows.append((min(LEVELS.index(finding["level"]) for finding in fixed), -len(fixed), package, installed, version,
                         len(fixed), len(its)))
    return [row[2:] for row in sorted(rows, key=lambda row: row[:4])]


def vulnerabilities(findings, beside_clean):
    """The part that the two vulnerability scans share."""
    if not findings:
        band("good", "NO KNOWN VULNERABILITIES", beside_clean)
        return
    fixable = [finding for finding in findings if finding["fixes"]]
    band("bad", many(len(findings), "KNOWN VULNERABILITY", "KNOWN VULNERABILITIES"),
         "none has a fix yet" if not fixable else "a fix exists for all" if len(fixable) == len(findings) else
         f"{len(fixable):,} {'has' if len(fixable) == 1 else 'have'} a fix")
    severities({level: sum(finding["level"] == level for finding in findings) for level in LEVELS},
               {level: sum(finding["level"] == level for finding in fixable) for level in LEVELS})
    rows = updates(findings)
    if rows:
        title("Fix now")
        for package, installed, version, closes, total in rows[:ROWS]:
            what = "its only one" if total == 1 else f"all {total}" if closes == total else f"{closes} of its {total}"
            old, new, beside = cut(installed, 20), cut(version or "the newest version", 18), f"  fixes {what}"
            room = width() - len(f"  > Update  {old} to {new}")
            beside = beside if room - len(beside) >= min(len(package), 16) else ""
            out(f"  {paint(sign('point'), 'good')} Update {paint(cut(package, max(room - len(beside), 8)), 'bold')} {old} to "
                f"{paint(new, 'good', 'bold') if version else new}{paint(beside, 'dim')}")
        rest(len(rows) - ROWS, "packages to update")
        out()
    open_ = collections.defaultdict(dict)
    for finding in findings:
        if finding["level"] in LEVELS[:2] and not finding["fixes"]:
            open_[finding["id"]].setdefault(finding["package"])
    if open_:
        title("Critical or high, no fix yet")
        together = collections.defaultdict(list)
        for name, packages in open_.items():
            together[", ".join(packages)].append(name)
        rows, half = sorted(together.items(), key=lambda row: (-len(row[1]), row[0])), (width() - 6) // 2
        for packages, names in rows[:ROWS]:
            more = f" and {len(names) - 2} more" if len(names) > 2 else ""
            out(f"  {paint(sign('dim'), 'bad')} {cut(packages, half - 2):<{half}}{paint(cut(', '.join(names[:2]) + more, half), 'dim')}")
        rest(len(rows) - ROWS, "packages")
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
                         "fixes": (fix.get("versions") or ["?"]) if fix.get("state") == "fixed" else []})
    vulnerabilities(findings, "")
    packages = collections.Counter(finding["package"] for finding in findings)
    if len(packages) > 1:
        name, count = packages.most_common(1)[0]
        if count * 10 >= len(findings):
            fact("Tip", f"{count:,} of the {len(findings):,} are in {cut(name, 40)}. If nothing needs it, leave it out.")
    if unknown:
        fact("Note", f"{many(unknown, 'vulnerability has', 'vulnerabilities have')} no severity yet, and count as low or less.")
    return folder


def osv_fixes(package, vulnerability):
    return [event["fixed"] for affected in vulnerability.get("affected") or []
            if (affected.get("package") or {}).get("name") == package["name"]
            for span in affected.get("ranges") or [] if span.get("type") != "GIT"
            for event in span.get("events") or [] if "fixed" in event]


def lockfile_scan(folder):
    raw = {}
    for result in load(folder / "results/osv-scanner/raw/osv-scanner.json")["results"] or []:
        for entry in result.get("packages") or []:
            for vulnerability in entry.get("vulnerabilities") or []:
                raw[entry["package"]["name"], entry["package"].get("version"), vulnerability["id"]] = osv_fixes(entry["package"], vulnerability)
    findings, unknown = [], 0
    for finding in load(folder / "results/osv-scanner/tool-result.json")["findings"]:
        package = finding["raw"]["package"]
        fixes = raw.get((package["name"], package.get("version"), finding["rule_id"])) or []
        unknown += not finding["severity_known"]
        findings.append({"id": finding.get("cve") or finding["rule_id"], "level": level_of(finding["severity"]),
                         "package": package["name"], "installed": package.get("version") or "", "fixes": fixes})
    vulnerabilities(findings, f"{many(load(folder / 'job-report.json')['package_count'], 'package')} checked")
    if unknown:
        fact("Note", f"{many(unknown, 'vulnerability has', 'vulnerabilities have')} no score, and count as medium.")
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
            history.setdefault(place, set()).add(found["Commit"])
        else:
            current.setdefault(place, []).append(found["StartLine"])
    count, older = sum(map(len, current.values())), {place: commits for place, commits in history.items() if place not in current}
    if not current and not older:
        band("good", "NO SECRETS FOUND")
        return folder
    if current:
        band("bad", many(count, "POSSIBLE SECRET", "POSSIBLE SECRETS") + " IN YOUR FILES", f"{len(older):,} more in older commits" if older else "")
    else:
        band("bad", many(len(older), "POSSIBLE SECRET", "POSSIBLE SECRETS") + " IN OLDER COMMITS", "none in your files now")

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
            at = ":" + str(min(lines)) + (f" and {many(len(lines) - 1, 'line')} more" if len(lines) > 1 else "") if lines else ""
            path_ = path if len(path) + len(at) <= room else sign("more") + cut(path[len(path) + len(at) + 1 - room:], room)
            commits = len(history.get((path, rule), ()))
            seen = f"{'also ' if lines else ''}in {many(commits, 'commit')}" if commits and beside else ""
            out((f"  {paint(sign('dim'), role)} {paint(f'{cut(names[rule], first - 2):<{first}}', role)}{cut(path_ + at, room):<{room}}  "
                 + paint(seen, "dim")).rstrip())
        rest(len(ordered) - ROWS, "places")
        out()

    if current:
        title("In your files")
        rows(current)
    if older:
        title("In older commits", "in files that were changed, moved or deleted since")
        rows(older)
    fact("Next", "If one is real, replace it where it is used."
         + (" Git keeps the old one, so removing it here is not enough." if history else ""))
    return folder


KINDS = {"npm": "npm", "pypi": "Python", "rpm": "RPM", "deb": "Debian", "maven": "Java", "golang": "Go", "cargo": "Rust",
         "gem": "Ruby", "nuget": ".NET", "github": "GitHub Actions", "conan": "Conan (C/C++)", "composer": "PHP"}


def package_list(folder):
    path = next((folder / "sbom").glob("sbom.*"))
    if path.name != "sbom.cyclonedx.json":
        band("good", "PACKAGE LIST WRITTEN", os.environ.get("SBOM_FORMAT", ""))
        return path
    parts = [part for part in load(path).get("components") or [] if part.get("type") != "file"]
    if not parts:
        band("warn", "NO PACKAGES FOUND", "the list is empty")
        fact("Note", "It knows package managers and their lockfiles. A library that you compiled in is not in the list.")
        return path
    kinds = collections.Counter(KINDS.get(kind, kind) if (kind := (part.get("purl") or "").removeprefix("pkg:").split("/")[0]) else "Other"
                                for part in parts)
    band("good", many(len(parts), "PACKAGE", "PACKAGES") + " LISTED")
    rows = kinds.most_common()
    for start in range(0, len(rows[:ROWS]), 4):
        across = rows[:ROWS][start:start + 4]
        room = (width() - 2) // 4
        out("  " + "".join(paint(f"{count:<{room},}", "bold") for _, count in across).rstrip())
        out("  " + "".join(paint(f"{cut(name, room - 2):<{room}}", "dim") for name, _ in across).rstrip())
    out()
    return path


def database(_folder):
    folder = Path(os.environ["GRYPE_DB_CACHE_DIR"])
    built = load(folder / "grype-db-manifest.json")["built"]
    band("good", "VULNERABILITY DATA IS READY", f"from {built[:10]}")
    where = host_path(folder)
    fact("Next", f"Mount {where or 'this folder'} at /grype-db for every scan, with -v and :ro.")
    return folder


# The name of a command: its title, what it works on, what a problem means, and what draws its result.
SCANS = {
    "run-image-scanner": ("VULNERABILITY SCAN", "IMAGE_SCAN_TARGET", "DID NOT SCAN", image_scan),
    "run-osv-scanner": ("LOCKFILE SCAN", "TARGET_REPO", "DID NOT SCAN", lockfile_scan),
    "run-secrets": ("SECRET SCAN", "TARGET_REPO", "DID NOT SCAN", secret_scan),
    "run-sbom": ("PACKAGE LIST", "TARGET_REPO", "NO LIST", package_list),
    "import-grype-db": ("VULNERABILITY DATA", None, "NOT IMPORTED", database),
}


def host_path(path):
    """This path on the host, or "" when the container can't know it."""
    try:
        found = mounts.read_mounts(mounts.MOUNTINFO.read_text(encoding="utf-8", errors="surrogateescape"))
    except OSError:
        return ""
    mount = mounts.mount_of(str(path), found)
    folder = mounts.host_folder(mount, found) if mount else ""
    return str(Path(folder) / Path(path).relative_to(mount.place)) if folder else ""


def subject(variable):
    """What is scanned, in the words of the host."""
    target = os.environ.get(variable or "", "")
    _, _, path = target.rpartition(":")
    if not path.startswith("/"):
        return target
    return host_path(path) or ("" if path == "/workspace" else path)


class Steps:
    """Draws the steps. The one at work is a line that changes in place; a finished one stays."""

    def __init__(self):
        self.name, self.text, self.started, self.turn, self.drawn = "", "", 0.0, 0, False

    def tell(self, line):
        kind, _, text = line.partition("\t")
        if kind == "about":
            out("  " + paint(cut(text, width() - 3), "dim"))
        elif kind == "step":
            self.end("good")
            self.name, self.text, self.started = text, "", time.monotonic()
        elif kind == "note":
            # The numbers of the steps are for lines without this screen.
            text = re.sub(r"^step \d+ of \d+: ", "", text)
            self.text = re.sub(r"(?<![\d.,])1 (commit|day|ecosystem|file|package)s\b", r"1 \1", text)

    def line(self, mark, role, name_role=()):
        first = min(36, width() // 2)
        seconds = took(time.monotonic() - self.started)
        room = width() - first - 14
        found, text = AMOUNT.search(self.text) if mark == "spin" else None, self.text
        bar = ""
        if found and room >= 40:
            done, total = (int(number.replace(",", "")) for number in found.groups())
            if total:
                share, line = min(done / total, 1), sign("line")
                bar = paint(line * round(share * 14), "accent") + paint(line * (14 - round(share * 14)), "dim") + " "
        room -= 15 if bar else 0
        shape = sign("spin")[self.turn % len(sign("spin"))] if mark == "spin" else sign(mark)
        name, text = f"{cut(self.name, first - 2):<{first}}", f"{cut(text, max(room, 1)):<{max(room, 1)}}"
        return f"  {paint(shape, role)} {paint(name, *name_role) if name_role else name}{bar}{paint(f'{text}{seconds:>8}', 'dim')}"

    def draw(self):
        # `docker run -t` into a file or a program gives a terminal without a size. No one sees a line change there.
        if self.name and os.get_terminal_size(sys.stderr.fileno()).columns:
            self.turn, self.drawn = self.turn + 1, True
            print(f"\r\x1b[K{self.line('spin', 'accent', ('bold',))}", end="", file=sys.stderr, flush=True)

    def end(self, mark):
        if self.name:
            out(("\r\x1b[K" if self.drawn else "") + self.line(mark, mark))
            self.name, self.drawn = "", False


def problems(text):
    """The warnings and errors among the lines of the command, each once."""
    found, listed = {"WARN": [], "ERROR": []}, False
    for line in text.splitlines():
        if not (match := LINE.fullmatch(line)):
            continue
        level, words = match.groups()
        if LISTED.match(words):
            listed = True
        elif not (listed and words.startswith("  ")):
            listed = False
            if words not in found[level]:
                found[level].append(words)
    return found


def warnings(lines):
    if lines:
        shown = lines[:ROWS]
        for line in shown:
            if line.startswith("  "):
                out("      " + paint(cut(line.strip(), width() - 7), "dim"))
            else:
                ui.note("warn", ui.cut(line, 2000), stream=sys.stderr)
        rest(len(lines) - len(shown), "lines in the log")
        out()


def run(command, steps):
    """Run the command without a terminal. Return its exit code, what it printed, and whether it was stopped."""
    read, write = os.pipe()
    stopped = []
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             pass_fds=(write,), env={**os.environ, "SPT_STEPS": str(write)}, start_new_session=True)
    os.close(write)

    def stop(*_):
        stopped.append(True)
        with contextlib.suppress(ProcessLookupError):
            child.terminate()

    before = {number: signal.signal(number, stop) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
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
            if not ended:
                steps.draw()
    os.close(read)
    child.stdout.close()
    for number, handler in before.items():
        signal.signal(number, handler)
    return child.returncode, printed.decode("utf-8", "replace"), bool(stopped)


def failed(name, text, lines, stopped):
    heading = "STOPPED" if stopped else SCANS[name][2]
    band("warn" if stopped else "bad", heading, "there is no result")
    if stopped:
        lines = []
    elif not lines:
        # A command that fails in a way of its own: its last line says the most.
        lines = [line.removeprefix(f"{name}: ") for line in text.splitlines() if line.strip()][-1:]
    for line in lines[:ROWS]:
        ui.note("bad", ui.cut(line.removeprefix("Did not scan: ").removeprefix("No list: "), 2000), stream=sys.stderr)
    rest(len(lines) - ROWS, "lines in the log")
    if lines:
        out()


def main(command):
    name = Path(command[1] if command[0] == "bash" else command[0]).name
    heading, variable, _, result = SCANS[name]
    on = subject(variable)
    ui.heading(heading + (f"  {on}" if on else ""), stream=sys.stderr)
    steps = Steps()
    print("\x1b[?25l", end="", file=sys.stderr, flush=True)
    try:
        code, text, stopped = run(command, steps)
    finally:
        print("\x1b[?25h", end="", file=sys.stderr, flush=True)
    good = code in (0, FINDINGS)
    steps.end("good" if good else "bad")
    found = problems(text)
    folder = Path(os.environ.get("ARTIFACTS_DIR", "/artifacts"))
    where = folder
    try:
        if good:
            where = result(folder)
        else:
            failed(name, text, found["ERROR"], stopped)
        warnings(found["WARN"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration) as error:
        # The scan is what counts, so its own words and its exit code still get through.
        out(cut(f"This screen could not show the result ({type(error).__name__}). The scan itself said:", 200))
        for line in text.splitlines():
            out(cut(line, 2000))
    if name != "import-grype-db" and folder.is_dir():
        path = host_path(where)
        fact("Results", path or f"{where}, in the folder that you mounted at {folder}", "accent")
    out()
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
