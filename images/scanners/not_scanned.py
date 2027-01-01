"""What a scan could not look at, so that it can go on without it and still name it.

Each command adds lines to ROWS, a file of JSON lines with `code`, `path`, `why` and, for a file in git history, `commit`.

    not_scanned.py paths TARGET ROWS [folders]                 what this user can't read. With `folders`, only folders
    not_scanned.py gitleaks LOG ROWS KNOWN [COPIES]            what gitleaks says that it skipped. Exit 1: another error
    not_scanned.py syft LOG REPORT TARGET ROWS                 what Syft says that it skipped or did not understand
    not_scanned.py unopened FILES PACKAGES TARGET ROWS         archives that Syft did not open. FILES has all files, PACKAGES what it found
    not_scanned.py osv LOG TARGET ROWS                         the same for OSV Scanner
    not_scanned.py excluded TARGET ROWS                        what the list leaves out. Exit 3: everything
    not_scanned.py names PATH                                  exit 0 if the list leaves it out
    not_scanned.py patterns                                    print the list as this scanner wants it
    not_scanned.py lockfiles TARGET REPORT LOG                 take what the list names out of OSV Scanner's result
    not_scanned.py compared TARGET REPORT                      print how many packages OSV Scanner compared, without those
    not_scanned.py image TARGET                                print the target as Syft and Grype can read it
    not_scanned.py report ROWS FILE                            write each once to FILE. Print the gaps as one JSON list

KNOWN has names that are looked at in another way, or are named already: each `COMMIT`, a tab, the path and a NUL.
COPIES has the copies that gitleaks read in place of files, and their names, see secrets/archive_names.py.
SPT_EXCLUDES in the environment is the user's list of what to leave out, and SPT_EXCLUDES_FOR is gitleaks, syft or osv. Each scanner has its own way for that, see `patterns`.
"""

import contextlib
import functools
import json
import lzma
import os
import re
import shutil
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path

MESSAGES = {
    "NOT_READABLE": "Files or folders that this user cannot read. Run with --user as their owner",
    "ARCHIVE_NOT_READ": "Archives that were not read, or not to the end: damaged, with a password, or with a file in them that Gitleaks cannot read",
    "ARCHIVE_NOT_CHECKED": "Archives of a kind that SPT cannot check. Gitleaks may not have read all of them",
    "ARCHIVE_TOO_DEEP": "Archives inside archives, deeper than SECRETS_MAX_ARCHIVE_DEPTH",
    "FILE_NOT_READ": "Files or folders that the scanner could not read",
    "PACKAGES_NOT_READ": "Lockfiles, package lists or packages that the scanner could not read or understand. What they hold is missing",
    "NOT_OPENED": "Archives and packages of a kind that this scan does not open. This alone does not change the exit code. Unpack them to scan what they hold",
    "LEFT_OUT": "Files and folders that the project's list leaves out on purpose",
}
SCANNED = re.compile(r"Scanned (.*) file and found (\d+) packages?$")
ASKED = "LEFT_OUT"  # the one that the user wanted
NAMED = 20  # places in a gap. The file has all.
PLACES_SIZE = 10_000  # The gaps go through a command line, which has a limit.
# Syft notes these for every program and archive. They are no package that it failed to read.
NOT_PACKAGES = re.compile(r"^[^:]*(binary|executable|elf)[^:]*-cataloger: |archive not cataloged|no package identified", re.IGNORECASE)

# Files that can hold packages and that Syft does not open, or a .zip only to look for .jar files.
UNOPENED = re.compile(r"\.(tar(\.(gz|bz2?|xz|zst|lz4?|lzma|z|br))?|tgz|taz|tbz2?|txz|tlz|tzst|zip|7z|cpio|whl|egg|pyz|pex|gem|crate|nupkg|conda|apk|aar|vsix|xpi|iso|img|dmg|cab|msi|squashfs|sqsh|snap|appimage|arj|lha|lzh)$", re.IGNORECASE)
# What Syft opens wherever it is. A .zip it opens only if it lies in the folder itself.
# It goes by the ending in small letters only.
JAVA = re.compile(r"\.(jar|war|ear|par|sar|nar|jpi|hpi|kar|lpkg)$")
IN_ARCHIVE = re.compile(r"\.(rpm|deb)$", re.IGNORECASE)  # These it opens, but not in an archive.
MOST_INSIDE = 8  # archives in archives
DAMAGED = "It is damaged, or packed in a way that SPT can't read"
UNREADABLE = (OSError, EOFError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError)


@functools.lru_cache
def excludes():
    """The lines of the user's list, by line number: paths from the top of the target, with *, ? and **. SPT_EXCLUDES is its path."""
    found, place = {}, os.environ.get("SPT_EXCLUDES")
    try:
        lines = Path(place).read_text(encoding="utf-8").split("\n") if place else []
    except UnicodeDecodeError as error:
        raise ValueError(f"{place} is not a text in UTF-8") from error
    for number, item in enumerate(lines, 1):
        item = item.strip()
        if not item or item.startswith("#"):
            continue
        whole = item
        item = item.removeprefix("./").rstrip("/")
        while item.endswith("/**"):  # The folder, with all that is in it.
            item = item[:-3]
        parts = item.split("/")
        if set("\\!") & set(item) or {"", ".", ".."} & set(parts) or any("**" in part and part != "**" for part in parts) or not item.isprintable() \
                or "\ufffd" in item:  # The scanners read that as any byte that is not UTF-8.
            raise ValueError(f"Line {number} of {place} is {whole[:100]!r}. Write a path from the top of the scanned folder, "
                             "such as docs/samples or **/*.zip")
        found[number] = item
    return found


def by(line):
    return f"Line {line} of {os.path.basename(os.environ['SPT_EXCLUDES'])} leaves it out: {excludes()[line]}"


def archives():
    """Whether the list is for gitleaks, where app.zip!key.pem is a file in an archive. The list is about files in the folder,
    so there * does not go past the mark, and app.zip leaves out all that is in it. The others see only a name with a ! in it.
    """
    return os.environ.get("SPT_EXCLUDES_FOR") == "gitleaks"


def regex(item):
    """A line of the list for gitleaks and OSV Scanner, whose patterns take no time to speak of. `names` says the same in Python.
    What is in a folder that it names is left out too.
    """
    parts, text, mark = item.split("/"), "", "!" if archives() else ""
    if parts == ["**"]:
        return "^(?s:.+)$"
    for number, part in enumerate(parts):
        if part == "**":
            text += "(?:[^!]*/)?" if mark else "(?s:(?:.*/)?)"
        else:
            text += "".join({"*": f"[^/{mark}]*", "?": f"[^/{mark}]"}.get(char, re.sub(r"([^\w/ -])", r"\\\1", char, flags=re.ASCII) if char.isascii() else char)
                            for char in part) + ("" if number == len(parts) - 1 else "/")
    return f"^{text}(?:[/{mark}]|$)"


def fits(pattern, name):
    """Whether a name fits a pattern with * and ?. Quick for any pattern, because the list can come from the scanned folder."""
    at = place = 0
    star, tried = -1, 0
    while place < len(name):
        if at < len(pattern) and pattern[at] == "*":
            star, tried, at = at, place, at + 1
        elif at < len(pattern) and pattern[at] in ("?", name[place]):
            at, place = at + 1, place + 1
        elif star >= 0:
            tried += 1
            at, place = star + 1, tried
        else:
            return False
    return not pattern[at:].strip("*")


def names(item, path):
    """Whether a line of the list leaves out this path, or a folder that it is in."""
    parts, folders = item.split("/"), (path.split("!")[0] if archives() else path).split("/")
    if parts == ["**"]:
        return True
    places = {0}
    for part in parts:
        if part == "**":
            places = set(range(min(places), len(folders)))
        else:
            places = {place + 1 for place in places if place < len(folders) and fits(part, folders[place])}
        if not places:
            return False
    return True


def left_out(path):
    return any(names(item, path) for item in excludes().values())


def topmost(path):
    """The folder or file in this path that the list names, and the line."""
    parts = path.split("/")
    for end in range(1, len(parts) + 1):
        for line, item in excludes().items():
            if names(item, "/".join(parts[:end])):
                return "/".join(parts[:end]), line
    return None


def patterns():
    """The list as one scanner wants it."""
    items, kind = excludes().values(), os.environ["SPT_EXCLUDES_FOR"]
    if kind == "gitleaks":  # a rule at the end of its settings
        if items:
            print('\n[[allowlists]]\ndescription = "Left out by the user"\npaths = ' + json.dumps([regex(item) for item in items], ensure_ascii=False))
    elif kind == "syft":  # and Grype
        for item in items:
            print("./" + re.sub(r"([\[\]{}])", r"\\\1", item))
    elif kind == "osv" and items:  # It asks for each folder, by its path from the target.
        print("r:" + "|".join(regex(item) for item in items))


def lockfiles(target, report, log):
    """OSV Scanner can leave out folders only. So take the lockfiles that the list names out of its report and log."""
    def mine(path):
        return left_out(os.path.relpath(path, target))

    with open(report, encoding="utf-8") as file:
        whole = json.load(file)
    kept = [item for item in whole["results"] if not mine((item.get("source") or {}).get("path") or target)]
    if len(kept) != len(whole["results"]):
        with open(report, "w", encoding="utf-8") as file:
            json.dump({**whole, "results": kept}, file, indent=2)
    with open(log, encoding="utf-8", errors="surrogateescape") as file:
        lines = file.readlines()
    with open(log, "w", encoding="utf-8", errors="surrogateescape") as file:
        file.writelines(line for line in lines if not ((found := SCANNED.match(line)) and mine(found[1])))
    packages = [package for item in kept for package in item.get("packages") or []]
    # What is left: packages with a vulnerability, and vulnerabilities.
    print(sum(bool(package.get("groups")) for package in packages), sum(len(package.get("groups") or []) for package in packages))


def compared(target, report):
    """How many packages the database was asked about, from a report with all packages. The others have no version or no known kind,
    or are local Go modules."""
    with open(report, encoding="utf-8") as file:
        return sum(bool(package["package"].get("version") and package["package"].get("ecosystem")) and "replace_path=" not in package["package"].get("purl", "") for item in json.load(file)["results"]
                   if not left_out(os.path.relpath((item.get("source") or {}).get("path") or target, target)) for package in item.get("packages") or [])


def excluded(target, rows):
    """Name the topmost files and folders that are left out. False if nothing else is there."""
    named, used, waiting, items, left = [], set(), [""], excludes(), False
    while waiting:
        folder = waiting.pop()
        try:
            entries = sorted(os.scandir(os.path.join(target, folder)), key=lambda entry: entry.name)
        except OSError:
            left = True
            continue
        for entry in entries:
            path = os.path.join(folder, entry.name)
            lines = [line for line, item in items.items() if names(item, path)]
            used.update(lines)
            if lines:
                named.append(row(ASKED, path, by(lines[0])))
            elif entry.is_dir(follow_symlinks=False):
                waiting.append(path)
            elif os.path.join(target, path) != os.environ["SPT_EXCLUDES"] and (archives() or not path.startswith(".git/")):
                left = True  # The history is something to scan only for gitleaks.
    add(rows, named)
    for line, item in excludes().items():
        if line not in used:
            print(f"Line {line} of {os.path.basename(os.environ['SPT_EXCLUDES'])} is {item}, and nothing in the folder has that path", file=sys.stderr)
    return left or not named


def text_of(path):
    """A name need not be UTF-8, but a report is. gitleaks writes U+FFFD for such bytes too."""
    try:
        return os.fsencode(path).decode("utf-8", "replace")
    except UnicodeEncodeError:
        return path.encode("utf-8", "replace").decode()


def row(code, path, why, commit=""):
    return {"code": code, "path": text_of(path), "why": " ".join(why.split())[:300], **({"commit": commit[:7]} if commit else {})}


def add(place, rows):
    with open(place, "a", encoding="utf-8") as handle:
        for item in rows:
            print(json.dumps(item), file=handle)


def paths(target, *options):
    """Folders that this user can't list or enter, and files that it can't read. Links are not followed, as the scanners do."""
    waiting = [""]
    while waiting:
        folder = waiting.pop()
        place = os.path.join(target, folder)
        try:
            entries = list(os.scandir(place))
        except PermissionError:
            entries = None
        except OSError as error:
            yield row("FILE_NOT_READ", folder, error.strerror or type(error).__name__)
            continue
        if entries is None or not os.access(place, os.R_OK | os.X_OK):
            yield row("NOT_READABLE", folder, "a folder that this user cannot open")
            continue
        for entry in entries:
            path = os.path.join(folder, entry.name)
            if left_out(path):
                continue
            if entry.is_dir(follow_symlinks=False):
                waiting.append(path)
                if "folders" in options and "\n" in entry.name:
                    yield row("FILE_NOT_READ", path, "a line break in its name, so what the scanner says about it is not certain")
            elif "folders" not in options and entry.is_file(follow_symlinks=False) and not os.access(entry.path, os.R_OK):
                yield row("NOT_READABLE", path, "a file that this user cannot read")


def quoted(text):
    """A value in the log of gitleaks. It quotes one with a space or a control character."""
    if not text.startswith('"'):
        return text
    raw = re.sub(rb"\\(x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}|.)", lambda part: unescaped(part[1]), text[1:-1].encode("utf-8", "replace"))
    return raw.decode("utf-8", "replace")


def unescaped(code):
    # Go writes \x for a byte, and \u or \U for a character.
    if len(code) == 3:
        return bytes([int(code[1:], 16)])
    if len(code) > 1:
        return chr(int(code[1:], 16)).encode("utf-8", "replace")
    return {b"a": b"\a", b"b": b"\b", b"f": b"\f", b"n": b"\n", b"r": b"\r", b"t": b"\t", b"v": b"\v"}.get(code, code)


def gitleaks(log, known, copies=None):
    """The rows, and the errors that are about no single file."""
    copied = [json.loads(line) for line in Path(copies).read_text(encoding="utf-8").splitlines()] if copies else []
    names = {item for item in Path(known).read_bytes().decode("utf-8", "replace").split("\0") if item}
    rows, other = [], []
    for line in Path(log).read_text(encoding="utf-8", errors="replace").splitlines():
        found = re.match(r"\S+ (ERR|WRN) (.*)", line)
        if not found:
            continue
        level, text = found.groups()
        place = re.search(r"(?:^| )path=(.+)$", text)
        if level == "WRN" and text.startswith("issue reading file"):
            rows.append(row("FILE_NOT_READ", "", "Gitleaks had trouble with a file that it does not name"))
        elif level == "WRN" and not text.startswith("skipping "):
            continue
        elif not place or text.startswith("[git]"):
            other.append(text)
        else:
            path, before = quoted(place[1]), text[:place.start()]
            if copied:
                file = copied[int(path.partition("/")[0])]
                inside = path[len(file["copy"]):]
                path = file["name"] + inside
            commit = re.search(r" commit=([0-9a-f]+)$", before)
            before = before[:commit.start()] if commit else before
            # KNOWN has the names of the copied files because of their own scan, not of this one.
            if f"{commit[1][:7] if commit else ''}\t{path}" in names and (not copied or inside):
                continue
            why = re.sub(r'(?:^| )error=("(?:[^"\\]|\\.)*"|\S+)', lambda part: f" {quoted(part[1])}", before)
            code = ("NOT_READABLE" if "permission denied" in why else "ARCHIVE_TOO_DEEP" if "max archive depth" in why
                    else "ARCHIVE_NOT_READ" if level == "ERR" or "archive" in why else "FILE_NOT_READ")
            rows.append(row(code, path, why, commit[1] if commit else ""))
    return rows, other


def syft(log, report, target):
    """Its reasons can quote the file, so they stay in the log and out of the report."""
    for line in Path(log).read_text(encoding="utf-8", errors="replace").splitlines():
        if found := re.match(r'\[\d+\]\s+WARN unable to access path=("(?:[^"\\]|\\.)*"): (.*)', line):
            yield row("NOT_READABLE" if "permission denied" in found[2] else "FILE_NOT_READ", within(quoted(found[1]), target), found[2].rpartition(": ")[2])
    for file in json.loads(Path(report).read_text(encoding="utf-8")).get("files") or []:
        reasons = [reason for reason in file.get("unknowns") or [] if not NOT_PACKAGES.search(reason)]
        if reasons:
            yield row("PACKAGES_NOT_READ", file["location"]["path"].lstrip("/"), "Syft could not read or understand it")


def unopened(files, packages, target, rows):
    """Not those that belong to an installed package, or that have a row already."""
    known = {json.loads(line)["path"] for line in Path(rows).read_text(encoding="utf-8").splitlines()}
    for package in json.loads(Path(packages).read_text(encoding="utf-8")).get("artifacts") or []:
        if package.get("type") in ("rpm", "deb", "apk"):  # The package itself is compared, with all that it brought.
            known.update((file.get("path") or "").lstrip("/") for file in (package.get("metadata") or {}).get("files") or [])
    found = [file["location"]["path"].lstrip("/") for file in json.loads(Path(files).read_text(encoding="utf-8")).get("files") or []
             if (file.get("metadata") or {}).get("type") == "RegularFile"]
    if not any(found) and os.path.isfile(target.removeprefix("file:")):
        found = [os.path.basename(target)]  # A single file as the target has no path. If Syft opened it, the paths are those in it.
    look = set()
    for path in found:
        if UNOPENED.search(path) and path not in known:
            yield row("NOT_OPENED", path, "Syft only looks for .jar files in it" if path.lower().endswith(".zip") else "Syft does not open this kind of file")
        elif java_by_name(path) and path not in known:
            yield row("NOT_OPENED", path, "Syft opens it only if its ending has small letters")
        if path not in known and (JAVA.search(path) or path.endswith(".zip")):
            look.add(path)
    # The files of an image are not here to look at.
    for path, handle in contents(target.removeprefix("dir:").removeprefix("file:"), look):
        yield from inside(handle, path)


def java_by_name(path):
    return JAVA.search(path.lower()) and not JAVA.search(path)


def contents(target, wanted):
    """(path, file) for these paths. If the target is an archive that Syft opened as if it were a folder, they lie in that."""
    if not os.path.isfile(target):
        for path in sorted(wanted):
            with contextlib.suppress(OSError), open(os.path.join(target, path), "rb") as handle:
                yield path, handle
    elif wanted == {os.path.basename(target)}:
        with contextlib.suppress(OSError), open(target, "rb") as handle:
            yield os.path.basename(target), handle
    elif wanted:
        with contextlib.suppress(*UNREADABLE):
            if zipfile.is_zipfile(target):
                with zipfile.ZipFile(target) as archive:
                    for name in archive.namelist():
                        if name.removeprefix("./") in wanted:
                            with archive.open(name) as stream, copied_file(stream) as copy:
                                yield name.removeprefix("./"), copy
            else:
                with tarfile.open(target) as archive:
                    for member in archive:
                        if member.isfile() and (path := member.name.removeprefix("./")) in wanted and (stream := archive.extractfile(member)):
                            with copied_file(stream) as copy:
                                yield path, copy


@contextlib.contextmanager
def copied_file(stream):
    """A copy in which zipfile can go back and forth."""
    with tempfile.SpooledTemporaryFile(1 << 26) as copy:
        shutil.copyfileobj(stream, copy, 1 << 20)
        yield copy


def inside(handle, path, depth=1):
    """What Syft passes over without a word in an archive that it opens: archives of other kinds, and Java packages that are damaged."""
    try:
        archive = zipfile.ZipFile(handle)
        items = archive.infolist()
    except (OSError, ValueError, NotImplementedError, zipfile.BadZipFile):
        if depth > 1:  # Syft names one that is in no archive.
            yield row("PACKAGES_NOT_READ", path, DAMAGED)
        return
    for item in items:
        place = f"{path}!{item.filename}"
        if item.is_dir():
            continue
        if not JAVA.search(item.filename):
            if UNOPENED.search(item.filename) or IN_ARCHIVE.search(item.filename) or java_by_name(item.filename):
                yield row("NOT_OPENED", place, "Syft does not open this kind of file in an archive")
        elif item.flag_bits & 1:
            yield row("PACKAGES_NOT_READ", place, "It has a password")
        elif depth == MOST_INSIDE or item.file_size > shutil.disk_usage(tempfile.gettempdir()).free // 2:
            yield row("NOT_OPENED", place, "too deep or too large to see what it holds")
        else:
            try:
                with archive.open(item) as stream, copied_file(stream) as copy:
                    yield from inside(copy, place, depth + 1)
            except UNREADABLE:
                yield row("PACKAGES_NOT_READ", place, DAMAGED)


def osv(log, target):
    more = False
    for line in Path(log).read_text(encoding="utf-8", errors="replace").split("\n"):
        # Several files of one kind are in the lines after it, each with a tab.
        more = more and line.startswith("\t") or bool(re.fullmatch(r"Error running \S+ extractor: ?", line))
        if more and not line.startswith("\t"):
            continue
        if found := re.match(r"\t(.*)" if more else r"Error running \S+ extractor: (.*)", line):
            path, _, why = re.split(r"(: could not extract: |: Open\(|: )", found[1], maxsplit=1) if ": " in found[1] else (found[1], "", "")
            if why.endswith("permission denied"):
                yield row("NOT_READABLE", within(path, target), "a file that this user cannot read")
            else:  # Its reason can quote the file.
                yield row("PACKAGES_NOT_READ", within(path, target), "OSV Scanner could not read or understand it")
        elif found := re.match(r"fserr \([^)]*\): (?:open |lstat |readdirent )?(.*)", line):
            path, _, why = found[1].rpartition(": ")
            yield row("FILE_NOT_READ", within(path or why, target), why)


def within(path, target):
    """The path in the target. OSV Scanner names it from / without the first slash."""
    return path.lstrip("/").removeprefix(target.strip("/") + "/")


PACKED = {b"\x1f\x8b\x08": "gzip", b"\x28\xb5\x2f": "zstd"}   # How a compressed layer begins.


def image(target):
    """An image that `docker save` wrote, in the form that Syft and Grype can read. Docker 29 saves the layers of a loaded image as they were, and compresses those
    that were built on the machine. The two tools take all layers for the same kind, by the first one, and stop at the others. Such a file also has the form of OCI, which says
    the kind of each layer."""
    place = target.removeprefix("docker-archive:")
    if place == target:
        return target
    try:
        with tarfile.open(place) as saved:
            names = set(saved.getnames())
            if not {"manifest.json", "index.json", "oci-layout"} <= names:
                return target
            kinds = {PACKED.get(saved.extractfile(layer).read(4)[:3], "plain") for one in json.load(saved.extractfile("manifest.json")) for layer in one["Layers"]}
    except (*UNREADABLE, KeyError, TypeError, AttributeError):
        return target   # The tool says what is wrong with it.
    return f"oci-archive:{place}" if len(kinds) > 1 else target


def report(place, file):
    rows, lines = {}, [json.loads(line) for line in Path(place).read_text(encoding="utf-8").splitlines()]
    named = {item["path"] for item in lines if item["code"] == ASKED}
    here = {item["path"] for item in lines if item["code"] == "NOT_OPENED" and "commit" not in item}
    for item in sorted(lines, key=lambda item: item["code"] == "NOT_OPENED"):  # Last, so that it hides nothing worse.
        if item["code"] == "NOT_OPENED" and "commit" in item and item["path"] in here:
            continue  # An older version of what the folder has.
        above = [item["path"][:mark.start()] for mark in re.finditer("[/!]" if archives() else "/", item["path"])]
        if item["code"] != ASKED and named.intersection([item["path"], *above]):
            continue  # A scanner can still have a word about what is left out.
        # A folder and what a scanner says about it are one thing. The first says the most.
        rows.setdefault((item["path"], item.get("commit", ""), "" if item["path"] else item["why"]), item)
    ordered = sorted(rows.values(), key=lambda item: (list(MESSAGES).index(item["code"]), item["path"], item.get("commit", "")))
    if ordered:
        add(file, ordered)
    gaps = []
    for code, message in MESSAGES.items():
        mine = [item for item in ordered if item["code"] == code]
        if mine:
            at = [item["path"][:300] + (f" (commit {item['commit']})" if "commit" in item else "") for item in mine[:NAMED] if item["path"]]
            while len(json.dumps(at)) > PLACES_SIZE:
                at.pop()
            gaps.append({"code": code, "message": message, "count": len(mine), **({"at": at} if at else {})})
    return gaps


def main(command, *given):
    if command == "names":
        return 0 if left_out(*given) else 1
    if command == "excluded":
        return 0 if excluded(*given) else 3
    if command == "patterns":
        patterns(*given)
    elif command == "lockfiles":
        lockfiles(*given)
    elif command == "compared":
        print(compared(*given))
    elif command == "image":
        print(image(*given))
    elif command == "paths":
        add(given[1], paths(given[0], *given[2:]))
    elif command == "gitleaks":
        rows, other = gitleaks(given[0], *given[2:])
        add(given[1], rows)
        return 1 if other else 0
    elif command == "syft":
        add(given[3], syft(*given[:3]))
    elif command == "unopened":
        add(given[3], list(unopened(*given)))
    elif command == "osv":
        add(given[2], osv(*given[:2]))
    else:
        print(json.dumps(report(*given)))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
