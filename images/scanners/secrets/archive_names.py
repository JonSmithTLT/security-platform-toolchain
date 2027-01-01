"""Find the files that gitleaks 8.30 takes for the wrong thing or does not read to the end, because it says nothing about most.

It tells an archive by its name alone. A name with ".zip", ".br" or the like anywhere is an archive for it: main.browser.ts,
notes.zip.txt, app.tar.gz.sig. It can't read such a file, and for zip, tar, 7z and rar it does not even say so. In an archive
it also skips everything after such a file, and everything after a damaged archive.

    archive_names.py files TARGET WORK DEPTH      the files of a folder, without .git
    archive_names.py history TARGET WORK DEPTH    the archives in all commits of its git history
    archive_names.py rows ROWS WORK DEPTH         what gitleaks itself says about the history, for the probe below
    archive_names.py kept WORK POLICY             print the lines of files that the policy of gitleaks does not skip

- WORK/plain/N/: a copy of each file with such a name, in its own folders, under a name that fits its content.
- WORK/copied.jsonl: the name of each copied file, and of its copy. WORK/copied.txt: the names, each with a NUL.
- WORK/archives.jsonl: what gitleaks does not read or may not read, as lines for not_scanned.py.
- WORK/probe/N/: the paths of those lines, so that gitleaks can say whether its policy skips them. A path that is a file in
  one line and a folder in another needs a second folder.
- WORK/outer.txt: the names in the history that look like archives, each with a NUL.
- WORK/left.jsonl: what the user's list leaves out of the history and the folder does not have, as such lines too.
- WORK/known.txt: what gitleaks reports as an error although nothing is missing, or archives.jsonl has it. For not_scanned.py.
"""

import bz2
import gzip
import json
import lzma
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1])]
import not_scanned  # noqa: E402 - Python -I does not look beside this file

# gitleaks looks for .lz and .mz at the end only.
NAME = re.compile(r"\.(7z|br|bz2|gz|lz4|rar|s2|sz|tar|xz|zip|zst|zz|(?:lz|mz)$)", re.IGNORECASE)
ENDING = re.compile(rf"(?:{NAME.pattern})$", re.IGNORECASE)
# Archives that gitleaks does not open, because it does not know the ending.
UNOPENED = re.compile(r"\.(tgz|taz|tbz2?|txz|tlz|tzst|cpio|jar|war|ear|hpi|jpi|whl|egg|pyz|pex|gem|crate|nupkg|conda|apk|aar|vsix|xpi|iso|img|dmg|cab|msi|deb|rpm|squashfs|sqsh|snap|appimage|arj|lha|lzh)$", re.IGNORECASE)
MAGIC = (
    (b"PK\3\4", "zip"), (b"PK\5\6", "zip"), (b"\x1f\x8b", "gz"), (b"BZh", "bz2"), (b"\xfd7zXZ\0", "xz"),
    (b"\x28\xb5\x2f\xfd", "zst"), (b"\x04\x22\x4d\x18", "lz4"), (b"LZIP", "lz"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"), (b"\xff\x06\0\0MinLz", "mz"), (b"\xff\x06\0\0", "sz"),
)
ARCHIVES = {"7z", "rar", "tar", "zip"}
START = 8192
MOST_PROBES, MOST_ALONE = 8, 200  # Each is one more start of gitleaks. What has none counts as not skipped.


def endings(name):
    return {"sz" if found == "s2" else found for found in (item.lower() for item in NAME.findall(name))}


def is_tar_header(block):
    """An old kind of tar file has no mark, but a checksum. An empty one has only zeros."""
    number = block[148:156].strip(b" \0")
    return len(block) == tarfile.BLOCKSIZE and (not block.strip(b"\0") or bool(re.fullmatch(rb"[0-7]+", number)) and int(number, 8) in tarfile.calc_chksums(block))


def content_type(start, named):
    for magic, kind in MAGIC:
        if start.startswith(magic):
            return kind
    if start[257:262] == b"ustar" or "tar" in named and is_tar_header(start[:tarfile.BLOCKSIZE]):
        return "tar"
    if "zz" in named and start[:1] == b"x" and int.from_bytes(start[:2], "big") % 31 == 0:
        return "zz"
    return None


def is_text(start):
    return start.startswith((b"\xff\xfe", b"\xfe\xff")) or not re.search(rb"[\0-\x08\x0e-\x1a\x1c-\x1f]", start)


def only_text(start):
    """Whether a file is nothing but text. If it goes on after START, nobody knows: a .jar can have a long script in front."""
    return len(start) < START and is_text(start)


def holds_tar(start, stream):
    """Whether a compressed file is a tar file. STREAM is at its start. gitleaks looks into one only if its name says so."""
    opener = {"gz": gzip.open, "bz2": bz2.open, "xz": lzma.open}.get(content_type(start, set()))
    try:
        block = opener(stream).read(tarfile.BLOCKSIZE) if opener else b""
        return bool(block.strip(b"\0")) and content_type(block, {"tar"}) == "tar"  # Zeros can also start a disk image.
    except (OSError, EOFError, RuntimeError, ValueError, NotImplementedError, zipfile.BadZipFile, zlib.error, lzma.LZMAError):
        return False  # damaged


def fitting_name(name, start, tar=False):
    """The name that makes gitleaks read this content, or None if it already does. TAR is from holds_tar."""
    named = endings(name)
    kind = content_type(start, named)
    wrapped_tar = ("tar" in named or tar) and kind is not None and kind not in ARCHIVES
    if not named or named == ({kind, "tar"} if wrapped_tar else {kind}):
        return None
    # Brotli data has no mark of its own. gitleaks reports an error if it can't read it.
    if kind is None and name.lower().endswith(".br") and not is_text(start):
        return None
    # The policy has names such as jquery[a-zA-Z0-9.-]*.js, which don't allow a "_".
    return NAME.sub(r"-\1", name) + (".tar" if wrapped_tar else "") + (f".{kind}" if kind else "")


def stops_at(name, start, tar):
    """Whether gitleaks gives up an archive at this file in it. It opens a link as an empty file."""
    if not start and endings(name) <= {"tar", "zst"}:
        return False
    return fitting_name(name, start, tar) is not None


UNREADABLE = (OSError, EOFError, RuntimeError, ValueError, NotImplementedError, zipfile.BadZipFile, zlib.error, lzma.LZMAError)


class NoRoom(OSError):
    pass


def in_a_file(stream, work):
    """The content of a file in an archive, as a file to search in. gitleaks makes such a copy too."""
    room = shutil.disk_usage(work).free // 2
    copy = tempfile.TemporaryFile(dir=work)  # noqa: SIM115 - the caller closes it
    try:
        while block := stream.read(1 << 20):
            room -= len(block)
            if room < 0:
                raise NoRoom("no room for a copy of it in the temporary folder")
            copy.write(block)
    except BaseException:
        copy.close()
        raise
    copy.seek(0)
    return copy


class TarHeader(tarfile.TarInfo):
    """Refuses a header that Go, and so gitleaks, refuses. Python forgives more."""

    @classmethod
    def frombuf(cls, buf, *given, **options):
        return cls.checked(buf, super().frombuf(buf, *given, **options))

    @classmethod
    def _frombuf(cls, buf, *given, **options):  # Newer versions of Python call this one.
        return cls.checked(buf, super()._frombuf(buf, *given, **options))

    @staticmethod
    def checked(buf, header):
        fields = [(100, 108), (108, 116), (116, 124), (124, 136), (136, 148), (148, 156)]
        if buf[257:262] == b"ustar":
            fields += [(329, 337), (337, 345)]
        for start, end in fields:
            if not buf[start] & 0x80 and not re.fullmatch(rb"[0-7]*", buf[start:end].strip(b" \0").partition(b"\0")[0]):
                raise ValueError("a damaged number in a header")
        return header


NUMBERS = {"uid": r"[+-]?\d+", "gid": r"[+-]?\d+", "size": r"[+-]?\d+", "mtime": r"-?\d+(\.\d*)?", "atime": r"-?\d+(\.\d*)?", "ctime": r"-?\d+(\.\d*)?"}


def is_folder(item):
    """Whether Go takes this file in a zip file for a folder. It goes by the marks of the system that made it."""
    unix, dos = item.create_system in (3, 19), item.create_system in (0, 11, 14)
    return item.is_dir() or unix and item.external_attr >> 28 == 4 or dos and bool(item.external_attr & 0x10)


def check_directory(handle, archive):
    """Python also forgives a list of files that is cut off in its last one."""
    handle.seek(archive.start_dir)
    listed, place = handle.read(), 0
    for _ in archive.infolist():
        if listed[place:place + 4] != b"PK\1\2":
            raise zipfile.BadZipFile("its list of files is damaged")
        place += 46 + sum(int.from_bytes(listed[place + at:place + at + 2], "little") for at in (28, 30, 32))
    if listed[place:place + 4] not in (b"PK\5\6", b"PK\6\6", b"PK\5\5"):
        raise zipfile.BadZipFile("its list of files is damaged")


def another_in_front(handle, end):
    """Whether something before END looks like a file of another zip file."""
    handle.seek(0)
    rest = b""
    while end > 0 and (block := handle.read(min(end, 1 << 20))):
        if b"PK\3\4" in rest + block:
            return True
        end, rest = end - len(block), block[-3:]
    return False


def members(handle, kind):
    """The files in a zip or tar file: name, how to open it (None for a link), whether it has a password, and whether
    gitleaks takes it for a folder although it has content. An error means that gitleaks may not read all of it."""
    if kind == "zip":
        # Python forgives a wrong end: too short a comment, or a wrong count of files. gitleaks then reads nothing,
        # without a word.
        handle.seek(max(0, handle.seek(0, os.SEEK_END) - 65557))
        end = handle.read().rpartition(b"PK\5\6")[2]
        if int.from_bytes(end[16:18], "little") > len(end) - 18:
            raise zipfile.BadZipFile("it is damaged at its end")
        with zipfile.ZipFile(handle) as archive:
            count = int.from_bytes(end[6:8], "little")
            if count not in (len(archive.infolist()), 0xffff):
                raise zipfile.BadZipFile("it is damaged at its end")
            check_directory(handle, archive)
            if another_in_front(handle, min((item.header_offset for item in archive.infolist()), default=0)):
                raise zipfile.BadZipFile("another zip file is in front of it")
            for item in archive.infolist():
                if "\0" in item.orig_filename:
                    raise zipfile.BadZipFile("a damaged name in it")
                folder = is_folder(item)
                if not folder or item.file_size:
                    yield item.filename, lambda item=item: archive.open(item), bool(item.flag_bits & 1), folder
    else:
        with tarfile.open(fileobj=handle, tarinfo=TarHeader) as archive:
            for item in archive:
                pax = item.pax_headers
                if any("\0" in pax.get(key, "") for key in ("path", "linkpath", "uname", "gname")) \
                        or any(not re.fullmatch(form, pax.get(key) or "0") for key, form in NUMBERS.items()):
                    raise tarfile.ReadError("a damaged header")
                folder = item.isfile() and item.mode & 0o170000 == 0o040000
                if not item.isdir():
                    yield item.name, (lambda item=item: archive.extractfile(item)) if item.isfile() else None, False, folder and item.size > 0
            # Python takes a damaged header for the end. An archive ends with zeros, and one that was cut off may not.
            archive.fileobj.seek(archive.offset)
            zeros = 0
            while block := archive.fileobj.read(1 << 20):
                zeros += len(block)
                if block.strip(b"\0"):
                    raise tarfile.ReadError("it is damaged, or has more after its end")
            if zeros < tarfile.BLOCKSIZE:
                raise tarfile.ReadError("it has no end")


class Report:
    def __init__(self, target, work, depth):
        self.target, self.work, self.depth = target, work, depth
        self.copies, self.probes = 0, []
        for name in ("plain", "probe"):
            (work / name).mkdir(parents=True)
        self.files = {name: (work / name).open("w", encoding="utf-8", errors="surrogateescape")
                      for name in ("copied.jsonl", "copied.txt", "archives.jsonl", "known.txt", "left.jsonl", "outer.txt", "probes.jsonl")}
        self.excluded, self.left, self.closed = not_scanned.left_out, set(), set()

    def copy(self, path, name):
        place = Path(str(self.copies), os.path.dirname(path), name)
        self.copies += 1
        copy = self.work / "plain" / place
        try:
            copy.parent.mkdir(parents=True)
            shutil.copyfile(self.target / path, copy)
        except OSError as error:
            try:
                copy.unlink(missing_ok=True)
            except OSError:
                pass  # A name that is too long here.
            self.missing("FILE_NOT_READ", [path], f"no copy of it could be made in the temporary folder: {error.strerror}")
            return
        # gitleaks writes U+FFFD for bytes that are not UTF-8.
        row = [os.fsencode(item).decode("utf-8", "replace") for item in (path, place)]
        print(json.dumps(dict(zip(("name", "copy"), row))), file=self.files["copied.jsonl"])
        print(path, end="\0", file=self.files["copied.txt"])
        self.known([path])

    def left_out(self, path, commit):
        """Name what the user's list leaves out of the history. not_scanned.py names what the folder still has."""
        path, line = not_scanned.topmost(path)
        parts = path.split("/")
        # not_scanned.py does not follow links either.
        there = os.path.lexists(self.target / path) and not any((self.target / Path(*parts[:end])).is_symlink() for end in range(1, len(parts)))
        if path not in self.left and not there:
            row = not_scanned.row(not_scanned.ASKED, path, f"{not_scanned.by(line)}. Only the git history has it", commit[:7])
            print(json.dumps(row), file=self.files["left.jsonl"])
        self.left.add(path)

    def unopened(self, parts, commit=""):
        """Name it once, however many versions the history has. not_scanned.py drops it if the folder has it too."""
        if tuple(parts) not in self.closed:
            self.missing("NOT_OPENED", parts, "Gitleaks does not open a file with this ending", commit)
        self.closed.add(tuple(parts))

    @staticmethod
    def text_in(opened):
        try:
            with opened() as stream:
                return only_text(stream.read(START))
        except UNREADABLE:
            return False

    def known(self, parts, commit=""):
        print(f"{commit[:7]}\t{'!'.join(parts)}", end="\0", file=self.files["known.txt"])

    def missing(self, code, parts, why, commit="", because=None, history=False):
        """BECAUSE is the file in it that is the reason. If the policy skips that, nothing is missing.

        gitleaks uses its policy for a file, and for the files in it, but not for those in an archive in it.
        """
        path = os.fsencode("!".join(parts)).decode("utf-8", "replace")
        print(json.dumps({"code": code, "path": path, "why": why, **({"commit": commit[:7]} if commit else {})}),
              file=self.files["archives.jsonl"])
        print(json.dumps([bool(commit) or history, *(self.probe(posixpath.normpath("/" + part).lstrip("/")) for part in (parts if because is None else because)[:2])]),
              file=self.files["probes.jsonl"])

    def probe(self, path):
        for number in range(min(len(self.probes) + 1, MOST_PROBES) if path else 0):
            place = self.work / "probe" / str(number)
            try:
                (place / path).parent.mkdir(parents=True, exist_ok=True)
                (place / path).write_text("x\n", encoding="utf-8")
            except (FileExistsError, NotADirectoryError, IsADirectoryError):
                continue
            except (OSError, ValueError):
                break  # A name that can't exist here. No policy skips it, so it counts.
            if number == len(self.probes):
                self.probes.append(place)
            return [number, path, os.fsencode(path).decode("utf-8", "replace")]
        return None

    def archive(self, handle, kind, parts, commit):
        """None if gitleaks reads this archive to its end, or else the file at which it gives up the archive around it too."""
        if len(parts) > self.depth:
            return None  # gitleaks says so itself
        if kind not in ("zip", "tar", "gz", "bz2", "xz"):
            self.missing("ARCHIVE_NOT_CHECKED", parts, "SPT cannot look into this kind of archive", commit)
            return None
        locked, stop = 0, None
        try:
            for name, opened, password, folder in members(handle, kind):
                inside, base = [*parts, posixpath.normpath(name)], posixpath.basename(name)
                if password:
                    locked += 1
                    self.known(inside, commit)
                if folder:
                    self.missing("ARCHIVE_NOT_READ", inside, "it is marked as a folder but has content", commit)
                    continue
                named, start, tar = endings(base), b"", False
                if not named:
                    if opened and UNOPENED.search(base) and not (not password and self.text_in(opened)):
                        self.unopened(inside, commit)
                    continue
                if opened and not password:
                    try:
                        with opened() as stream:
                            start = stream.read(START)
                        with opened() as stream:
                            tar = holds_tar(start, stream)
                    except UNREADABLE:
                        pass  # gitleaks can't read it either
                if stops_at(base, start, tar):
                    # gitleaks goes on after a file that it can't decompress, but not after one that it can't unpack.
                    stops = bool(named & ARCHIVES)
                    stop = inside if stops else stop
                    self.missing("ARCHIVE_NOT_READ", inside, "Gitleaks takes this file for an archive by its name and cannot read it"
                                 + (f". It skips what comes after it in {parts[-1]}" if stops else ""), commit)
                    continue
                inner = content_type(start, named)
                # Brotli data has no mark, so a tar file in it has no type here. SPT can't look into it, and says so.
                if (inner in ARCHIVES or start and "tar" in named) and len(inside) <= self.depth:
                    with opened() as stream, in_a_file(stream, self.work) as copy:
                        if found := self.archive(copy, inner, inside, commit):
                            stop = found
                            self.missing("ARCHIVE_NOT_READ", parts, f"Gitleaks stops at {inside[-1]} in it", commit, because=found)
        except Exception as error:  # noqa: BLE001 - damaged or odd in any way. Nothing can be said about its content.
            full = isinstance(error, NoRoom) or isinstance(error, OSError) and error.errno is not None
            self.missing("ARCHIVE_NOT_CHECKED" if full else "ARCHIVE_NOT_READ", parts,
                         f"it could not be checked: {error}" if full else "it is damaged, or not what its name says", commit)
            return parts
        if locked:
            self.missing("ARCHIVE_NOT_READ", parts, f"files in it with a password: {locked}", commit)
        return stop

    def look(self, path, handle, commit=""):
        start = handle.read(START)
        handle.seek(0)
        name = os.path.basename(path)
        named = endings(name)
        tar = bool(named) and holds_tar(start, handle)
        better = fitting_name(name, start, tar)
        handle.seek(0)
        kind = content_type(start, named)
        if kind is None and "zip" in named and zipfile.is_zipfile(handle):
            better, kind = None, "zip"  # A zip file can have other data in front, such as a program that unpacks it.
        handle.seek(0)
        if better and not commit:
            self.copy(path, better)
        elif better and kind:
            self.missing("ARCHIVE_NOT_READ", [path], "Gitleaks takes it for another kind of archive by its name", commit)
        elif better:
            self.known([path], commit)  # Gitleaks reads no other binary files in the history either.
        if kind is None and name.lower().endswith(tuple(f".{end}" for end in ARCHIVES)) and not is_text(start):
            self.missing("ARCHIVE_NOT_READ", [path], "it is damaged, or not what its name says", commit)
            return
        # Whether it is an archive for gitleaks, under its own name or that of its copy.
        if (kind in ARCHIVES or tar or "tar" in named and (kind or not better)) and not (better and commit):
            self.archive(handle, kind, [path], commit)


def files(report):
    for folder, folders, names in os.walk(report.target):
        if folder == str(report.target) and ".git" in folders:
            folders.remove(".git")
        for name in names:
            path = os.path.join(folder, name)
            if (endings(name) or UNOPENED.search(name)) and not report.excluded(os.path.relpath(path, report.target)) and not os.path.islink(path) and os.path.isfile(path) and os.path.getsize(path):
                try:
                    handle = open(path, "rb")  # noqa: SIM115 - closed below
                except OSError:
                    continue  # not_scanned.py names these
                with handle:
                    if not endings(name):
                        if not only_text(handle.read(START)):
                            report.unopened([os.path.relpath(path, report.target)])
                        continue
                    report.look(os.path.relpath(path, report.target), handle)


def history(report):
    """The archives in all commits, each once. A text file with such a name is no archive for gitleaks here."""
    git = ["git", "-C", str(report.target)]
    # The commits and changes that gitleaks reads, see --log-opts in run-secrets.sh. A renamed file has its old content.
    log = [*git, "log", "--full-history", "--all", "--diff-filter=uxdb", "--no-renames", "--no-show-signature", "--no-ext-diff",
           "--no-textconv", "--raw", "--no-abbrev", "-z", "--format=commit %H"]
    commit, blob, regular, seen = "", "", False, set()
    with subprocess.Popen(log, stdout=subprocess.PIPE) as changes:
        for token in tokens(changes.stdout):
            if blob:
                path, item = os.fsdecode(token), (blob, token)
                blob = ""
                if report.excluded(path):
                    report.left_out(path, commit)
                elif regular and UNOPENED.search(path) and not endings(os.path.basename(path)):
                    if (path,) not in report.closed and item not in seen:
                        seen.add(item)
                        with subprocess.Popen([*git, "cat-file", "blob", item[0]], stdout=subprocess.PIPE) as blob_of:
                            start = blob_of.stdout.read(START)
                        # git ends early, because nobody reads the rest. Without a word from it, name the file.
                        if not start and blob_of.returncode or not only_text(start):
                            report.unopened([path], commit)
                elif report.depth and regular and endings(os.path.basename(path)) and item not in seen:
                    seen.add(item)
                    print(path, end="\0", file=report.files["outer.txt"])
                    with tempfile.TemporaryFile(dir=report.work) as copy:
                        try:
                            subprocess.run([*git, "cat-file", "blob", item[0]], stdout=copy, check=True)
                        except subprocess.CalledProcessError:
                            report.missing("ARCHIVE_NOT_CHECKED", [path], "git could not write a copy of it to the temporary folder", commit)
                            continue
                        copy.seek(0)
                        start = copy.read(START)
                        copy.seek(0)
                        if b"\0" in start[:8000]:  # what git takes for no text
                            report.look(path, copy, commit)
                        elif content_type(start, set()) or ENDING.search(path) and not is_text(start):
                            report.missing("ARCHIVE_NOT_READ", [path], "Git takes it for text, so gitleaks does not open it", commit)
            elif token.lstrip(b"\n").startswith(b":"):
                _, mode, _, new, _ = token.split()
                blob, regular = new.decode(), mode.startswith(b"100")  # and no link or submodule
            elif token.strip():
                commit = token.split()[-1].decode()
    if changes.returncode:
        sys.exit(f"git log failed with exit code {changes.returncode}")


def rows(report):
    """gitleaks opens an archive in the history even if its policy skips the file."""
    names = set((report.work.parent / "history/outer.txt").read_bytes().decode("utf-8", "replace").split("\0"))
    for line in report.target.read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        path = item["path"]
        # A name can have a "!" too. If that leaves a doubt, no policy skips it.
        files = [name for name in (path[:end] for end in [*(at.start() for at in re.finditer("!", path)), len(path)]) if name in names]
        report.missing(item["code"], [path], item["why"], item.get("commit", ""), because=files if len(files) == 1 else [], history=True)


def kept(work, policy):
    """Print the rows of files that the policy of gitleaks does not skip."""

    def skipped(place, what):
        said = subprocess.run(["gitleaks", "dir", "--config", policy, "--no-banner", "--no-color", "--log-level", "debug",
                               "--exit-code", "0", "--", what], cwd=place, capture_output=True, check=True).stderr
        # A name in the folder can have such a text too, so read only the start of a line.
        return {(found[1], not_scanned.quoted(found[2])) for found in
                (re.match(r"\S+ DBG skipping (file|directory): global allowlist path=(.+)$", line)
                 for line in said.decode("utf-8", "replace").split("\n")) if found}

    places = {int(place.name): place for place in (work / "probe").iterdir()}
    said, alone = {number: skipped(place, ".") for number, place in places.items()}, {}

    def skips(probe, whole):
        number, path, shown = probe
        folders = any(("directory", shown[:at.start()]) in said[number] for at in re.finditer("/", shown))
        if not whole or not folders:
            return folders or ("file", shown) in said[number]
        # In an archive and in the history, gitleaks looks at the whole path of a file and not at its folders. Ask about it alone.
        if path not in alone and len(alone) < MOST_ALONE:
            alone[path] = any(kind == "file" for kind, _ in skipped(places[number], path))
        return alone.get(path, False)

    lines = (work / "archives.jsonl").read_text(encoding="utf-8").splitlines()
    for line, (history, *probes) in zip(lines, map(json.loads, (work / "probes.jsonl").read_text(encoding="utf-8").splitlines())):
        if not any(probe and skips(probe, number or history) for number, probe in enumerate(probes)):
            print(line)


def tokens(stream):
    rest = b""
    while block := stream.read(1 << 16):
        *whole, rest = (rest + block).split(b"\0")
        yield from whole
    if rest:
        yield rest


def main():
    if sys.argv[1] == "kept":
        return kept(Path(sys.argv[2]), sys.argv[3])
    mode, target, work, depth = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4])
    report = Report(target, work, depth)
    {"files": files, "history": history, "rows": rows}[mode](report)
    for handle in report.files.values():
        handle.close()


if __name__ == "__main__":
    main()
