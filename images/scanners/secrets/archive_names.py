"""Find the files that gitleaks 8.30 takes for the wrong thing or does not read to the end, because it says nothing about most.

It tells an archive by its name alone. A name with ".zip", ".br" or the like anywhere is an archive for it: main.browser.ts,
notes.zip.txt, app.tar.gz.sig. It can't read such a file, and for zip, tar, 7z and rar it does not even say so. In an archive
it also skips everything after such a file, and everything after a damaged archive.

    archive_names.py files TARGET WORK DEPTH      the files of a folder, without .git
    archive_names.py history TARGET WORK DEPTH    the archives in all commits of its git history

- WORK/plain/N/: a copy of each file with such a name, in its own folders, under a name that fits its content.
- WORK/copied.jsonl: the name of each copied file, and of its copy. WORK/copied.txt: the names, each with a NUL.
- WORK/archives.jsonl: what gitleaks does not read or may not read, as lines for not_scanned.py.
- WORK/probe/N/: the paths of line N, so that gitleaks can say whether its policy skips them.
- WORK/known.txt: what gitleaks reports as an error although nothing is missing, or archives.jsonl has it. For not_scanned.py.
"""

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

# gitleaks looks for .lz and .mz at the end only.
NAME = re.compile(r"\.(7z|br|bz2|gz|lz4|rar|s2|sz|tar|xz|zip|zst|zz|(?:lz|mz)$)", re.IGNORECASE)
MAGIC = (
    (b"PK\3\4", "zip"), (b"PK\5\6", "zip"), (b"\x1f\x8b", "gz"), (b"BZh", "bz2"), (b"\xfd7zXZ\0", "xz"),
    (b"\x28\xb5\x2f\xfd", "zst"), (b"\x04\x22\x4d\x18", "lz4"), (b"LZIP", "lz"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"), (b"\xff\x06\0\0MinLz", "mz"), (b"\xff\x06\0\0", "sz"),
)
ARCHIVES = {"7z", "rar", "tar", "zip"}
START = 8192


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


def fitting_name(name, start):
    """The name that makes gitleaks read this content, or None if it already does."""
    named = endings(name)
    kind = content_type(start, named)
    wrapped_tar = "tar" in named and kind is not None and kind not in ARCHIVES
    if not named or named == ({kind, "tar"} if wrapped_tar else {kind}):
        return None
    # Brotli data has no mark of its own. gitleaks reports an error if it can't read it.
    if kind is None and name.lower().endswith(".br") and not is_text(start):
        return None
    # The policy has names such as jquery[a-zA-Z0-9.-]*.js, which don't allow a "_".
    return NAME.sub(r"-\1", name) + (".tar" if wrapped_tar else "") + (f".{kind}" if kind else "")


def stops_at(name, start):
    """Whether gitleaks gives up an archive at this file in it. It opens a link as an empty file."""
    if not start and endings(name) <= {"tar", "zst"}:
        return False
    return fitting_name(name, start) is not None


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
        self.copies = self.rows = 0
        for name in ("plain", "probe"):
            (work / name).mkdir(parents=True)
        self.files = {name: (work / name).open("w", encoding="utf-8", errors="surrogateescape")
                      for name in ("copied.jsonl", "copied.txt", "archives.jsonl", "known.txt")}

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

    def known(self, parts, commit=""):
        print(f"{commit[:7]}\t{'!'.join(parts)}", end="\0", file=self.files["known.txt"])

    def missing(self, code, parts, why, commit="", because=None):
        """BECAUSE is the file in it that is the reason. If the policy skips that, nothing is missing."""
        self.rows += 1
        path = os.fsencode("!".join(parts)).decode("utf-8", "replace")
        print(json.dumps({"code": code, "path": path, "why": why, **({"commit": commit[:7]} if commit else {})}),
              file=self.files["archives.jsonl"])
        for number, part in enumerate(because or parts):
            probe = self.work / "probe" / str(self.rows) / str(number) / posixpath.normpath("/" + part).lstrip("/")
            try:
                probe.parent.mkdir(parents=True, exist_ok=True)
                probe.write_text("x\n", encoding="utf-8")
            except (OSError, ValueError):
                pass  # A name that can't exist here. No policy skips it, so it counts.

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
                named, start = endings(base), b""
                if not named:
                    continue
                if opened and not password:
                    try:
                        with opened() as stream:
                            start = stream.read(START)
                    except (OSError, EOFError, RuntimeError, ValueError, NotImplementedError, zipfile.BadZipFile, zlib.error, lzma.LZMAError):
                        pass  # gitleaks can't read it either
                if stops_at(base, start):
                    # gitleaks goes on after a file that it can't decompress, but not after one that it can't unpack.
                    stops = bool(named & ARCHIVES)
                    stop = inside if stops else stop
                    self.missing("ARCHIVE_NOT_READ", inside, "Gitleaks takes this file for an archive by its name and cannot read it"
                                 + (f". It skips what comes after it in {parts[-1]}" if stops else ""), commit)
                    continue
                inner = content_type(start, named)
                if (inner in ARCHIVES or inner and "tar" in named) and len(inside) <= self.depth:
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
        better = fitting_name(name, start)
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
        if (kind in ARCHIVES or "tar" in named and (kind or not better)) and not (better and commit):
            self.archive(handle, kind, [path], commit)


def files(report):
    for folder, folders, names in os.walk(report.target):
        if folder == str(report.target) and ".git" in folders:
            folders.remove(".git")
        for name in names:
            path = os.path.join(folder, name)
            if endings(name) and not os.path.islink(path) and os.path.isfile(path) and os.path.getsize(path):
                try:
                    handle = open(path, "rb")  # noqa: SIM115 - closed below
                except OSError:
                    continue  # not_scanned.py names these
                with handle:
                    report.look(os.path.relpath(path, report.target), handle)


def history(report):
    """The archives in all commits, each once. A text file with such a name is no archive for gitleaks here."""
    if not report.depth:
        return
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
                if regular and endings(os.path.basename(path)) and item not in seen:
                    seen.add(item)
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
                        elif content_type(start, set()):
                            report.missing("ARCHIVE_NOT_READ", [path], "Git takes it for text, so gitleaks does not open it", commit)
            elif token.lstrip(b"\n").startswith(b":"):
                _, mode, _, new, _ = token.split()
                blob, regular = new.decode(), mode.startswith(b"100")  # and no link or submodule
            elif token.strip():
                commit = token.split()[-1].decode()
    if changes.returncode:
        sys.exit(f"git log failed with exit code {changes.returncode}")


def tokens(stream):
    rest = b""
    while block := stream.read(1 << 16):
        *whole, rest = (rest + block).split(b"\0")
        yield from whole
    if rest:
        yield rest


def main():
    mode, target, work, depth = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4])
    report = Report(target, work, depth)
    (history if mode == "history" else files)(report)
    for handle in report.files.values():
        handle.close()


if __name__ == "__main__":
    main()
