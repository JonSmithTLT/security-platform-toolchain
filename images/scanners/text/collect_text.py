"""Collect every text of a project's source code: raw in text.txt, and with its place and use in text.json.

    python3 -I collect_text.py TARGET ARTIFACTS ROWS WORK

run-text.sh starts it, and makes the report of the job from what it prints: the numbers of texts, of those with a word of the
project's list, and of files.
It adds to ROWS what it could not read, as in not_scanned.py. WORK is a folder that run-text.sh removes, and its file `progress`
says how far this is. Each language has a reader of its own, see text_form.py, and text.json has the form spt.collected-text/1.
"""

import codecs
import collections
import importlib
import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import answer
import not_scanned
import project_lists
import spt_settings
import text_files
import text_form
import text_words

NAMES = ("text.txt", "text.json")
LOOKS_BINARY = 8000  # Git looks for a zero byte in as many
FIRST_LINE, LARGEST = 1000, 20_000_000  # bytes. A reader can need 25 times the size of a file in memory
codecs.register_error("windows-1252", lambda wrong: (wrong.object[wrong.start:wrong.end].decode("cp1252", "replace"), wrong.end))


class NotRead(Exception):
    """Why a file is a gap: its code in not_scanned.py, and the reason."""


def content(top, path, size=LARGEST + 1):
    """The bytes of a file, up to this size. Neither a link nor a pipe that came into its place is opened."""
    try:
        with open(os.path.join(top, path), "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                raise NotRead("FILE_NOT_READ", "it is no file any more")
            return file.read(size)
    except PermissionError as error:
        raise NotRead("NOT_READABLE", "a file that this user cannot read") from error
    except OSError as error:
        raise NotRead("FILE_NOT_READ", error.strerror or type(error).__name__) from error


def source(data):
    """A file as a reader wants it, and whether all of it was UTF-8."""
    if len(data) > LARGEST:
        raise NotRead("FILE_NOT_READ", f"it is larger than {LARGEST // 1_000_000} MB")
    if b"\0" in data[:LOOKS_BINARY] or data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        raise NotRead("FILE_NOT_READ", "it is UTF-16 or no text. Only UTF-8 and Windows-1252 are read")
    data, good = data.removeprefix(codecs.BOM_UTF8), True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        good, data = False, data.decode("utf-8", "windows-1252").encode("utf-8")
    data = data.replace(b"\r\n", b"\n")
    return data if b"\n" in data else data.replace(b"\r", b"\n"), good  # Only \r, as on old Macs


def reader(name):
    """The module that reads some languages, or None if the image has none for them yet."""
    return importlib.import_module(name) if name and importlib.util.find_spec(name) else None


def private(folder, name):
    """A new file that only this user can read, from its first byte. It gets its name when it is whole."""
    place = Path(folder, f".{name}.new")
    place.unlink(missing_ok=True)
    return open(os.open(place, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8", newline="")


class Progress:
    def __init__(self, place, total):
        self.place, self.total, self.next = place, total, 0.0

    def tell(self, done):
        if time.monotonic() >= self.next:
            self.place.write_text(f"reading file {done + 1:,} of {self.total:,}", encoding="utf-8")
            self.next = time.monotonic() + 0.5


class Collected:
    """The texts as they come: into text.txt, and as lines of text.json into a file without a name."""

    def __init__(self, txt, items, words):
        self.txt, self.items, self.words, self.line, self.count, self.marked = txt, items, words, 1, 0, 0
        self.left_out = dict.fromkeys(("comment", *text_form.COUNTED), 0)

    def add(self, path, found):
        text = found.text.encode("utf-8", "backslashreplace").decode("utf-8")  # Half a character is none for a strict reader.
        kind = found.kind if text.strip() else "empty"
        if kind in self.left_out:
            self.left_out[kind] += 1
            return
        last, words = self.line + text.count("\n"), self.words.marked(text, self.line)
        item = {"file": path, "line": found.line, "end_line": found.end_line, "language": found.language, "kind": kind,
                "used_in": found.used_in, "text": text, "txt_line": self.line, "txt_end_line": last, "words": words}
        self.txt.write(text + "\n\n")
        self.items.write((",\n" if self.count else "\n") + json.dumps(item, ensure_ascii=False))
        self.line, self.count, self.marked = last + 2, self.count + 1, self.marked + bool(words)


def read_all(top, found, collected, progress):
    """Read each file. Returns the numbers for text.json and what could not be read."""
    numbers, unknown, rows = dict.fromkeys(("read", "parse_errors", "not_utf8"), 0), collections.Counter(), []
    for done, path in enumerate(found.paths):
        progress.tell(done)
        try:
            read = reader(text_files.reader_of(path, b"" if text_files.ending(path) else content(top, path, FIRST_LINE)))
            if not read:
                unknown[not_scanned.text_of(text_files.ending(path))] += 1
                continue
            text, utf8 = source(content(top, path))
            try:
                reading = read.read(text, path)
            except Exception as error:  # One file must not take the others with it.
                raise NotRead("FILE_NOT_READ", f"its reader failed with {type(error).__name__}") from error
        except NotRead as error:
            rows.append(not_scanned.row(error.args[0], path, error.args[1]))
            continue
        for name, true in (("read", True), ("parse_errors", not reading.clean), ("not_utf8", not utf8)):
            numbers[name] += true
        for one in reading.texts:
            collected.add(not_scanned.text_of(path), one)
    return {**numbers, "unknown": dict(sorted(unknown.items())), "git_ignored": found.git_ignored}, rows


def whole(collected, files, gaps, file):
    """Write text.json around its items, which are too many to keep in memory for a large project."""
    data = {"count": collected.count, "left_out": collected.left_out, "files": files, "items": []}
    before, _, after = json.dumps(answer.found("spt.collected-text/1", data, gaps=gaps, anything=bool(collected.count)), ensure_ascii=False).rpartition("[]")
    file.write(before + "[")
    collected.items.seek(0)
    shutil.copyfileobj(collected.items, file)
    file.write("\n]" + after + "\n")


def settings(target):
    """What [text] of the project's spt.toml says. No other check of the image reads that file."""
    place = Path(target, spt_settings.FILE_NAME)
    if os.path.lexists(place) and (place.is_symlink() or not place.is_file()):
        raise spt_settings.SettingsError(f"{place} is a link or no file. Make it a file")
    return project_lists.text(spt_settings.load(place)[0], place)


def main(target, artifacts, rows, work):
    wanted = settings(target)
    found = text_files.find(target, work)
    not_scanned.add(rows, found.rows)
    # If this ends early, run-text.sh removes what is there.
    with private(artifacts, NAMES[0]) as txt, private(artifacts, NAMES[1]) as whole_file, \
            tempfile.TemporaryFile("w+", dir=artifacts, encoding="utf-8", newline="") as items:
        collected = Collected(txt, items, text_words.Words(wanted.words))
        files, more = read_all(target, found, collected, Progress(Path(work, "progress"), len(found.paths)))
        not_scanned.add(rows, more)
        whole(collected, files, not_scanned.report(rows, Path(artifacts, "results/text/not-scanned.jsonl")), whole_file)
    for name in NAMES:
        os.replace(Path(artifacts, f".{name}.new"), Path(artifacts, name))
    print(collected.count, collected.marked, files["read"])


if __name__ == "__main__":
    main(*sys.argv[1:])
