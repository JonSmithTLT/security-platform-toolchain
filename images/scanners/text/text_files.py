"""Which files of a project the text check reads, and with which reader.

Git says what it ignores. It gets a repository of SPT's own for that, with only the list of tracked files, the file info/exclude
and one yes or no of the project's. So no setting of a project, which can be anybody's, starts a program or points outside.
"""

import os
import re
import subprocess
from pathlib import Path
from typing import NamedTuple

import not_scanned

# The one list of what belongs to which reader. A reader is a module beside this file, see text_form.py. Files of a reader that
# is not there count as an unknown language.
READERS = {
    "text_c": (".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".ipp", ".tpp"),
    "text_python": (".py", ".pyi", ".pyw"),
    "text_web": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"),
    "text_html": (".html", ".htm"),
    "text_shell": (".sh", ".bash", ".ksh"),
}
BY_ENDING = {ending: reader for reader, endings in READERS.items() for ending in endings}
# A file without an ending goes by the program in its first line.
PROGRAMS = {"text_shell": r"(?:ba|da|k)?sh", "text_python": r"python[\d.]*", "text_web": r"node(?:js)?|deno|bun"}
GIT_SECONDS = 600  # A pipe with the name .gitignore would hold git for ever
FIRST_LINE = re.compile(rb"#!\s*(?:\S*/env\s+(?:-\S+\s+|\w+=\S*\s+)*)?(?:\S*/)?([\w.+-]+)")


class Files(NamedTuple):
    paths: list[str]  # from the top, sorted by their bytes
    git_ignored: int | None
    rows: list[dict]  # what could not be read, as in not_scanned.py


def ending(path):
    return os.path.splitext(path)[1].lower()


def reader_of(path, content):
    """The module that reads this file, or None. The content counts only if the name has no ending."""
    if ending(path):
        return BY_ENDING.get(ending(path))
    found = FIRST_LINE.match(content)
    program = found[1].decode("ascii", "replace") if found else ""
    return next((reader for reader, pattern in PROGRAMS.items() if re.fullmatch(pattern, program)), None)


def _git_folder(top):
    """The folder with Git's data, or None if it is not in the project, as for a worktree."""
    place = Path(top, ".git")
    try:
        if place.is_file():
            with place.open("rb") as file:
                place = Path(top, os.fsdecode(file.read(4096)).removeprefix("gitdir:").strip())
        found = Path(os.path.realpath(place))
        return found if found.is_dir() and found.is_relative_to(top) else None
    except (OSError, ValueError):
        return None


def _ask(own, work_tree, index, *words):
    env = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C", "HOME": str(own), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_OPTIONAL_LOCKS": "0", "GIT_DIR": str(own), "GIT_WORK_TREE": work_tree, "GIT_INDEX_FILE": str(index or own / "no-index")}
    try:
        done = subprocess.run(["git", "-c", "core.quotePath=false", *words], cwd=work_tree, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=GIT_SECONDS)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"Git did not say in {GIT_SECONDS} seconds what it ignores in {work_tree}. Is a .gitignore in it no file but a pipe?") from error
    return [os.fsdecode(name) for name in done.stdout.split(b"\0") if name]


def ignored(top, work):
    """What Git ignores, where a folder ends with /, and whether that is sure: if the tracked files are not known, some of it can be
    tracked. `work` is a folder for SPT's own repository."""
    theirs, own = _git_folder(top), Path(work)
    for folder in ("objects", "refs", "info"):
        (own / folder).mkdir(exist_ok=True)
    (own / "HEAD").write_text("ref: refs/heads/none\n")
    index, known, any_case, said = None, False, "false", b""
    (own / "info/exclude").write_bytes(b"")
    if theirs:
        index = theirs / "index" if (theirs / "index").is_file() and not (theirs / "index").is_symlink() else None
        known = bool(index) or not os.path.lexists(theirs / "index")
        if (theirs / "info/exclude").is_file() and os.access(theirs / "info/exclude", os.R_OK):
            (own / "info/exclude").write_bytes((theirs / "info/exclude").read_bytes())
        if (theirs / "config").is_file():  # With --file, git reads no other file that this one includes.
            told = subprocess.run(["git", "config", "--file", theirs / "config", "--type=bool", "core.ignoreCase"], cwd="/", stdin=subprocess.DEVNULL, capture_output=True, timeout=GIT_SECONDS)
            any_case = "true" if told.stdout.strip() == b"true" else "false"
    for place in dict.fromkeys((index, None)):
        for form in ("sha1", "sha256"):
            (own / "config").write_text(f"[core]\n\trepositoryFormatVersion = 1\n\tbare = false\n\tignoreCase = {any_case}\n[extensions]\n\tobjectFormat = {form}\n")
            try:
                names = _ask(own, top, place, "ls-files", "-z", "--sparse", "--others", "--ignored", "--exclude-standard", "--directory")
            except subprocess.CalledProcessError as error:
                said = error.stderr
                continue
            return set(names), known and place == index
    raise RuntimeError(f"Git cannot tell what it ignores: {said.decode('utf-8', 'replace').strip()[:200]}")


def find(top, work):
    """All files that are tracked or new. A link is not followed."""
    paths, rows, count, names = [], [], None, set()
    if os.path.lexists(os.path.join(top, ".git")):
        (names, sure), count = ignored(top, work), 0
        if names and not sure:
            rows.append(not_scanned.row("FILE_NOT_READ", ".git", "the list of tracked files, so those that .gitignore names too are missing"))
    waiting = [""]
    while waiting:
        folder = waiting.pop()
        try:
            entries = [entry for entry in os.scandir(os.path.join(top, folder)) if entry.name != ".git"]
        except OSError as error:
            rows.append(not_scanned.row("NOT_READABLE", folder, "a folder that this user cannot open") if isinstance(error, PermissionError)
                        else not_scanned.row("FILE_NOT_READ", folder, error.strerror or type(error).__name__))
            continue
        for entry in entries:
            path = os.path.join(folder, entry.name)
            if path in names or path + "/" in names:
                count += 1
            elif entry.is_dir(follow_symlinks=False):
                waiting.append(path)
            elif entry.is_file(follow_symlinks=False):
                paths.append(path)
    return Files(sorted(paths, key=os.fsencode), count, rows)
