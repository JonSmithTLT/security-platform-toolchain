"""Trace where C code reads and changes a field, under which conditions and through which calls, without a build."""

import copy
import difflib
import gc
import hashlib
import math
import os
import re
import stat
import sys
import threading
import time
from collections import Counter, OrderedDict
from contextlib import closing
from pathlib import Path

from commands import server_state, source_git, source_index, source_read, source_search
from commands.source_git import SourceError, check
from commands.source_index import ELSEWHERE, spell_chain


ROOM = 100          # bytes of memory for each byte of C code: 50 to 80 to keep it, the rest to read it


def _most():
    """How much C code the projects in memory can have together: what the memory of this container or computer is enough for."""
    limits = [os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")]
    limit = source_read.allowed("memory.max", "memory/memory.limit_in_bytes")
    if limit.isdigit():
        limits.append(int(limit))
    return min(limits) // ROOM


MAX_BYTES = _most()
LISTED = source_git.Limits(1_000_000, 512 * 1024 * 1024, 1 << 40, source_git.MAX_BLOB)
MAX_NAMED = 8       # directories that an answer names when there is too much C
LOAD_SECONDS = 60
MAX_BUILD = 32 * 1024 * 1024
MAX_RESPONSE = 256 * 1024
MAX_NAME = 256
MAX_TEXT = 200
MAX_LIST = 20
MAX_NAMES = 50
MAX_INDEXES = 2     # projects that are read at the same time
MAX_PROJECTS = 8    # projects in memory, if they fit
WAITING = 30        # seconds without a call before a half-read project makes room for another
# Reading a large project takes minutes, so one that is in use stays for a while, also if another one needs its room.
STAYS = 120         # seconds after the last question
TURN = 600          # seconds after it was read, however many questions come
# Reading a large project takes longer than one call may. Each call goes on where the last one stopped.
SECONDS = 12
RECHECK = 60
WAITS = "Waiting until another project makes room"
RECURSION = 6_000
TYPES = ("struct ", "union ")
ROUTES = 3
KINDS = ("changes", "reads", "all")
COUNTED = ("This lists only code that changes the counter. A case that leaves earlier is not counted and not listed. To look for one, "
           "read may_exit here, then ask with function for the functions in paths and the calls around them, and say which you did not read.")
LITERALS = re.compile(r'''"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|/\*.*?\*/|//[^\n]*''', re.DOTALL)
SUFFIXES = tuple(suffix.encode() for suffix in
                 (*source_index.C_FILES, *source_index.TEXTUAL, *source_index.OTHER_C))
DATABASES = ("compile_commands.json", "build/compile_commands.json")
MESSAGES = {
    "INVALID_ARGUMENTS": "Give exactly one of name, function or at. Check the repository ID, full commit ID, kinds, "
                         "path, program and limit.",
    "INVALID_CURSOR": source_search.MESSAGES["INVALID_CURSOR"],
    "BUILD_CHANGED": "compile_commands.json is not the one of the previous page. Start again without the cursor.",
    "REPOSITORY_UNAVAILABLE": source_search.MESSAGES["REPOSITORY_UNAVAILABLE"],
    "SUBMODULE_UNAVAILABLE": source_search.MESSAGES["SUBMODULE_UNAVAILABLE"],
    "COMMIT_UNAVAILABLE": source_search.MESSAGES["COMMIT_UNAVAILABLE"],
    "PATH_NOT_FOUND": source_search.MESSAGES["PATH_NOT_FOUND"],
    "SOURCE_READ_FAILED": source_search.MESSAGES["SOURCE_READ_FAILED"],
    "PROGRAM_NOT_FOUND": "No main() was read in the file that program names. Give its path as the repository has it. Without program, programs in paths lists files to choose from.",
    "TRACE_LIMIT": "The project has more C code than one trace can read, or than fits in memory. Set path to the directory that matters.",
    "TRACE_STOPPED": "A process that read the project was stopped before it was done, most likely because the memory ran out. "
                     "That can happen when several commits or projects are read at the same time. Wait a minute and send the same call again.",
    "TRACE_NOT_READY": "The project is not read yet. Send the same call again to go on.",
}


# ---------------------------------------------------------------- reading a project once


class TooLarge(SourceError):
    """There is more C code than fits in memory. Its text says which directories do fit."""

    def __init__(self, size, listed, scope):
        super().__init__("TRACE_LIMIT")
        sizes = Counter()
        for _, name, _, count in listed:
            parts = name.split("/")
            sizes.update({"/".join(parts[:depth]): count for depth in range(1, len(parts))})
        # The largest directories that fit, but none inside another one of them.
        fit = {name: count for name, count in sizes.items() if count <= MAX_BYTES and name != scope and (
            sizes.get(name.rpartition("/")[0], size) > MAX_BYTES)}
        found = sorted(fit, key=lambda name: (-fit[name], name))[:MAX_NAMED]
        self.detail = (f"There are {size / 2 ** 20:,.0f} MiB of C code here, and one trace reads at most {MAX_BYTES >> 20} MiB. "
                       "Set path to the directory that matters" + (", such as " if found else ".")
                       + ", ".join(f"{name} ({max(1, round(fit[name] / 2 ** 20))} MiB)" for name in found) + "." * bool(found)
                       + " Uses outside of it are then not seen.")


class NotReady(SourceError):
    """The project is not read yet, and its text says why that takes longer than reading it."""

    def __init__(self, detail):
        super().__init__("TRACE_NOT_READY")
        self.detail = detail


class Project:
    """The index of one commit, read in parts."""

    def __init__(self, repo, commit, path, database, repository=None):
        self.repo, self.commit, self.path, self.database = repo, commit, path, database
        self.label = (repository or "another project") + (f" ({path})" if path is not None else "")
        self.lock = threading.Lock()
        self.index = self.names = None
        self.coverage, self.modules, self.notes = {}, {}, []
        self.expires, self.problem = None, None
        # Whether all C code of the project was read, and not only one directory or without some file or submodule.
        self.whole = True
        self.size = 0           # bytes of C
        self.waits = 0          # the same, while there is no room for them
        self.began = 0          # when it began to wait, or to be read
        self.home = None        # the repository and the path
        self.since = 0          # when it was read
        self.broken = self.dropped = False
        self.used = time.monotonic()
        self.kept = 0           # until then it keeps its place, because nobody has had an answer from it yet

    def load(self):
        """Read the files. This part cannot be continued, so it has its own limit, whatever is left of the call."""
        if self.waits:
            _make_room(self, self.waits)
        deadline = time.monotonic() + LOAD_SECONDS
        skipped = dict(symlink=0, gitlink=0, path_encoding=0)
        coverage = dict(entries=0, bytes=0, skipped=skipped, links=[])
        texts, binary, large = {}, [], []
        scope = self.path.encode() if self.path is not None else None

        def wanted(name):
            return name.endswith(SUFFIXES)

        server_state.step("Listing the files in Git")
        listed = source_git.listing(self.repo, self.commit, scope, coverage, deadline, wanted, large, LISTED)
        size = sum(size for _, _, _, size in listed)
        if size > MAX_BYTES:
            raise TooLarge(size, listed, self.path)
        if size != self.size:       # it is the same if this one had to wait
            _make_room(self, size)
        with closing(source_git.read(listed, deadline)) as files:
            for number, (source, name, blob, raw) in enumerate(files, 1):
                server_state.step("Reading the files from Git", number, len(listed))
                if b"\0" in raw:
                    binary.append(name)
                    continue
                # Old comments are often in another encoding. That must not hide the code around them.
                texts[name] = raw.decode("utf-8", "replace")
                if source.path:
                    self.modules[name] = {"path": source.path, "commit": source.commit}
        build = self._build(texts)
        self.coverage = {"files": 0, "lines": 0, "build": "used" if build else "not used"}
        if self.problem:
            self.coverage["build_problem"] = self.problem
        for name, text in texts.items():
            if not name.endswith(source_index.OTHER_C):
                self.coverage["files"] += 1
                self.coverage["lines"] += text.count("\n") + (text[-1:] not in ("", "\n"))
        if self.path is not None:
            self.coverage["path"] = self.path
        modules = coverage.get("submodules", [])
        if modules:
            self.coverage["submodules"] = modules
            if not all(module["searched"] for module in modules):
                self.expires = time.monotonic() + RECHECK
        for name in binary:
            self.notes.append({"why": "not text", "at": [name]})
        for name in large:
            self.notes.append({"why": f"over {source_git.MAX_BLOB >> 20} MiB, so it was not read", "at": [name]})
        if links := source_git.lost(coverage["links"], listed, large, modules, self.path, deadline, wanted):
            self.notes.append({"why": f"{links} symbolic links lead to files that were not read, or could not be followed"})
        if names := skipped["path_encoding"]:
            self.notes.append({"why": f"{names} files whose name is not UTF-8 were not read"})
        missing = sum(not module["searched"] for module in modules)
        if skipped["gitlink"] > missing:
            self.notes.append({"why": f"{skipped['gitlink'] - missing} submodules whose name is not UTF-8 were not read"})
        self.whole = self.path is None and not (skipped["gitlink"] or skipped["path_encoding"] or links or large or binary)
        self.index = source_index.Index(texts, build, wait=False)

    def stale(self, deadline):
        """Whether a submodule that was missing is there now. Looking takes much less than reading the project again."""
        if self.expires is None or time.monotonic() < self.expires:
            return False
        now = dict(entries=0, bytes=0, skipped=dict(symlink=0, gitlink=0, path_encoding=0))
        source_git.listing(self.repo, self.commit, self.path and self.path.encode(), now, deadline, lambda name: False, [], LISTED)
        if now.get("submodules", []) != self.coverage["submodules"]:
            return True
        self.expires = time.monotonic() + RECHECK
        return False

    def when(self, path, line):
        """The #if condition of one line."""
        source = self.index.sources.get(path)
        return source.when_line(line) if source else ()

    def close(self):
        """End the processes that still read it, and let its memory go. If a call goes on with it now, that does it at its end."""
        self.dropped = True
        if self.index is not None and self.lock.acquire(blocking=False):
            try:
                self.index.stop()
                # The half-done work and the index hold each other. Nothing would free them while the next project is read,
                # because the collector is off then.
                self.index.work = None
            finally:
                self.lock.release()

    def until(self, new):
        """How long it keeps its place although `new` needs it, if nobody asks about it any more."""
        if self.broken:
            return 0
        if self.names is None:
            return self.used + WAITING
        # Another commit of the same code is mostly the next one, and nobody asks about this one again.
        stays = WAITING if self.home == new.home else STAYS
        return min(self.since + TURN, max(self.kept, self.used + stays))

    def _build(self, texts):
        """Read the compile database if there is one. A bad one costs detail, never the answer."""
        if self.database is None:
            return None
        try:
            build = source_index.Build(self.database.decode("utf-8"), list(texts))
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            self.problem = "compile_commands.json could not be read"
            return None
        if not build.units:
            self.problem = "compile_commands.json names no C file that was read"
            return None
        return build

    def ready(self, deadline):
        """Go on reading until the index is complete or the time is up."""
        began = time.monotonic()
        check(self.lock.acquire(timeout=max(0, deadline - time.monotonic())), "TRACE_NOT_READY")
        try:
            # Someone else's call may have failed while this one waited. A half-read index answers nothing.
            check(not self.broken)
            check(self.names is not None or not self.dropped, "TRACE_NOT_READY")
            if self.index is None:
                self.load()
            if self.names is None:
                # Reading makes millions of small objects and no cycles worth collecting on the way.
                collecting = gc.isenabled()
                gc.disable()
                try:
                    for _ in self.index.work:
                        check(time.monotonic() < deadline, "TRACE_NOT_READY")
                except source_read.Ended as exc:
                    check(False, "TRACE_STOPPED" if exc.killed else "SOURCE_READ_FAILED")
                finally:
                    if collecting:
                        gc.enable()
                self.names = Names(self.index)
                self.since = time.monotonic()
        except BaseException as exc:
            self.broken = str(exc) != "TRACE_NOT_READY"
            raise
        finally:
            self.used = time.monotonic()        # one step can take longer than WAITING
            if self.used - began > WAITING / 2:
                with _guard:            # Meanwhile nobody could go on with the others.
                    for other in _projects.values():
                        if other is not self and other.names is None:
                            other.used = min(self.used, other.used + self.used - began)
            self.lock.release()
            if self.dropped:
                self.close()


_projects, _guard = OrderedDict(), threading.Lock()
_gone = OrderedDict()       # what made room for another one -> what to say about that while it is read again


def _project(repo, commit, path, database, deadline, repository=None):
    root = str(source_git.open_store(repo, deadline).objects)
    key = root, commit, path, database and hashlib.sha256(database).hexdigest()
    with _guard:
        known = _projects.get(key)
    stale = known is not None and known.names is not None and known.stale(deadline)
    with _guard:
        known = None if stale and _projects.get(key) is known else _projects.get(key)
        if known is None:
            known = _projects[key] = Project(repo, commit, path, database, repository)
            known.home = root, path
        now = time.monotonic()
        if now - known.used > STAYS:
            known.began = now           # It was given up, and waits anew.
        known.used, known.kept = now, 0
        _projects.move_to_end(key)
        # Only questions that wait. The others count in _make_room.
        idle = [one for one, other in _projects.items() if not other.size and other is not known]
        for one in idle[:max(0, len(idle) - MAX_PROJECTS)]:
            _projects.pop(one).close()
    try:
        known.ready(deadline)
    except SourceError as exc:
        if str(exc) != "TRACE_NOT_READY":
            _forget(key, known)
        elif not isinstance(exc, NotReady) and (why := _gone.get(key)):
            raise NotReady(why) from None
        raise
    except BaseException:
        _forget(key, known)
        raise
    _gone.pop(key, None)
    server_state.step("Following the code")
    return known


def keep_last(seconds):
    """Keep the project that was used last for a while. It was read while nobody waited, and somebody will ask again."""
    with _guard:
        if _projects:
            _projects[next(reversed(_projects))].kept = time.monotonic() + seconds


def _both(size):
    """What to do about projects that do not fit in memory together."""
    needed, has = (-(-count * ROOM // 2 ** 30) for count in (size, MAX_BYTES))
    return (f"To keep them together, this server needs about {max(needed, has + 1)} GiB of memory and has {has}. "
            "The person who set it up can give it more with --source-memory-mb.")


def _make_room(new, size):
    """Drop the projects that were not used for the longest time, until this one fits in memory with the others.

    One that is being read or in use is not dropped. This one has to wait then, and drops nothing.
    """
    with _guard:
        now = time.monotonic()
        others = {key: other for key, other in _projects.items() if other is not new and other.size}
        idle = [key for key, other in others.items() if other.until(new) <= now]
        reading = [key for key, other in others.items() if other.names is None]
        # A half-read project has processes, so it goes if two others are read, however small it is.
        drop = [key for key in reading if key in idle][:max(0, len(reading) + 1 - MAX_INDEXES)]
        room = MAX_BYTES - size - sum(other.size for key, other in others.items() if key not in drop)
        for key in idle:
            if room < 0 and key not in drop:
                drop.append(key)
                room += others[key].size
        held = [other for key, other in others.items() if key not in drop]
        why = None
        if room < 0:
            why = _wait(new, size, held, -room, now)
        elif sum(other.names is None for other in held) >= MAX_INDEXES:
            why = "It waits until other projects are read."
        elif first := _first(new, size, others.values(), now):
            why = f"It waits until {first.label} is read, which has waited for a long time. {_both(size + first.waits)}"
        if why:
            new.began = new.began if new.waits else now
            new.size, new.waits = 0, size
            server_state.step(WAITS)
            raise NotReady(why)
        if len(held) >= MAX_PROJECTS:
            ready = [key for key, other in others.items() if key not in drop and other.names is not None]
            drop.append(next((key for key in ready if key in idle), min(ready, key=lambda key: others[key].size)))
        for key in drop:
            other = _projects.pop(key)
            if other.names is not None and other.home != new.home:
                _gone[key] = f"It was read before, but had to make room for {new.label}."
                if size + other.size > MAX_BYTES:
                    _gone[key] += " " + _both(size + other.size)
                while len(_gone) > MAX_PROJECTS:
                    _gone.popitem(last=False)
            other.close()
        new.size, new.waits, new.began = size, 0, now


def _first(new, size, others, now):
    """The project that has waited longest, if that is more than a turn and `new` would make it wait even longer.

    Without this, several small projects whose turns overlap could keep a large one out for ever.
    """
    waiting = [one for one in _projects.values() if one.waits and now - one.used < STAYS and now - one.began > TURN]
    first = min(waiting, key=lambda one: (one.began, one is not new), default=new)
    # What was there before that has its last turn now.
    later = sum(other.size for other in others if other.began > first.began + TURN)
    return first if first is not new and first.waits + later + size > MAX_BYTES else None


def _wait(new, size, held, missing, now):
    """Say what a project waits for, how long that takes and what to do about it."""
    def last(end):
        """When so many have gone that there is room, and which one is the last of them."""
        room = 0
        for other in sorted(held, key=end):
            room += other.size
            if room >= missing:
                return max(1, math.ceil((end(other) - now) / 60)), other

    latest, busy = last(lambda other: other.since + TURN if other.names is not None else now + 2 * TURN)
    said = f"It waits for room in memory: {busy.label}" + (", at another commit or with another build," if busy.home == new.home else "")
    if busy.names is None:
        said += " is being read."
    else:
        sooner, _ = last(lambda other: other.until(new))
        said += f" is in use. It makes room in about {latest} min" + (
            f", or in {sooner} min if nobody asks about it until then." if sooner < latest else ".")
    return f"{said} {_both(size + sum(other.size for other in held))}"


def _forget(key, known):
    with _guard:
        if _projects.get(key) is known:
            del _projects[key]
    known.close()


def _database(repo, chosen):
    """Return the compile database's bytes, or None. Only the checkout can hold one, never the commit."""
    root = Path(repo).resolve()
    for name in [chosen] if chosen is not None else DATABASES:
        try:
            path = (root / name).resolve(strict=True)
            if chosen is None and not path.is_relative_to(root):
                continue
            with open(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as file:
                info = os.fstat(file.fileno())
                if stat.S_ISREG(info.st_mode) and info.st_size <= MAX_BUILD:
                    return file.read(MAX_BUILD + 1)
        except (OSError, RuntimeError, ValueError):
            pass
        check(chosen is None, "INVALID_ARGUMENTS")
    return None


# ---------------------------------------------------------------- names


def bare(name):
    """A field path as people compare it: no array marks and no file name after a static variable."""
    return re.sub(r"@.*?\.(?:c|h|def|inc|tbl|x)(?=[.\[]|$)", "", name).replace("[*]", "")


def tidy(name):
    name = re.sub(r"\s*(->|\.)\s*", ".", name.strip()).lstrip("&*( ").replace(")", "")
    return re.sub(r"\s*\[[^\]]*\]", "", name)


class Names:
    """Find the fields a person or a dump means by a name."""

    def __init__(self, index):
        self.index = index
        self.paths = {}
        for path in [*index.fields, *index.rows]:
            self.paths.setdefault(bare(path), {})[path] = None
        self.printed = {}
        for key, fields in index.keys.items():
            self.printed.setdefault(key.lower(), []).extend((field, key, at) for field, at in fields.items())
        self.labels = {}
        for key, fields in index.keys.items():
            for field, at in fields.items():
                self.labels.setdefault(field, {}).setdefault(key, at)

    def find(self, name):
        """Return the field paths a name fits best. A name from an earlier answer means only itself."""
        if name.startswith(TYPES):
            return self._of_type(tidy(name))
        if name in self.index.fields or name in self.index.rows:
            # An array and its elements have one name: g.a stands for g.a[*] as well.
            same = [name]
            while same[-1] + "[*]" in self.index.fields or same[-1] + "[*]" in self.index.rows:
                same.append(same[-1] + "[*]")
            return same
        if "@" in name:
            exact = [path for paths in self.paths.values() for path in paths
                     if path.replace("[*]", "") == tidy(name)]
            if exact:
                return exact
        name = bare(tidy(name))
        lower = name.lower()
        for test in (lambda path: path == name, lambda path: path.lower() == lower,
                     lambda path: path.endswith("." + name), lambda path: path.lower().endswith("." + lower)):
            found = [full for path, paths in self.paths.items() if test(path) for full in paths]
            if found:
                return self._settle(found)
        found = self._of_type("struct " + name) if "." in name else []
        return found or self._from_dump(lower)

    def fields(self, name, found):
        """The struct fields that have the same name as the variables that were found for it."""
        if "@" in name:
            return []           # whoever names the file means the variable
        name = bare(tidy(name))
        if "." in name or any("." in bare(path) for path in found) or found[0].startswith(TYPES):
            return []
        return self._settle([full for path, paths in self.paths.items() if path.endswith("." + name) for full in paths])

    def apart(self, name, found):
        """The same field of other objects, for a name that is only the end of what was found."""
        end = "." + bare(tidy(name))
        if name.startswith(TYPES):
            return []
        for spell in (str, str.lower):      # capitals matter if they fit
            if all(spell(bare(path)).endswith(spell(end)) for path in found):
                return [path for path in self.index.rows if path not in found and spell(bare(path)).endswith(spell(end))]
        return []

    def _settle(self, found):
        """Leave out a type's field that is only another name for the field of a known object."""
        named = [path for path in found if not path.startswith(TYPES)]
        if len(named) != 1:
            return found
        same = {bare(path) for path, _ in self.index.aliases(named[0])}
        return named + [path for path in found if path not in named and bare(path) not in same]

    def _of_type(self, name):
        """Every object of a struct type that has this field, and uses with no known object."""
        match = re.fullmatch(r"(?:struct|union) ([^.@]+)(?:@(.+?\.(?:c|h|def|inc|tbl|x)))?(?:\.(.+))?", name)
        # An earlier answer can name a part that the type does not have, such as a header in a buffer.
        exact = [full for full in self.paths.get(bare(name), ()) if full.replace("[*]", "") == name]
        if not match:
            return exact
        type_, file, field = match.groups()
        structs = list(self.index.structs.get(type_, ()))
        structs += [struct for known in self.index.typedefs.get(type_, ())
                    if (struct := self.index.whole(known["type"], known["path"]))]
        kinds = {}
        for struct in {id(struct): struct for struct in structs}.values():
            if struct["fields"] and file in (None, struct["path"]) and (not field or self._has(struct, field)):
                kinds.setdefault(self.index.tag(struct), []).append(struct)
        if len(kinds) > 1:
            return [f"{tag}.{field}" if field else tag for tag in kinds]        # unrelated types of one name
        found = {} if kinds else dict.fromkeys(exact)
        for tag, same in kinds.items():
            for struct in same:
                self.index.some(struct, True)
                homes = [f"{item.shown}{path}" for item, path in self.index.homes.get(id(struct), ())]
                for path in [*homes, *self.index.inside(struct), tag]:
                    full = f"{path}.{field}" if field else path
                    found.update(dict.fromkeys(known for known in self.paths.get(bare(full), ())
                                               if known.replace("[*]", "") == full.replace("[*]", "")))
                    if full not in found and (self.index.below(path) if not field else path != tag and self._above(full)):
                        found[full] = None
                if field and (self._above(f"{tag}.{field}") or not found):
                    found[f"{tag}.{field}"] = None
            found = found or {f"{tag}.{field}" if field else tag: None}
        return list(found)

    def _above(self, path):
        """Whether code uses an object around this field as a whole."""
        while path := path.rpartition(".")[0]:
            if path in self.index.rows or path + "[*]" in self.index.rows:
                return True
        return False

    def _has(self, struct, field):
        for name in field.split("."):
            found = struct and name[:1] != "#" and self.index.member(struct, name)
            if not found:
                return False
            struct = self.index._element(found[0], found[1])
        return True

    def _from_dump(self, name):
        """A printed key, such as TCP.drop: the last part is the key and the rest narrows it."""
        if name in self.printed:
            return list(dict.fromkeys(field for field, _, _ in self.printed[name]))
        *groups, key = name.split(".")
        found = list(dict.fromkeys(field for field, _, _ in self.printed.get(key, ())))
        narrow = [field for field in found if all(group in bare(field).lower() for group in groups)]
        if groups and not narrow:
            # The dump may print a table that the source does not spell out. Its group is often part of a name.
            narrow = [full for path, paths in self.paths.items() if path.lower().endswith("." + key)
                      and all(group in path.lower() for group in groups) for full in paths]
        return narrow or found

    def similar(self, name):
        last = bare(tidy(name)).lower().split(".")[-1]
        leaves = {}
        for path in self.paths:
            leaves.setdefault(path.lower().split(".")[-1], []).append(path)
        close = difflib.get_close_matches(last, leaves, n=5, cutoff=0.6) if len(leaves) < 50_000 else []
        close += [leaf for leaf in leaves if last and last in leaf and leaf not in close][:5]
        return [path for leaf in close for path in leaves[leaf][:3]][:10]


# ---------------------------------------------------------------- answers


def cut(out, key, items, most=MAX_LIST):
    """Put a list in an answer. If some do not fit, say how many there are."""
    items = list(items)
    if items:
        out[key] = items[:most]
        if len(items) > most:
            out[key + "_total"] = len(items)


def shorten(node):
    """Keep only how many possible exits each place has, for an answer that is too large with all of them."""
    for part in node.values() if type(node) is dict else node if type(node) is list else ():
        shorten(part)
    if type(node) is dict and "may_exit" in node:
        node.setdefault("may_exit_total", len(node.pop("may_exit")))


def clip(text, size=MAX_TEXT):
    text = " ".join(str(text).split())
    return text if len(text) <= size else text[:size - 1] + "\N{HORIZONTAL ELLIPSIS}"


def leaf(path):
    """The last name in a field path."""
    return bare(path).split(".")[-1].split(" ")[-1]


def place(path, line):
    return f"{path}:{line}"


def doubtful(row):
    return row.kind == "other" or not row.sure


class Answer:
    def __init__(self, project):
        self.project, self.index, self.names = project, project.index, project.names
        self.lines = {}

    def code(self, path, line):
        if path not in self.lines:
            self.lines[path] = self.index.texts[path].split("\n")
        lines = self.lines[path]
        return clip(lines[line - 1]) if 0 < line <= len(lines) else ""

    # -- one use of a field

    def guards(self, function, guards, when, others=(), full=False):
        """The nearest conditions first. All of them must hold, as far as the text shows.

        A condition that only some builds have says so in `if`. One that a jump can go around has `bypassed`.
        `others` are the same place, read with other #if branches on.
        """
        found = {}
        for owner, held in [(function, guards), *((other, access.guards) for access, other in others)]:
            way = owner.jumps(held)
            for number in reversed(held):
                kind, text, line, reads, needs, _ = owner.guards[number]
                if kind in ("join", "scope", "may-exit") or (kind, text, line) in found:
                    continue
                sure = kind == "label" or owner.passes(number, way)
                if kind == "early-exit" and not sure:
                    continue
                entry = {"kind": kind, "text": clip(text), "line": line}
                cut(entry, "if", dict.fromkeys(clip(part[2]) for part in needs if part not in when), 8)
                if not sure:
                    entry["bypassed"] = True
                if full:
                    cut(entry, "reads", self.origins(owner, reads))
                found[kind, text, line] = entry
        return sorted(found.values(), key=lambda entry: -entry["line"]) if others else list(found.values())

    def conditions(self, out, function, guards, when, most, others=()):
        cut(out, "when", self.guards(function, guards, when, others), most)

    def exits(self, out, function, guards, when, others=(), full=False):
        """Earlier code that can leave from inside an `if`, loop or switch, so that this place is not reached."""
        found = {}
        for owner, held in [(function, guards), *((other, access.guards) for access, other in others)]:
            for text, line, number, exit in self.leaving(owner, held):
                known = found.setdefault((text, line), {})
                inner = [owner.guards[guard] for guard in exit.guards if guard >= number]
                texts = tuple(clip(entry[1]) for entry in inner if entry[1] != text)
                known.setdefault((exit.line, texts), dict.fromkeys(clip(part[2]) for part in exit.when if part not in when))
        entries = []
        for (text, line), known in sorted(found.items(), key=lambda item: -item[0][1]):
            exits = []
            for (at, texts), needs in sorted(known.items(), key=lambda item: item[0]):
                exits.append({"line": at})
                cut(exits[-1], "when", texts, 8)
                cut(exits[-1], "if", needs, 8)
            entry = {"text": clip(text), "line": line}
            cut(entry, "exits", exits, MAX_LIST if full else 3)
            entries.append(entry)
        cut(out, "may_exit", entries, MAX_LIST if full else 2)

    def leaving(self, function, guards):
        """Every such exit, with the statement it is in and the first guard of that statement."""
        # The guard of a label comes right after its join.
        here, (start, last) = function.joined(guards) + 1, function.way(guards)
        way, inside = function.jumps(guards), set(guards)
        for number in reversed(guards):
            kind = function.guards[number][0]
            if kind == "early-exit" and function.passes(number, way):
                continue
            while number is not None and function.guards[number][5]:
                _, text, line, _, _, (text, first, end, base, before) = function.guards[number]
                for place, exit in enumerate(function.exits[first:end], first):
                    # A goto to a label between that statement and this place comes back here.
                    if ((place <= last or place >= start) and function.leaves(exit, base, number)
                            and not (exit.kind == "goto" and function.lands(exit.label, number, here, inside))):
                        yield text, line, base, exit
                number = before

    def arrivals(self, function, guards, skip=None):
        """Where the gotos to the label above this code are, and what each one changed just before."""
        label = next((function.guards[n] for n in reversed(guards) if function.guards[n][0] == "label"), None)
        known = label and function.labels.get(label[1])
        gotos, seen = [], set()
        while known and id(known) not in seen:
            seen.add(id(known))
            for line, held, run in known["gotos"]:
                entry = {"line": line}
                self.conditions(entry, function, held, self.project.when(function.path, line), 1)
                cut(entry, "also_changes", self.together(function, run, skip), 8)
                gotos.append(entry)
            # The code under a label above goes on into this one.
            known = function.labels.get(known.get("above")) if known["falls"] else None
        return sorted(gotos, key=lambda entry: entry["line"])

    def together(self, function, run, skip=None):
        rows = self.index.runs.get((id(function), run), ())
        return dict.fromkeys(row.field for row in rows if row.access is not skip)

    def site(self, rows, asked=(), full=False):
        """Describe one place. `rows` are the fields it can mean, all from the same expression."""
        row, access, function = rows[0], rows[0].access, rows[0].function
        out = {"at": place(row.path, row.line), "code": self.code(row.path, row.line)}
        if function.name:
            out["function"] = function.name
        effect = self.index.effect(row)
        out["kind"] = {"clears": "clear", "overwrites": "overwrite", "reads": "read"}.get(effect, row.kind)
        if access.op:
            out["op"] = access.op
        if access.step is not None:
            out["step"] = access.step
        if access.value is not None and row.kind in ("write", "rmw") and access.op not in ("++", "--"):
            out["value"] = clip(access.value)
        if row.kind == "escape":
            out["passed_to"] = access.callee
            if effect == "may change":
                out["effect"] = "may change it"
            elif effect == "followed":
                out["effect"] = "see the uses inside that function"
        # If it certainly is one of them, the others only say what else it can be.
        fields = list(dict.fromkeys(row.field for row in rows if row.sure or not rows[0].sure))
        if len(asked) != 1 or fields != list(asked):
            cut(out, "fields", fields, MAX_LIST if full else 5)
        if row.index is not None:
            out["index"] = clip(row.index)
        if row.method != "direct":
            out["through"] = {"type": "a pointer, by its type", "alias": "a local pointer", "macro": "a macro",
                              "global-alias": "a global pointer", "join": "a pointer that callers pass"}[row.method]
        if access.macro:
            out["macro"] = access.macro
        if row.kind == "other":
            out["sure"] = False
            out["why"] = "this statement was not understood, so it may read or change it"
        elif doubtful(row):
            out["sure"] = False
            out["why"] = row.why or "the target of the pointer is not known"
        self.conditions(out, function, access.guards, access.when, MAX_NAMES if full else 8, row.others)
        self.exits(out, function, access.guards, access.when, row.others)
        cut(out, "from_goto", self.arrivals(function, access.guards, access), MAX_NAMES if full else 5)
        cut(out, "also_changes", self.together(function, access.run, access), MAX_LIST if full else 8)
        cut(out, "if", dict.fromkeys(clip(text) for _, _, text in access.when), 8)
        if row.built is not None:
            out["built"] = row.built
        module = self.project.modules.get(row.path)
        if module:
            out["submodule"] = module["path"]
        return out

    # -- a field

    def field(self, name, kinds):
        found = self.names.find(name)
        if not found:
            return self.nothing(name)
        families = {bare(path) for path in found}
        typed = tidy(name).startswith(TYPES) and not all("@" in path.partition(".")[0] and path.startswith(TYPES)
                                                         and not path.startswith(("struct @", "union @")) for path in found)
        if len(found) > 1 and not typed and not (len(families) == 1 and not any("@" in path for path in found)):
            options = []
            listed = {(row.path, row.line) for group in self.uses(found)[0] for row in group}
            apart = dict.fromkeys(self.apart(name, found, listed, lambda row: True).values())
            for path in dict.fromkeys([*found, *self.names.fields(name, found), *apart]):
                _, counts = self.uses(self.names.find(path) if path.startswith(TYPES) else [path])
                options.append({"name": path, "changes": counts["changes"], "reads": counts["reads"]})
            options.sort(key=lambda option: (-option["changes"], -option["reads"], option["name"]))
            out = {"note": "Several fields fit this name. Ask again with one of these names."}
            cut(out, "candidates", options, MAX_NAMES)
            return "ambiguous", out, []
        out = {"fields": []}
        for path in found[:MAX_LIST]:
            entry = {"name": path}
            known = self.index.fields.get(path) or self.index.typed.get(path)
            if known:
                entry.update(type=known[0], declared=place(*known[1:]))
            item = self.index.globals.get(path.replace("[*]", ""))
            if path not in self.index.fields:
                entry["note"] = "Uses of objects with no name of their own: on the heap or the stack, or behind a pointer."
            elif item and item.also:
                entry["note"] = clip("Also defined at " + ", ".join(place(*at) for at in item.also[:3]) +
                                     ". Uses of all of them are listed.")
            cut(entry, "printed_as", ({"key": key, "at": place(*at)} for key, at in
                                      self.names.labels.get(path, {}).items()), 5)
            inside = [other for other in self.index.fields if other.startswith((path + ".", path + "[*]."))]
            cut(entry, "members", inside, MAX_LIST)
            out["fields"].append(entry)
        if len(found) > MAX_LIST:
            out["fields_total"] = len(found)
        rows, counts = self.uses(found)
        out["counts"] = counts
        leaves = dict.fromkeys(leaf(path) for path in found if "." in bare(path))
        first = [at for name in leaves for at in self.index.unexplained(name)[1]]
        if len(families) == 1 and not typed:
            # The first value of the object itself.
            head = self.index.globals.get(self.index._head(found[0])[0].replace("[*]", ""))
            first += head.given if head else ()
        elif typed:
            for path in found:
                item = self.index.globals.get(self.index._head(path)[0].replace("[*]", ""))
                first += item.given if item else ()
        cut(out, "initializers", (place(*at) for at in dict.fromkeys(first)))
        chosen = [group for group in rows if kinds == "all" or self.changing(group[0]) is (kinds == "changes")]
        out["gaps"] = self.gaps(found if chosen else [*found, *self.inside(found)])
        same = self.names.fields(name, found)
        if same:
            gap = {"why": "this is only the variable. These fields have the same name, and each needs a question of its own"}
            cut(gap, "at", same)
            out["gaps"].insert(0, gap)
        others = self.apart(name, found, {(row.path, row.line) for group in rows for row in group},
                            lambda row: kinds == "all" or self.changing(row) is (kinds == "changes"))
        if others:
            gap = {"why": "these lines are about the same field of other objects, such as one on the stack. To get them, ask for "
                          + " or ".join(list(dict.fromkeys(others.values()))[:3])}
            cut(gap, "at", others)
            out["gaps"].append(gap)
        taken = {place(row.path, row.line): None for path in found for row in self.index.rows.get(path, ())
                 if self.escapes(row)}
        taken.update((place(row.path, row.line), None) for path in found for alias, _ in self.index.aliases(path)
                     if "." in alias for row in self.index.rows.get(alias, ()) if row.open and self.escapes(row))
        for path in found:
            # The address of a whole object matters if it goes where its type is lost.
            above = path
            while above := above[:-3] if above.endswith("[*]") else above.rpartition(".")[0]:
                taken.update((place(row.path, row.line), None) for row in self.index.rows.get(above, ())
                             if self.escapes(row, True))
        if taken:
            gap = {"why": "its address is taken here, and a use through that pointer may not have been followed"}
            cut(gap, "at", taken)
            out["gaps"].append(gap)
        offsets = {place(*at): None for path in found for name in [path, *(name for name, _ in self.index.aliases(path))]
                   for at in self.index.offsets.get(name.replace("[*]", ""), ())}
        if offsets:
            gap = {"why": "its offset is taken here, and a use through that number is not followed"}
            cut(gap, "at", offsets)
            out["gaps"].append(gap)
        shared = {place(row.path, row.line): None for path in found for row in self.shared(path)
                  if kinds == "all" or self.changing(row) is (kinds == "changes")}
        if shared:
            gap = {"why": "these lines use plain bytes of many objects, and an object that can hold it is one of them"}
            cut(gap, "at", shared)
            out["gaps"].append(gap)
        given = {place(row.path, row.line): None for path in found for row in self.given(path)}
        if given:
            gap = {"why": "a pointer to it, or to an object that can hold it, is given to code outside the project here"}
            cut(gap, "at", given)
            out["gaps"].append(gap)
        return None, out, [(group, tuple(found)) for group in chosen]

    def apart(self, name, found, listed, wanted):
        """Lines about the same field of other objects that are not listed: place -> name of that field."""
        others = {}
        for path in self.names.apart(name, found):
            for row in self.index.rows[path]:
                if (row.path, row.line) not in listed and wanted(row):
                    others.setdefault(place(row.path, row.line), path)
        return others

    def shared(self, path):
        """Uses of plain bytes by helpers that work on many objects, one around this field among them."""
        for part, _ in [(path, None), *self.index.aliases(path)]:
            above, mine = part, part == path
            while above := above[:-3] if above.endswith("[*]") else above.rpartition(".")[0]:
                yield from (row for row in self.index.rows.get(above, ()) if row.shared and (mine or row.open))

    def given(self, path):
        """Uses of a pointer to this field, or to an object around it, by functions that were not read."""
        for part, _ in [(path, None), *self.index.aliases(path)]:
            mine = part == path
            while part:
                yield from (row for row in self.index.rows.get(part, ()) if row.kind == "given" and (mine or row.open))
                part = part[:-3] if part.endswith("[*]") else part.rpartition(".")[0]

    def inside(self, found):
        """The fields of a whole object. Nothing uses the object only if nothing uses them."""
        paths = []
        for path in found:
            paths += [other for other in self.index.fields if other.startswith((path + ".", path + "[*]."))][:MAX_NAMES]
        return paths[:MAX_NAMES]

    def escapes(self, row, typed=False):
        """Whether the address of a field goes somewhere that is not followed."""
        if row.kind == "addr":
            return self.index.kept(row.function, row.access.chain, row.line, typed)
        return (self.index.effect(row) == "followed" and
                self.index.keeps(row.access.callee, row.access.arg, row.path, typed=typed))

    def changing(self, row):
        return self.index.changes(row)

    def uses(self, found):
        """Every use of these fields, of what is inside them, or of a whole object around one, joined by place."""
        groups, counts = {}, Counter()
        asked = {bare(path) for path in found}
        types = set(found)
        for path in found:
            for row in self.near(path):
                group = groups.setdefault(row.mark, [])
                if row not in group:
                    group.append(row)
        guesses = {}
        for path in found:
            for alias, struct in self.index.aliases(path)[path.startswith(TYPES):]:
                if bare(alias) in asked:
                    continue
                why = self.index.doubt(struct)
                for row in self.near(alias):
                    # A pointer that is only known by its type can be this object too.
                    if row.open and row.mark not in groups:
                        guesses.setdefault(row.mark, row.guess(path, why))
        groups.update((mark, [row]) for mark, row in guesses.items())
        for mark, rows in groups.items():
            rows.sort(key=lambda row: not row.sure)
            if not rows[0].sure and rows[0].typed in types and rows[0].kind != "other":
                # Which object it is does not matter for a question about the type.
                groups[mark] = [row.certain() for row in rows]
        groups = self.once(groups)
        for rows in groups.values():
            row = rows[0]
            counts["changes" if self.changing(row) else "reads"] += 1
            if doubtful(row):
                counts["not_sure"] += 1
        order = sorted(groups.values(), key=lambda rows: (doubtful(rows[0]), rows[0].path, rows[0].line,
                                                          rows[0].access.offset))
        return order, {key: counts[key] for key in ("changes", "reads", "not_sure")}

    @staticmethod
    def once(groups):
        """Join uses that differ only in how two readings of a macro spell them, or in two names of one argument."""
        kept, known = {}, {}
        for mark, rows in groups.items():
            row = rows[0]
            path, offset, kind, _, *rest = mark
            for other in known.setdefault((path, offset, kind, *rest), []):
                first = kept[other][0]
                same = {bare(one.field) for one in rows} & {bare(one.field) for one in kept[other]}
                if first.function is not row.function or row.access.callee and same:
                    kept[other] += [one for one in rows if one.field not in {two.field for two in kept[other]}]
                    if first.sure < row.sure:
                        kept[other].sort(key=lambda one: not one.sure)
                    break
            else:
                known[path, offset, kind, *rest].append(mark)
                kept[mark] = rows
        return kept

    def near(self, path):
        """The uses of one field path, of what is inside it or shares its memory, and of the objects around it."""
        rows = [row for part in self.index.below(path) for row in self.index.rows[part] if row.kind != "given"]
        for other in self.index.overlaps(path):
            # Another member of the same union. Writing it changes this one.
            rows += [row for part in self.index.below(other) for row in self.index.rows[part] if self.changing(row)]
        above = path
        while True:
            above = above[:-3] if above.endswith("[*]") else above.rpartition(".")[0]
            if not above:
                return rows
            # Setting, clearing or copying a whole object also touches each field in it.
            rows += [row.within() for row in self.index.rows.get(above, ()) if not row.shared and (
                     self.index.changes(row) or row.kind == "read" or self.index.effect(row) == "reads")]

    def nothing(self, name):
        last = tidy(name).split(".")[-1]
        found = self.printed_at(name.strip())
        if last in self.index.functions and not any(found.values()):
            return "unknown", {"function": last, "note": "This is a function. Ask again with function instead of name."}, []
        out = {"note": "No global, field or printed key has this name in the C code that was read."}
        similar = self.names.similar(name)
        if found:
            more = len(found) - 5
            found = dict(list(found.items())[:5])
            out["note"] = clip("No global or field has this name, but the code has it as a text, at " + ", ".join(found) +
                               (f" and {more} more places" if more > 0 else "") +
                               ". Read that place to see which value goes with it, then ask for that value by its own name." +
                               " The first names under similar are read there or just before it." * any(found.values()) +
                               " There is a function with this name too." * (last in self.index.functions), 500)
            similar = list(dict.fromkeys([*(field for fields in found.values() for field in fields), *similar]))[:10]
        cut(out, "similar", similar)
        out["gaps"] = self.gaps([last, f".{last}"])
        return "unknown", out, []

    def printed_at(self, text):
        """Where the code has this text, with the fields that its statement and the lines before it read: {place: names}.

        Places with such fields come first. Capitals do not matter, and a comment does not count.
        """
        found, wanted = {}, f'"{text}"'.lower()
        for path, code in self.index.texts.items():
            if path not in self.index.facts or not text or wanted not in code.lower():
                continue
            for at in [part.start() for part in LITERALS.finditer(code) if part[0].lower() == wanted][:50]:
                line, fields = code.count("\n", 0, at) + 1, {}
                last = line + code.count("\n", at, max(at, code.find(";", at + len(wanted))))
                for function in self.index.facts[path].functions:
                    if function.line <= line <= function.end:
                        for row in self.index.by_function.get((function.name, path), ()):
                            if line - 8 <= row.line <= last and row.kind == "read":
                                fields[bare(row.field)] = max(row.line, fields.get(bare(row.field), 0))
                found[place(path, line)] = sorted(fields, key=lambda field: -fields[field])[:4]
        return dict(sorted(found.items(), key=lambda row: not row[1]))

    def gaps(self, fields):
        """What was not read or not understood and could hold another use of these fields."""
        gaps = []
        names = {}
        for name, member in dict.fromkeys((leaf(path), "." in bare(path)) for path in fields):
            if not name or name in source_index.source_c.KEYWORDS:
                continue
            names[name] = None
            places, _ = self.index.unexplained(name, member)
            if places:
                gap = {"why": f"these lines use a field named {name}, but its owner is not known" if member else
                       f"these lines mention {name}, but what they do with it was not understood"}
                cut(gap, "at", (place(*where) for where in places))
                gaps.append(gap)
        for name in names:
            word = re.compile(rf"\b{re.escape(name)}\b")
            gaps += self.foreign(name)
            for path, facts in self.index.facts.items():
                if facts.missed_branches and word.search(self.index.texts[path]):
                    gaps.append({"why": "some combinations of #if branches in this file were not read", "at": [path]})
        gaps += self.unread(names) + self.scope()
        if self.index.truncated:
            gaps.append({"why": "the project has more fields than one trace can list"})
        return gaps

    def absent(self):
        """The submodules that were not read. They could hold another use or caller of anything."""
        return [{"why": "this submodule could not be read" if module["reason"] == "unavailable"
                 else "this submodule is over the size limit", "at": [module["path"]]}
                for module in self.project.coverage.get("submodules", ()) if not module["searched"]]

    def foreign(self, name):
        """The lines of C++ and other files that mention a name."""
        word = re.compile(rf"\b{re.escape(name)}\b")
        other = [place(path, number) for path, text in self.index.other.items() if name in text
                 for number, line in enumerate(text.split("\n"), 1) if word.search(line)]
        gap = {"why": f"these files are not plain C, so they are not traced, and they mention {name}"}
        cut(gap, "at", other)
        return [gap] if other else []

    def scope(self):
        if self.project.path is None:
            return []
        return [{"why": "only this directory was read, so uses outside it are missing", "at": [self.project.path]}]

    def unread(self, names):
        found = [path for path in self.index.unread if any(name in self.index.texts[path] for name in names)]
        gap = {"why": "these files could not be read in full, because their code is too deeply nested or too complex"}
        cut(gap, "at", found)
        return [gap] if found else []

    # -- calls

    def routes(self, functions, homes=(), program=None):
        """How execution gets to each function, from the nearest entry points. `homes` are files that the program needs.

        With `program`, only the paths in the program with this file with `main`.
        """
        out = []
        for name, path in functions:
            skip = (lambda path: False) if program and source_index.TESTS.search(program) else source_index.TESTS.search
            chains, complete = self.index.routes((name, path), ROUTES, skip=skip, homes=homes, strict=True, program=program)
            # A caller can also be in what was not read.
            entry = {"function": name, "file": path, "complete": complete and self.project.whole, "chains": []}
            programs = self.index.ranked(self.index.programs(path, source_index.TESTS.search))
            if program and program not in programs and self.index.programs(path, skip, program):
                programs.insert(0, program)     # one of many, or a test
            if programs:
                cut(entry, "programs", programs, 8)
            if not chains and not program:
                chains, _ = self.index.routes((name, path), ROUTES, strict=True)
                if any(source_index.TESTS.search(hop[0][1]) for chain in chains for hop in chain):
                    entry["only_from_tests"] = True
                elif not chains:
                    chains, _ = self.index.routes((name, path), ROUTES, skip=source_index.TESTS.search, homes=homes)
            for chain in chains:
                hops = []
                for number, ((hop, file), _, _, _) in enumerate(chain):
                    step = {"function": hop, "file": file}
                    if number + 1 < len(chain):
                        _, at, pointer, when = chain[number + 1]
                        step["calls_at"] = at
                        if pointer:
                            step["through_pointer"] = True
                        cut(step, "if", dict.fromkeys(clip(text) for _, _, text in when), 8)
                    hops.append(step)
                entry["chains"].append(hops)
            out.append(entry)
        return out

    def function(self, name):
        wanted, _, file = name.partition("@")
        wanted = wanted.strip().removesuffix("()")
        found = {(f.name, f.path): f for f in self.index.functions.get(wanted, ()) if not file or f.path == file}
        if not found and not file and wanted in self.index.outside:
            return self.library(wanted)
        if not found:
            out = {"note": "No C function with this name has a body in the code that was read."}
            cut(out, "similar", difflib.get_close_matches(wanted, self.index.functions, n=5))
            out["gaps"] = (self.unread([wanted]) + self.foreign(wanted) if wanted else []) + self.scope()
            return "unknown", out, []
        if len(found) > 1:
            out = {"note": "Several functions have this name. Ask again with one of these names."}
            cut(out, "candidates", ({"name": f"{wanted}@{path}"} for _, path in found), MAX_NAMES)
            out["gaps"] = self.scope()
            return "ambiguous", out, []
        (key, first), = found.items()
        readings = [f for f in self.index.functions[wanted] if f.path == first.path]
        out = {"function": {"name": first.name, "file": first.path, "line": first.line, "end": first.end,
                            "static": first.static}}
        cut(out, "callers", self.callers(key), MAX_NAMES)
        self.around(out, "callers")
        calls = {}
        for reading in readings:
            for call in reading.calls:
                if call.name and not call.name.startswith("__builtin_"):
                    entry = {"function": call.name, "line": call.line}
                    if call.macro:
                        entry["macro"] = call.macro
                    calls.setdefault((call.name, call.line), (entry, reading, call))
        cut(out, "calls", calls.values(), MAX_NAMES)
        self.around(out, "calls")
        cut(out, "returns", self.returns(readings), MAX_LIST)
        out["gaps"] = []
        lines = sorted({line for reading in readings for line in reading.unread})
        if lines:
            gap = {"why": "these lines of the function were not understood"}
            cut(gap, "at", (place(first.path, line) for line in lines))
            out["gaps"].append(gap)
        places = self.index.unfollowed(key)
        if places:
            gap = {"why": "these lines use the function in a way that was not followed, so callers may be missing"}
            cut(gap, "at", dict.fromkeys(place(*where) for where in places))
            out["gaps"].append(gap)
        out["gaps"] += self.unread([wanted]) + self.scope()
        rows = {}
        for row in self.index.by_function.get(key, ()):
            rows.setdefault(row.mark, []).append(row)
        order = sorted(rows.values(), key=lambda group: (group[0].line, group[0].access.offset))
        return None, out, [(sorted(group, key=lambda row: not row.sure), ()) for group in order]

    def library(self, name):
        """A function from outside the project: who calls it."""
        found = {}
        for caller, call in self.index.outside.get(name, ()):
            found.setdefault((caller.path, caller.name, call.line), (self.called(caller, call), caller, call))
        out = {"function": name, "note": "No C function with this name has a body in the code that was read. These are the lines that use it."}
        cut(out, "callers", [found[key] for key in sorted(found, key=lambda key: (key[0], key[2]))], MAX_NAMES)
        self.around(out, "callers")
        out["gaps"] = self.unread([name]) + self.foreign(name) + self.scope()
        places = self.index.uses_of(name)
        if places:
            gap = {"why": "these lines use the function in a way that was not followed, so callers may be missing"}
            cut(gap, "at", (place(*where) for where in places))
            out["gaps"].append(gap)
        return "ok", out, []

    def called(self, caller, call, pointer=False):
        entry = {"at": place(caller.path, call.line), "arguments": [clip(text) for text in call.texts]}
        if caller.name:
            entry["function"] = caller.name
        if pointer:
            entry["through_pointer"] = True
        return entry

    def callers(self, key):
        return [(self.called(caller, call, pointer), caller, call) for caller, call, pointer in self.index.edges(key)]

    def around(self, out, key):
        """Add the conditions to the calls that are left in a list, as they take the most time."""
        for entry, function, call in out.get(key, ()):
            self.conditions(entry, function, call.guards, call.when, 1)
            self.exits(entry, function, call.guards, call.when)
        if key in out:
            out[key] = [entry for entry, *_ in out[key]]

    def returns(self, readings):
        found = {}
        for reading in readings:
            for _, text, line, _ in reading.returns:
                found[line, text] = {"at": place(reading.path, line), "text": clip(text)}
        return list(found.values())

    # -- one line in full

    def at(self, where):
        path, _, line = where.rpartition(":")
        line = int(line)
        paths = [known for known in self.index.facts if known == path or known.endswith("/" + path)]
        if path in paths:
            paths = [path]
        if len(paths) != 1:
            out = {"note": "Several files end with this path. Ask again with one of these."
                   if paths else "No C file with this path was read."}
            cut(out, "candidates", ({"name": place(known, line)} for known in paths), MAX_NAMES)
            out["gaps"] = self.scope()
            return "ambiguous" if paths else "unknown", out, []
        path, = paths
        out = {"line": {"at": place(path, line), "code": self.code(path, line)}, "gaps": self.scope()}
        facts = self.index.facts[path]
        readings = [f for f in facts.functions if f.line <= line <= f.end]
        if not readings:
            out["note"] = "This line is outside every function that was read."
        else:
            out["line"]["function"] = readings[0].name
        if self.index._dead(path, self.project.when(path, line)):
            out["gaps"].append({"why": "no build can turn this line on, by its #if lines", "at": [place(path, line)]})
        out["gaps"] += self.unread([""]) if path in self.index.unread else []
        if any(line in reading.unread for reading in readings) or line in {at for at, _ in facts.unread}:
            out["gaps"].append({"why": "this line was not understood", "at": [place(path, line)]})
        rows = {}
        for reading in [*readings, *facts.outsides[:1]]:
            for row in self.index.by_function.get((reading.name, path), ()):
                if row.line == line:
                    if row not in rows.setdefault(row.mark, []):
                        rows[row.mark].append(row)
        points = [self.point(row[0].function, row[0].access.guards, self.site(row, full=True), row[0].access.when,
                             row[0].others) for row in rows.values()]
        seen = set()
        for reading in readings:
            for call in reading.calls:
                mark = "call", call.name, tuple(call.texts)
                if call.line == line and call.name and mark not in seen:
                    seen.add(mark)
                    entry = {"kind": "call", "function": call.name, "arguments": [clip(text) for text in call.texts]}
                    points.append(self.point(reading, call.guards, entry, call.when))
            for kind, text, at, reads, *_ in reading.guards:
                if at == line and kind not in ("else", "early-exit", "may-exit", "label", "join", "scope") and (kind, text) not in seen:
                    seen.add((kind, text))
                    entry = {"kind": "condition", "text": clip(text)}
                    cut(entry, "reads", self.origins(reading, reads))
                    points.append(entry)
            for index, entries in reading.assigns.items():
                for _, text, at, reads, guards in entries:
                    name = reading.variables[index][0]
                    if at == line and ("set", name, text) not in seen:
                        seen.add(("set", name, text))
                        entry = {"kind": "sets a local", "name": name or "?", "value": clip(text)}
                        cut(entry, "reads", self.origins(reading, reads))
                        points.append(self.point(reading, guards, entry, self.project.when(path, line)))
        cut(out, "points", points)
        if readings and not points:
            out["note"] = "This line uses no field, call or condition that was understood."
        if readings:
            out["paths"] = self.routes([(readings[0].name, path)])
        return (None if points else "unknown"), out, []

    def point(self, function, guards, entry, when, others=()):
        """Add every condition around a place, with where the values in each one come from."""
        for key in ("when_total", "may_exit_total"):
            entry.pop(key, None)
        cut(entry, "when", self.guards(function, guards, when, others, full=True), MAX_NAMES)
        self.exits(entry, function, guards, when, others, full=True)
        return entry

    def origins(self, function, reads):
        return [self.origin(function, chain) for chain in dict.fromkeys(reads)]

    def origin(self, function, chain):
        """Where a value in a condition comes from, one step back."""
        root, steps = chain
        out = {"name": clip(spell_chain(function, chain))}
        if root[0] == "call" and not steps:
            found = self.index.callee(root[1], function.path)
            cut(out, "returns", self.returns(found), 8)
            if not found:
                out["note"] = "This function has no body in the code that was read."
            return out
        if root[0] == "local" and not steps:
            _, _, parameter, _ = function.variables[root[1]]
            sets = [{"at": place(function.path, line), "text": clip(text)}
                    for _, text, line, _, _ in function.assigns.get(root[1], ())]
            cut(out, "set_by", sets, 8)
            if parameter is not None:
                out["parameter"] = parameter + 1
                passed = []
                for caller, call, _ in self.index.edges((function.name, function.path)):
                    if parameter < len(call.texts):
                        passed.append({"at": place(caller.path, call.line), "text": clip(call.texts[parameter])})
                cut(out, "passed_by", passed, 8)
                if self.index.hidden((function.name, function.path)):
                    out["note"] = "This function is also used in a way that was not followed, so callers may be missing."
            return out
        if root[0] == "global" and not steps and root[1] in self.index.enums:
            out["note"] = "an enum constant"
            return out
        if root[0] == "local":
            sets = [{"at": place(function.path, line), "text": clip(text)} for known, text, line in function.sets
                    if known[0] == root and spell_chain(function, known) == out["name"]]
            sets += [{"at": place(function.path, line), "text": clip(text)}
                     for _, text, line, _, _ in function.assigns.get(root[1], ())]
            cut(out, "set_by", sets, 8)
        spot = self.index.follow(function, chain)
        if spot:
            fields = [where[0].shown + where[1] for where in spot.places if where is not ELSEWHERE]
            cut(out, "fields", fields, 5)
            if fields and not spot.sure:
                out["sure"] = False
        return out


# ---------------------------------------------------------------- the call


def _request(repo, repository, commit, name, function, at, kinds, path, limit, program=None):
    source_search._request(repo, repository, commit, "x", path, limit)
    given = {key: value for key, value in (("name", name), ("function", function), ("at", at)) if value is not None}
    check(len(given) == 1 and (kinds is None or type(kinds) is str and kinds in KINDS), "INVALID_ARGUMENTS")
    (key, value), = given.items()
    check(type(value) is str and value.strip() and len(value) <= (source_git.MAX_PATH if key == "at" else MAX_NAME)
          and value.isprintable(), "INVALID_ARGUMENTS")
    if key == "at":
        check(re.fullmatch(r"[^:]+:[1-9][0-9]{0,8}", value) and kinds is None, "INVALID_ARGUMENTS")
    if key == "function":
        check(kinds is None, "INVALID_ARGUMENTS")
    request = {"source": {"repository": repository, "commit": commit}, key: value}
    if key == "name":
        request["kinds"] = kinds or KINDS[0]
    if program is not None:
        check(key != "at" and type(program) is str and program.strip() and len(program) <= source_git.MAX_PATH and program.isprintable(), "INVALID_ARGUMENTS")
        request["program"] = program
    return request


def _cursor(request, limit, offset, path, database):
    """The place of the next page, bound to the question and to the compile database, which is not in the commit."""
    key = source_search._json(["source-trace/2", request, path, limit, offset]).encode("ascii")
    build = hashlib.sha256(b"-" if database is None else b"+" + database).hexdigest()
    return f"{offset}.{hashlib.sha256(key).hexdigest()[:48]}{build[:16]}"


def _start(request, limit, cursor, path, database):
    if cursor is None:
        return 0
    check(type(cursor) is str and re.fullmatch(r"[1-9][0-9]{0,6}\.[0-9a-f]{64}", cursor), "INVALID_CURSOR")
    offset = int(cursor.split(".")[0])
    expected = _cursor(request, limit, offset, path, database)
    check(offset % limit == 0 and cursor[:-16] == expected[:-16], "INVALID_CURSOR")
    check(cursor == expected, "BUILD_CHANGED")
    return offset


def _adds(row):
    """Whether this line adds to the value, itself or through an atomic function."""
    if row.kind == "rmw":
        return row.access.op in ("++", "--", "+=", "-=")
    return re.search(r"(?i:(?:atomic|sync|interlocked)\w*(?:add|sub|incr?|decr?|increment|decrement))(?![a-z])", row.access.callee or "") is not None


def _trace(project, request, offset, limit, path):
    answer, program = Answer(project), request.get("program")
    check(program is None or program in project.index.mains(), "PROGRAM_NOT_FOUND")
    if "name" in request:
        status, out, groups = answer.field(request["name"], request["kinds"])
    elif "function" in request:
        status, out, groups = answer.function(request["function"])
    else:
        status, out, groups = answer.at(request["at"])
    check(offset == 0 or offset < len(groups), "INVALID_CURSOR")
    page = groups[offset:offset + limit]
    result = {**request, **out}
    if status is None and "at" not in request:
        result["sites"] = [answer.site(rows, asked) for rows, asked in page]
        end = offset + len(page)
        result["page"] = {"offset": offset, "returned": len(page), "total": len(groups),
                          "next_cursor": _cursor(request, limit, end, path, project.database) if end < len(groups) else None}
        if "function" in request:
            key = out["function"]["name"], out["function"]["file"]
            result["paths"] = answer.routes([key], program=program)
        else:
            where = dict.fromkeys((rows[0].function.name, rows[0].path) for rows, _ in page if rows[0].function.name)
            homes = {field["declared"].rpartition(":")[0] for field in out.get("fields", ()) if field.get("declared")}
            result["paths"] = answer.routes(where, homes if len(homes) == 1 else (), program)
            if request["kinds"] == "changes" and any(_adds(rows[0]) for rows, _ in groups) and not any(
                    "*" in field.get("type", "") for field in out.get("fields", ())):
                result.setdefault("note", COUNTED)
    result["coverage"] = project.coverage
    result["gaps"] = [*out.get("gaps", ()), *answer.absent(), *project.notes]
    if status is None:
        status = "ok" if groups or "name" not in request else "unknown" if result["gaps"] else "empty"
    return status, result


def _error(code, message=None):
    return {"status": "error", "result": None, "error": {"code": code, "message": message or MESSAGES[code]}}


def trace_source(repo, commit, *, repository, name=None, function=None, at=None, kinds=None, path=None, program=None,
                 limit=10, cursor=None, compile_commands=None):
    """Return one JSON-compatible answer. The caller binds the ID to an authorized root.

    `compile_commands` names a compile database. Without it, one in the checkout is used if it is there.
    """
    try:
        request = _request(repo, repository, commit, name, function, at, kinds, path, limit, program)
        database = _database(repo, compile_commands)
        offset = _start(request, limit, cursor, path, database)
        deadline = time.monotonic() + SECONDS
        if sys.getrecursionlimit() < RECURSION:
            sys.setrecursionlimit(RECURSION)
        project = _project(repo, commit, path, database, deadline, repository)
        status, result = _trace(project, request, offset, limit, path)
        response = {"status": status, "result": result, "error": None}
        if len(source_search._json(response)) > MAX_RESPONSE:
            shorten(result)
        check(len(source_search._json(response)) <= MAX_RESPONSE, "TRACE_LIMIT")
        return copy.deepcopy(response)
    except SourceError as exc:
        if isinstance(exc, TooLarge):
            return _error("TRACE_LIMIT", exc.detail)
        if isinstance(exc, NotReady):
            return _error("TRACE_NOT_READY", f"{MESSAGES['TRACE_NOT_READY']} {exc.detail}")
        code = {"SEARCH_LIMIT": "TRACE_LIMIT", "SEARCH_TIMEOUT": "TRACE_LIMIT"}.get(str(exc), str(exc))
        return _error(code if code in MESSAGES else "SOURCE_READ_FAILED")
    except Exception:
        # The text of an unexpected failure can hold local paths, so it stays out of the answer.
        return _error("SOURCE_READ_FAILED")


def main():
    from commands import source_answer   # Only the command line and the servers need this form.

    once = source_search.Once
    me = "python3.12 -m commands.source_trace"
    parser = source_search.command_line(
        "source_trace", description="Shows which C code changes a field, who calls a function, and under which conditions, at one commit. It needs no build. Start it in SPT's folder.",
        guide="docs/tasks/source-trace.md", then="Ask who changed such a line, and why: python3.12 -m commands.source_history --at FILE:LINE",
        calls=[(f"{me} --repo ~/code/reader --name stats.dropped", "Every place that changes this field"), (f"{me} --repo ~/code/reader --function read_block", "Who calls it, and what it calls"),
               (f"{me} --repo ~/code/reader --at src/reader.c:12", "The conditions at this line, and where its values come from")],
        parts={"What to follow, one of these": ["--name", "--function", "--at"], "Less of it": ["--kinds", "--path", "--program", "--limit", "--cursor"],
               "Where": [*source_search.WHERE, "--compile-commands"]})
    source_search.add_source(parser)
    parser.add_argument("--name", action=once, help="a field or global, such as g_stats.tcp.drop, or a printed key")
    parser.add_argument("--function", action=once, help="a function: its callers, calls and field uses")
    parser.add_argument("--at", action=once, help="path:line, for every condition there and where its values come from")
    parser.add_argument("--kinds", action=once, help="with --name: changes, reads or all (default: changes)")
    parser.add_argument("--path", action=once, help="read only the C code in this folder (default: all)")
    parser.add_argument("--program", action=once, help="show only paths in the program whose main() is in this file")
    parser.add_argument("--limit", type=int, action=once, help="1 to 20 places (default: 10)")
    parser.add_argument("--cursor", action=once, help="cursor in next of the page before")
    parser.add_argument("--compile-commands", action=once,
                        help="a compile_commands.json (default: the one in the checkout or its build folder, if there is one)")
    try:
        args = source_search.find_source(vars(parser.parse_args()))
        reply = trace_source(**args)
        while reply["status"] == "error" and reply["error"]["code"] == "TRACE_NOT_READY":
            # One process answers one question here, so read on instead of asking for another call.
            reply = trace_source(**args)
        reply = source_answer.traced(reply, {key: value for key, value in args.items() if key not in ("repo", "compile_commands")})
    except SourceError as exc:
        reply = source_answer.traced(_error(str(exc)), {})
    print(source_search._json(reply))
    return int(reply["status"] == "error")


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
