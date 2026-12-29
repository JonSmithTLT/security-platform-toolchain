"""Join what each C file says into one picture of a project: fields, pointers, calls and conditions."""

import ast
import bisect
import copy
import functools
import heapq
import itertools
import json
import posixpath
import re
import shlex
from collections import Counter

from commands import server_state, source_c, source_read
from commands.source_c import CLEARS, COPIES, PARSERS, READERS, WRITERS


C_FILES = (".c", ".h")
TEXTUAL = (".def", ".inc", ".tbl", ".x")
OTHER_C = tuple(".c.in .h.in .y .yy .l .ll .rl .cu .H .cc .cpp .cxx .c++ .C .hh .hpp .hxx .h++ .ipp .inl .m .mm .ino .pde "
                ".s .S .sx .asm".split())
CHANGES = frozenset(("write", "rmw"))
POINTER = "a function pointer"
MAKERS = re.compile(r"(?i)alloc|memalign|mmap|new|create|make|pool|shmat")
# What these get is gone afterwards, or not touched.
RELEASES = re.compile(r"(?i:free|release)$|(?:^|_)(?:free|release)_(?!and)|^(?:Free|Release)(?!RTOS)[A-Z]"
                      r"|(?i:^free(?:addr|if)|(?:alloc|usable).*size|prefetch|poison)")
LOOKUPS = frozenset("alias weakref dlsym GetProcAddress".split())
MAX_FIELDS = 400_000
MAX_NEST = 10
MAX_FOLLOW = 60
MAX_BYTES = 4               # objects whose bytes one line can use, before it is only a hint for each
MAX_AGAIN = 20
MAX_PROGRAMS = 50           # files with a main() for which the files of the program are worked out
MAX_PLACES = 64             # objects that one pointer can be, before only their type is kept
ELSEWHERE = "elsewhere"     # something with no name, such as a local number


class Global:
    __slots__ = ("name", "type", "path", "line", "static", "shown", "values", "init", "declared", "split", "given", "also")

    def __init__(self, variable):
        self.name, self.type, self.path, self.line = variable.name, variable.type, variable.path, variable.line
        self.static, self.values, self.init = variable.static, list(variable.values), variable.init
        self.shown, self.declared = variable.name, not variable.extern
        self.split = False      # another program in this project has a different global of this name
        self.given = []         # (path, line) of each definition with an initializer
        self.also = []          # (path, line) of other definitions


class Some:
    """An object of a struct type that has no name of its own.

    An `open` one can be any object of its type, a global too. Any other one is on the stack.
    """

    __slots__ = ("struct", "shown", "open")

    def __init__(self, struct, shown, open_):
        self.struct, self.shown, self.open = struct, shown, open_


class Row:
    """One resolved use of one field."""

    __slots__ = ("field", "kind", "method", "sure", "why", "index", "access", "function", "path", "expr", "built",
                 "mark", "others", "typed", "open", "part", "partly", "shared")

    def __init__(self, field, kind, method, sure, why, index, access, function, expr):
        self.field, self.kind, self.method, self.sure, self.why = field, kind, method, sure, why
        self.index, self.access, self.function, self.expr = index, access, function, expr
        self.path, self.built = function.path, None
        self.mark = None        # tells one use from another, whatever field it can mean
        self.others = []        # (access, function) of the same use, read with other #if branches on
        self.typed = None       # the same field, named by the type that the code itself uses
        self.open = False       # whether an object of this type can be any global of the type
        self.part = False       # whether it is only some bytes of this object
        self.partly = None
        self.shared = False     # whether a helper does this to the bytes of many objects

    @property
    def line(self):
        return self.access.line

    def certain(self):
        """This use as a certain one, for a question about its type."""
        row = copy.copy(self)
        row.sure, row.why = True, None
        return row

    def within(self):
        """This use for a question about one field of the object."""
        if self.part and self.partly is None:
            self.partly = self.guess(self.field, "it uses some bytes of the object, and which ones is not known")
        return self.partly or self

    def guess(self, field, why):
        """This use as a possible use of one object of the type."""
        row = copy.copy(self)
        row.field, row.sure, row.why, row.typed = field, False, why, None
        return row


class Spot:
    """Where a chain leads so far: the objects it can be, and the type there.

    `sure` means that it is each of these places. `full` means that it can be no other place.
    `part` means that it is some bytes of an object, and not known which.
    """

    __slots__ = ("places", "type", "file", "method", "sure", "why", "owner", "index", "source", "full", "part",
                 "parts")

    def __init__(self, places, type_, file, method="direct", sure=True, why=None, owner=None, index=None, source=None,
                 full=None):
        self.places, self.type, self.file, self.method = places, type_, file, method
        self.sure, self.why, self.owner, self.index, self.source = sure, why, owner, index, source
        self.full = sure if full is None else full
        self.part = False
        self.parts = ()         # the places of which it is only some bytes, if not of all

    def at(self, places, type_, file, owner=None, index=None, source=None):
        """The same certainty at another place."""
        spot = Spot(places, type_, file, self.method, self.sure, self.why, owner, index, source, self.full)
        spot.part = self.part
        return spot

    def bytes(self):
        """Some bytes of this object."""
        spot = self.at(self.places, self.type, self.file, self.owner, self.index, self.source)
        spot.part = True
        return spot


class Index:
    def __init__(self, texts, build=None, wait=True):
        """`texts` maps each path to its text. `build` is a parsed compile database, or None.

        Without `wait`, nothing is read yet: go through `work` to the end, in as many parts as needed.
        """
        self.texts, self.build = texts, build
        self.other = {path: text for path, text in texts.items() if path.endswith(OTHER_C)}
        # File with main -> files of that program, and those that it has in every build. Made when first asked for.
        self.linked, self.firm, self.needs_of, self.known, self.asked = {}, {}, None, None, None
        self.above = {}         # function -> what _above() found
        self.reader = None      # the processes that read files, while there are any
        self.work = self._work()
        if wait:
            for _ in self.work:
                pass

    def _work(self):
        self.sources, self.facts, self.unread = {}, {}, []
        mine = [path for path in self.texts if path.endswith(C_FILES + TEXTUAL)]
        self.reader = source_read.start(self, mine)
        try:
            sources = yield from self._every(self.lex, mine, "Splitting the files into words")
            server_state.step("Matching includes and macros")
            self.gather(sources)
            self.facts = yield from self._every(self.read, [path for path in mine if path.endswith(C_FILES)], "Reading the C code")
        finally:
            self.stop()
        server_state.step("Matching functions and calls")
        self._names()
        self._instances()
        yield
        self._callers()
        yield
        self._conversions()
        yield
        yield from self._rows()
        yield from self._mentions()

    def _every(self, function, paths, step):
        """Do one step for every file. The result is in the order of the files, whichever is ready first."""
        done, bad, count = dict.fromkeys(paths), set(), 0
        server_state.step(step, 0, len(paths))
        for path, value, failed in self.reader.results(self, function, len(paths)) if self.reader else map(function, paths):
            if path is not None:
                done[path], count = value, count + 1
                server_state.step(step, count, len(paths))
                if failed:
                    bad.add(path)
            yield
        self.unread += [path for path in paths if path in bad and path not in self.unread]
        return done

    def stop(self):
        """End the processes that read files."""
        if self.reader:
            self.reader.close()
            self.reader = None

    # -- files and macros

    def lex(self, path):
        """Return the path, its tokens, and whether they could not be read."""
        try:
            return path, source_c.Source(path, self.texts[path]), False
        except Exception:       # whatever is wrong with one file, the others still count
            return path, source_c.Source(path, ""), True

    def gather(self, sources):
        """Prepare what reading one file needs to know of the others."""
        self.sources = sources
        self.includes = source_c.Includes(set(self.sources))
        self.missing, self.system = {}, set()
        self.headers = set()    # names of headers from outside the project
        self.tags = {}          # name of a struct type -> the struct
        self._closures()
        self._macros()
        self.known_types = {name for source in self.sources.values() for name in source.typedefs}

    def read(self, path):
        """Return the path, what the file says, and whether some of it could not be read."""
        try:
            facts = source_c.read(self.sources[path], self._macro_lookup(path), self._resolver, self.known_types,
                                  self.build.truths(self, path) if self.build else None)
            return path, facts, facts.over
        except Exception:
            # One absurd file must not take the answer about all others away.
            return path, source_c.Facts(path), True

    def _folders(self, path):
        return self.build.folders(path) if self.build else ()

    def _resolver(self, path, name):
        found = self.includes.resolve(path, name, self._folders(path))
        return self.sources.get(found)

    def _closures(self):
        direct = {}
        self.wide = {}          # path -> files it would include without the build's folders
        for path, source in self.sources.items():
            found = direct[path] = []
            for name, quoted, line, when in source.includes:
                target = self.includes.resolve(path, name, self._folders(path))
                if target:
                    found.append(target)
                    other = self.includes.resolve(path, name) if self.build else target
                    if other and other != target:
                        self.wide.setdefault(path, set()).add(other)
                elif quoted:
                    self.missing.setdefault(path, []).append((name, line, when))
                else:
                    self.system.add(path)
                    self.headers.add(name)
        self.direct, self.closure, self.together = direct, {}, {}
        for path in direct:
            seen, queue = {path}, [path]
            while queue:
                for target in direct[queue.pop()]:
                    if target not in seen:
                        seen.add(target)
                        queue.append(target)
            self.closure[path] = seen

    def _macros(self):
        self.macros, self.defined, self.declared = {}, set(), set()
        numbers = itertools.count()
        self.whens = {path: {macro.when for macro in source.macros if macro.when}
                      for path, source in self.sources.items()}
        for source in self.sources.values():
            self.defined |= source.defined
            self.declared |= source.declared
            for macro in source.macros:
                macro.number = next(numbers)
                self.macros.setdefault(macro.name, []).append(macro)

    def _macro_lookup(self, path):
        closure, known = self.closure[path], {}
        # A build says which of two headers it takes. The macros of the other one are still read.
        extra = {other for one in closure for other in self.wide.get(one, ())}
        if extra:
            closure = closure.union(*(self.closure[other] for other in extra))

        def lookup(name, member=False):
            if member and not any(macro.path in closure for macro in self.macros.get(name, ())):
                return ()
            if name not in known:
                every = self.macros.get(name, ())
                found = [macro for macro in every if macro.path in closure and macro.path != path]
                if not found and name not in self.defined:
                    # The including file may supply it. A rename of a function belongs to other code.
                    found = [macro for macro in every if not macro.path.endswith(".c")]
                shapes = {}
                for macro in found:
                    shapes.setdefault(macro.shape(), macro)
                known[name] = sorted(shapes.values(), key=lambda macro: -len(macro.body))
                drops = [macro.drops() for macro in known[name]]
                if known[name] and (name in self.defined or True in drops and name in self.declared):
                    # The project also has a function of this name. Read the code both ways, and start from the
                    # name as written if the macro only renames it, or is an empty stand-in in some builds.
                    known[name].insert(0 if known[name][0].params is None else
                                       drops.index(True) if True in drops else len(drops), None)
            return known[name]

        return lookup

    # -- names

    def _names(self):
        self.structs, self.typedefs, self.functions, self.prototypes = {}, {}, {}, {}
        self.enums, self.chosen = {}, {}
        self.named = {}         # name -> {(path, line) that declares something with this name}
        self.expanded, self.inlined, self.unexpanded = set(), {}, []
        shared, private = {}, {}
        self.others = []        # globals that share their name with one of another program
        for path, facts in self.facts.items():
            for name, struct in facts.structs.items():
                self.structs.setdefault(name, []).append(struct)
            for name, type_ in facts.typedefs.items():
                self.typedefs.setdefault(name, []).append({"path": path, "type": type_})
                if type_[0][0] == "struct" and type_[0][1][0] == "@" and not type_[1] and type_[0][1] in facts.structs:
                    facts.structs[type_[0][1]].setdefault("alias", name)
            self.enums.update(facts.enums)
            for name, line in facts.named:
                self.named.setdefault(name, set()).add((path, line))
            self.expanded |= facts.used
            for file, line in facts.inlined:
                self.inlined.setdefault(file, set()).add((path, line))
            self.unexpanded += [(path, line, name) for line, name in facts.unexpanded]
            for name, (type_, line, _) in facts.prototypes.items():
                self.prototypes.setdefault(name, []).append({"path": path, "type": type_, "line": line})
            for function in facts.functions:
                self.functions.setdefault(function.name, []).append(function)
            for variable in facts.variables:
                if variable.static:
                    private.setdefault((variable.name, path), []).append(variable)
                else:
                    shared.setdefault(variable.name, []).append(variable)
        self.globals, self.memo, self.elements, self.somes = {}, {}, {}, {}
        self.partial, self.moving = {}, []      # places of which a pointer only has some bytes
        # For pointers that are set from each other: those being worked out, with the first one that each needs,
        # those worked out before that one was, and how often each had to start again.
        self.open, self.early, self.again = {}, {}, Counter()
        self.needs = []
        self.shared, self.private = {}, {}
        self.placed = {}        # place -> the struct there
        self.split = {}         # name -> {path: the global that this file means}, if programs differ in it
        for name, found in self.structs.items():
            shapes = {frozenset(struct["fields"]) for struct in found if struct["fields"]}
            for struct in found if len(shapes) > 1 and name[0] != "@" else ():
                struct["apart"] = True      # unrelated types share this tag
        self._weak()
        for name, found in shared.items():
            # Definitions first. One with a value or a size says more.
            found.sort(key=lambda v: (v.extern, not v.values, "[]" in v.type[1], v.path))
            groups = {}
            for variable in found:
                groups.setdefault(self._shape(variable), []).append(variable)
            # A type that only a declaration uses is the same variable, written in another way.
            apart = [group for group in groups.values() if not group[0].extern and group[0].path.endswith(".c")]
            if len(apart) > 1:
                rest = [variable for group in groups.values() if not any(group is one for one in apart) for variable in group]
                apart[0].extend(rest)
                self.split[name] = {}
            else:
                apart = [found]
            for group in apart:
                item = Global(group[0])
                for other in group[1:]:
                    item.values += other.values
                item.given = [(v.path, v.line) for v in group if v.given]
                item.also = [(v.path, v.line) for v in group[1:] if not v.extern and v.path.endswith(".c")
                             and v.path != item.path]
                item.split = len(apart) > 1
                self.shared.setdefault(name, item)
                if item.split:
                    self.split[name].update((variable.path, item) for variable in reversed(group))
                    self.others.append(item)
        for key, found in private.items():
            found.sort(key=lambda v: not v.values)
            self.private[key] = item = Global(found[0])
            item.given = [(v.path, v.line) for v in found if v.given]
        self.statics = {}
        for name, path in self.private:
            self.statics.setdefault(name, set()).add(path)
        names = {}
        for item in dict.fromkeys([*self.shared.values(), *self.others, *self.private.values()]):
            names.setdefault(item.name, []).append(item)
        for name, items in names.items():
            for item in items:
                item.shown = name if len(items) == 1 or not (item.static or item.split) else f"{name}@{item.path}"
                self.globals[item.shown] = item

    def _shape(self, variable):
        """What tells two globals of one name apart: the struct they hold, if any."""
        struct = self._element(variable.type, variable.path)
        return struct and self.tag(struct)

    def _weak(self):
        """Find functions that another file may replace."""
        self.weak = set()
        for source in self.sources.values():
            text = source.text
            for found in re.finditer(r"(?i)\b\w*weak\w*\b", text):
                start = max(text.rfind(mark, max(0, found.start() - 1000), found.start()) for mark in ";{}")
                ends = [end for mark in ";{" if (end := text.find(mark, found.end(), found.end() + 1000)) >= 0]
                near = text[start + 1:min(ends, default=found.end())]
                self.weak.update(re.findall(r"\b([A-Za-z_]\w*)\s*\(", near))
                self.weak.update(re.findall(r"#\s*pragma\s+weak\s+(\w+)", near))

    def tag(self, struct):
        """A struct type as people name it, with its file if unrelated types share the name."""
        return tag(struct) + (f"@{struct['path']}" if struct.get("apart") else "")

    def some(self, struct, open_):
        key = id(struct), open_
        if key not in self.somes:
            name = self.tag(struct)
            self.somes[key] = Some(struct, name, open_)
            self.tags.setdefault(name, struct)
        return self.somes[key]

    def _pick(self, found, path):
        """The definition a file sees: its own, then one it includes, then the only or nearest one."""
        if not found:
            return None
        if len(found) == 1:
            return found[0]

        def where(item):
            return item["path"] if type(item) is dict else item.path

        for item in found:
            if where(item) == path:
                return item
        closure = self.closure.get(path, ())
        for item in found:
            if where(item) in closure:
                return item
        # A header can use a name that its includers bring in. That is never one from inside another .c file.
        return next((item for item in found if where(item).endswith(".h")), found[0])

    def variable(self, name, path):
        """The global a file means by this name."""
        homes = self.statics.get(name, ())       # files with a static one
        found = self.private[name, path] if path in homes else None
        if found is None:
            for other in self.closure.get(path, ()) if homes else ():
                if other in homes:
                    return self.private[name, other]
            found = self.shared.get(name)
            if name in self.split:
                files = self.split[name]
                near = path if path in files else next((one for one in self.closure.get(path, ()) if one in files), None)
                found = files.get(near, found)
        return found

    def _sees(self, path, other):
        """Whether code in one file can use a static function of another, because some file has them both."""
        if path == other or not other.endswith(".c") or other in self.closure.get(path, ()):
            return True
        if (path, other) not in self.together:
            units = [files for files in self.closure.values() if path in files]
            self.together[path, other] = any(other in files for files in units) or any(
                self._may_include(one, other) for one in set().union(*units))
        return self.together[path, other]

    def _may_include(self, path, other):
        """Whether an include that was not followed can be this file: one of a macro, or one that is in another place."""
        base = posixpath.basename(other)
        return any(posixpath.basename(name) == base or not quoted and any(
            base in "".join(token[0] for token in macro.body) for macro in self.macros.get(name, ()))
            for name, quoted, _, _ in self.sources[path].includes)

    def callee(self, name, path):
        """Every reading of the function a file means by this name."""
        found = self.functions.get(name, ())
        if len(found) < 2:
            # Nobody else can mean a private one, so this is another function, such as one in assembly.
            return found if not found or not found[0].private or self._sees(path, found[0].path) else ()
        own = [f for f in found if f.path == path]
        if own and (own[0].static or name not in self.weak):
            return own
        near = [f for f in found if f.path in self.closure.get(path, ())] if not own else ()
        return near or [f for f in found if not f.static]

    def struct(self, name, path):
        found = [item for item in self.structs.get(name, ()) if item["fields"]]
        return self._pick(found, path)

    def _typedef(self, name, path):
        """The typedef a file sees. If it sees several, one for a struct with known fields says more."""
        key = name, path
        if key not in self.chosen:
            every = self.typedefs.get(name, ())
            closure = self.closure.get(path, ())
            seen = [item for item in every if item["path"] in closure] if len(every) > 1 else ()
            whole = [item for item in seen if item["type"][0][0] != "struct" or
                     any(struct["fields"] for struct in self.structs.get(item["type"][0][1], ()))]
            self.chosen[key] = self._pick(whole if whole and len(whole) < len(seen) else every, path)
        return self.chosen[key]

    def plain(self, type_, path):
        """Undo typedefs. Return (type, file whose names it uses)."""
        for _ in range(20):
            base, steps = type_
            if base[0] != "name":
                break
            found = self._typedef(base[1], path)
            if found is None:
                break
            inner = found["type"]
            type_, path = (inner[0], steps + inner[1]), found["path"]
        return type_, path

    def whole(self, type_, path):
        """The struct held by value in this type, or None."""
        type_, path = self.plain(type_, path)
        if type_[1] or type_[0][0] != "struct":
            return None
        return self.struct(type_[0][1], path)

    def member(self, struct, name, depth=0):
        if name[:1] == "#" and name[1:].isdigit():
            name = next(itertools.islice(struct["fields"], int(name[1:]), None), None)
            if name is None:
                return None
        field = struct["fields"].get(name)
        if field:
            return field[0], struct["path"], field[1]
        for key, value in struct["fields"].items():
            if key[0] == "@" and depth < MAX_NEST:
                inner = self.whole(value[0], struct["path"])
                found = inner and self.member(inner, name, depth + 1)
                if found:
                    return found
        return None

    # -- fields and instances

    def _instances(self):
        """List every field of every global, and where each struct type lives by value."""
        self.fields = {}        # full field path -> (type text, declared path, declared line)
        self.homes = {}         # id(struct) -> [(global, path)]
        self.truncated = False
        for item in self.globals.values():
            self._expand(item, "", item.type, item.path, item.path, item.line, 0)
        self.elsewhere = {}     # id(struct) -> why it may also be on the stack or the heap
        for functions in self.functions.values():
            for function in functions:
                for name, type_, parameter, line in function.variables:
                    struct = self._element(type_, function.path) if "*" not in type_[1] else None
                    if struct:
                        self._other_home(struct, f"a local at {function.path}:{line}")
                for call in function.calls:
                    if call.name and MAKERS.search(call.name):
                        self._allocated(function, call)

    def _element(self, type_, path):
        """The struct behind a type held by value, or an array of it."""
        key = type_, path
        if key not in self.elements:
            self.elements[key] = self._look_up(type_, path)
        return self.elements[key]

    def _look_up(self, type_, path):
        type_, path = self.plain(type_, path)
        while type_[1] and type_[1][0][0] == "[":
            type_, path = self.plain((type_[0], type_[1][1:]), path)
        return self.whole(type_, path)

    def _allocated(self, function, call):
        for text in call.texts:
            for found in re.finditer(r"sizeof\s*\(?\s*(\*\s*)?(?:struct\s+)?([A-Za-z_]\w*)", text):
                struct = None
                if found[1]:
                    for name, type_, _, _ in function.variables:
                        if name == found[2] and type_[1][:1] == ("*",):
                            struct = self.whole((type_[0], type_[1][1:]), function.path)
                else:
                    struct = self.struct(found[2], function.path) or self.whole((("name", found[2]), ()), function.path)
                if struct:
                    self._other_home(struct, f"allocated at {function.path}:{call.line}")

    def _other_home(self, struct, why, depth=0):
        """Note that a struct, and every struct inside it, is not only in globals."""
        if id(struct) in self.elsewhere or depth > MAX_NEST:
            return
        self.elsewhere[id(struct)] = why
        for type_, _, _ in struct["fields"].values():
            inner = self._element(type_, struct["path"])
            if inner:
                self._other_home(inner, why, depth + 1)

    def _conversions(self):
        """Find pointers to a struct that are made from something else, such as a packet or a pool."""
        def target(type_, path):
            type_, path = self.plain(type_, path)
            return self._element((type_[0], type_[1][1:]), path) if type_[1][:1] == ("*",) else None

        def compare(struct, function, value, line):
            if struct is None or id(struct) in self.elsewhere:
                return
            if value is not None:
                spot = self.follow(function, value[1], MAX_FOLLOW)
                if spot:
                    type_ = spot.type if value[0] == "=" else (spot.type[0], ("*",) + spot.type[1])
                    type_, file = self.plain(type_, spot.file)
                    if type_[1][:1] and (type_[1][0] == "*" or type_[1][0][0] == "["):
                        if self._element((type_[0], type_[1][1:]), file) is struct:
                            return
            self._other_home(struct, f"set from something else at {function.path}:{line}")

        for function in self.everything():
            for type_, value, line in function.casts:
                compare(target(type_, function.path), function, value, line)
            for index, entries in function.assigns.items():
                struct = target(function.variables[index][1], function.path)
                for values, _, line, _, _ in entries if struct else ():
                    for value in values:
                        compare(struct, function, value, line)
            for chain, values, line in function.stores:
                spot = self.follow(function, chain, MAX_FOLLOW)
                struct = target(spot.type, spot.file) if spot else None
                for value in values if struct else ():
                    compare(struct, function, value, line)
            for values, _, line, _ in function.returns:
                struct = target(function.type, function.path) if function.type else None
                for value in values if struct else ():
                    compare(struct, function, value, line)
            for call in function.calls:
                for callee in self.callee(call.name, function.path)[:1] if call.name else ():
                    for index, values in enumerate(call.args[:callee.params]):
                        struct = target(callee.variables[index][1], callee.path)
                        for value in values if struct else ():
                            compare(struct, function, value, call.line)
        self.memo = {}          # what was worked out before did not know this

    def _expand(self, item, path, type_, file, at, line, depth):
        if len(self.fields) > MAX_FIELDS or depth > MAX_NEST:
            self.truncated = True
            return
        shown = type_
        type_, file = self.plain(type_, file)
        while type_[1] and type_[1][0][0] == "[":
            path += "[*]"
            type_, file = self.plain((type_[0], type_[1][1:]), file)
        self.fields[item.shown + path] = (spell(shown), at, line)
        struct = self.whole(type_, file)
        if struct:
            self.homes.setdefault(id(struct), []).append((item, path))
            self._members(item, path, struct, depth)

    def _members(self, item, path, struct, depth):
        for name, (type_, line, _) in struct["fields"].items():
            if name[0] == "@":
                inner = self.whole(type_, struct["path"])
                if inner and depth < MAX_NEST:
                    self._members(item, path, inner, depth + 1)
            else:
                self._expand(item, f"{path}.{name}", type_, struct["path"], struct["path"], line, depth + 1)

    # -- following pointers

    def follow(self, function, chain, depth=0):
        """Resolve a chain to the objects it names, or None if it names nothing known."""
        root, steps = chain
        path = function.path

        def held(type_, file):
            """An object on the stack, known by its type."""
            struct = self._element(type_, file)
            return [(self.some(struct, False), "") if struct else ELSEWHERE]

        if root[0] == "local":
            if root[1] >= len(function.variables):
                return None
            _, type_, _, _ = function.variables[root[1]]
            spot = Spot(held(type_, path), type_, path, source=("local", function, root[1]))
        elif root[0] == "global":
            item = self.variable(root[1], path)
            if item is None:
                return None
            spot = Spot([(item, "")], item.type, item.path, source=("global", item))
        elif root[0] == "call":
            found = self.callee(root[1], path)
            if found:
                type_, file = found[0].type, found[0].path
            else:
                known = self._pick(self.prototypes.get(root[1]), path)
                if known is None:
                    return None
                type_, file = known["type"], known["path"]
            spot = Spot(held(type_, file), type_, file, source=("call", found))
        else:
            spot = Spot(held(root[1], path), root[1], path, source=("cast",))
        for step in steps:
            spot = self._step(spot, step, depth)
            if spot is None:
                return None
        return spot

    def _step(self, spot, step, depth):
        kind = step[0]
        if kind == "as":
            # A cast. Keep what is known about the target if the types agree.
            source = spot.source if spot.source and spot.source[0] != "cast" else ("cast",)
            old, file = self.plain(spot.type, spot.file)
            new, _ = self.plain(step[1], spot.file)
            if old[1] and new[1][:1] == ("*",) and source[0] != "address":
                inner = None
                if old[1][0][0] == "[":
                    inner = self._element_of(spot, None)
                elif (old[1][0] == "*" and self._element((old[0], old[1][1:]), file)
                      and self._element((new[0], new[1][1:]), spot.file) is None):
                    inner = self._deref(spot, depth)        # an object that is used as plain memory
                if inner:
                    source = "address", inner
            return spot.at(spot.places, step[1], spot.file, None, spot.index, source)
        if kind == "+":
            # A pointer that moved. From an object as plain memory, it can point anywhere in it or behind it.
            type_, file = self.plain(spot.type, spot.file)
            inner = spot.source[1] if spot.source and spot.source[0] == "address" else None
            if type_[1][:1] == ("*",) and self._element((type_[0], type_[1][1:]), file):
                inner = inner or len(step) > 1 and self._deref(spot, depth) or None
                if len(step) == 1 or inner and all(place is not ELSEWHERE and place[1][-3:] == "[*]" for place in inner.places):
                    return spot         # by whole objects
            if inner is None or self._element(inner.type, inner.file) is None:
                return spot
            return spot.at(spot.places, spot.type, spot.file, spot.owner, spot.index, ("address", inner.bytes()))
        if kind == "&":
            return spot.at(spot.places, (spot.type[0], ("*",) + spot.type[1]), spot.file, spot.owner, spot.index,
                           ("address", spot))
        if kind == "()":
            # A call through a pointer. Only the type of its result is known.
            type_, file = self.plain(spot.type, spot.file)
            rest = type_[1][1:] if type_[1][:1] == ("*",) else type_[1]
            return Spot([ELSEWHERE], (type_[0], rest[1:]), file, source=("cast",)) if rest[:1] == ("()",) else None
        if kind in ("->", "*"):
            type_, _ = self.plain(spot.type, spot.file)
            if type_[1] and type_[1][0][0] == "[":
                spot = self._element_of(spot, None)
            else:
                spot = self._bytes(self._deref(spot, depth), spot) if len(step) == 1 else self._deref(spot, depth)
            return spot if spot is None or kind == "*" else self._field(spot, step[1])
        if kind == "[]":
            type_, _ = self.plain(spot.type, spot.file)
            if type_[1] and type_[1][0] == "*":
                spot = self._bytes(self._deref(spot, depth), spot)
                if spot:
                    spot.index = step[1]
                return spot
            return self._element_of(spot, step[1])
        if kind == "#":
            # The next value of an initializer.
            type_, _ = self.plain(spot.type, spot.file)
            return self._element_of(spot, step[1]) if type_[1] else self._field(spot, f"#{step[1]}")
        return self._field(spot, step[1])

    def _bytes(self, spot, pointer):
        """Note that a number read or written through a pointer to an object is only a part of it."""
        type_, file = self.plain(pointer.type, pointer.file)
        if spot is None or spot.part or self._element((type_[0], type_[1][1:]), file):
            return spot
        whole = any(place is not ELSEWHERE and self._holds(place) for place in spot.places)
        return spot.bytes() if whole else spot

    def _element_of(self, spot, index):
        type_, file = self.plain(spot.type, spot.file)
        if not type_[1]:
            return None
        # An unnamed array and one object of its type have the same name.
        places = [place if place is ELSEWHERE or not place[1] and type(place[0]) is Some else (place[0], place[1] + "[*]")
                  for place in spot.places]
        owner = spot.owner and (spot.owner[0], spot.owner[1] + "[*]")
        return spot.at(places, (type_[0], type_[1][1:]), file, owner, index)

    def _field(self, spot, name):
        struct = self.whole(spot.type, spot.file)
        found = struct and self.member(struct, name)
        if not struct and self._foreign(spot.type, spot.file) and any(place is not ELSEWHERE for place in spot.places):
            # Memory of this project that is used as a type from outside it.
            return Spot(spot.places, (("basic", "?"), ()), spot.file, spot.method, False,
                        "it is used here as a type that the project does not have")
        if not found:
            return None
        places = [place if place is ELSEWHERE else (place[0], f"{place[1]}.{name}") for place in spot.places]
        owner = spot.owner or (struct, "")
        return spot.at(places, found[0], found[1], (owner[0], f"{owner[1]}.{name}"), spot.index)

    def _deref(self, spot, depth):
        """Follow one pointer to what it can point at."""
        found = self._pointed(spot, depth)
        if found and spot.source and spot.source[0] in ("local", "global", "call"):
            found.parts = self.partial.get(self._source_key(spot.source), ())
        return found

    def _pointed(self, spot, depth):
        type_, file = self.plain(spot.type, spot.file)
        if type_[1][:1] != ("*",):
            if type_[1] or type_[0][0] == "struct":
                return None
            target = (("basic", "?"), ())
        else:
            target = (type_[0], type_[1][1:])
        source = spot.source
        struct = self._element(target, file)
        if source and source[0] == "address":
            inner = self._element(source[1].type, source[1].file)
            if inner and struct and self.tag(inner) == self.tag(struct) or not struct and not self._foreign(target, file):
                return source[1]
        homes = self.homes.get(id(struct), []) if struct else []
        doubt = self.elsewhere.get(id(struct)) if struct else None

        def made(places, method, sure=True, why=None, full=None):
            if struct:
                other = [place for place in places if place is not ELSEWHERE and self._differs(place, struct)]
                if other:
                    # Memory of another type, such as a buffer, that this code uses as this struct.
                    places = [place for place in places if place not in other or place[1] or type(place[0]) is Global]
                    places.append((self.some(struct, True), ""))
                elif ELSEWHERE in places:
                    # A local buffer or number that is used as this struct.
                    places = [place for place in places if place is not ELSEWHERE]
                    places.append((self.some(struct, False), ""))
            return Spot(places, target, file, method, sure, why, (struct, "") if struct else None, full=full)

        if source and source[0] == "address":
            return made(source[1].places, source[1].method, source[1].sure, source[1].why, True)
        known, full = [], False
        kind = source[0] if source else None
        parameter = kind == "local" and source[1].variables[source[2]][2] is not None
        if parameter and len(homes) == 1 and not doubt and not source[1].assigns.get(source[2]):
            # A parameter whose type has one global. Looking at each caller would not say more.
            return made(homes, "type")
        if kind in ("local", "global", "call"):
            known, full, certain = self._pointees(source, depth)
            if struct and len(known) > MAX_PLACES:
                # A helper that many objects go through. They all have this type.
                known, full = [place for place in known if type(place[0]) is Global][:MAX_PLACES], False
            if known and full:
                method = "join" if parameter or kind == "call" else "alias" if kind == "local" else "global-alias"
                return made(known, method, certain, None if certain else "this pointer is also set to something else", True)
        known = [place for place in known if place is not ELSEWHERE]
        if len(homes) == 1 and not doubt:
            return made(homes, "type")
        if known and not doubt and set(map(place_key, known)) == set(map(place_key, homes)):
            return made(known, "join", parameter, None if parameter else "this pointer is also set to something else", True)
        why = ("some callers pass something else" if parameter else
               "this pointer is also set to something that is not known")
        if struct:
            # It can be any object of its type. A question about one of them finds these uses by the type.
            some = self.some(struct, True), ""
            # An allocator's own type says nothing about what its memory is used for.
            known = [place for place in known if place != some and
                     (place[1] or type(place[0]) is Global or not self._differs(place, struct))]
            return made([*known, some], "join" if known else "type", not known, why if known else None, True)
        if known:
            return made(known, "join", False, why)
        return made([ELSEWHERE], "type", False, "unknown target")

    def _foreign(self, type_, path):
        """Whether this is a named type that no file of the project describes."""
        type_, path = self.plain(type_, path)
        return not type_[1] and (type_[0][0] == "name" or type_[0][0] == "struct" and self.struct(type_[0][1], path) is None)

    def _differs(self, place, struct):
        """Whether a place holds something else than this struct."""
        return self._holds(place) != self.tag(struct)

    def _holds(self, place):
        """The struct type at a place, or None."""
        key = place_key(place)
        if key not in self.placed:
            item, path = place
            found = item.struct if type(item) is Some else self._element(item.type, item.path)
            for name in path.replace("[*]", "").split(".")[1:]:
                field = found and self.member(found, name)
                found = self._element(field[0], field[1]) if field else None
            self.placed[key] = found and self.tag(found)
        return self.placed[key]

    def _pointees(self, source, depth):
        """What a variable or a call's result points at, worked out once for each.

        Return (places, whether these are all, whether it is certainly each of them for some caller).
        """
        key = self._source_key(source)
        if key in self.memo:
            if key in self.open or key in self.early:
                # A cycle. What reads this now does not see everything yet.
                first = min(self.open.get(key, len(self.open)), self.early.get(key, len(self.open)))
                self.needs[-1] = min(self.needs[-1], first)
            return self.memo[key]
        if depth >= MAX_FOLLOW:
            return [], False, False
        # Reached again while working it out: a cycle. Say "not sure" there, never more.
        self.memo[key] = [], False, False
        self.moving.append({})
        depth_here = self.open[key] = len(self.open)
        self.needs.append(depth_here)
        if source[0] == "global":
            found = self._targets_of_global(source[1], depth)
        elif source[0] == "call":
            found = self._joined([(function, [value for entry in function.returns for value in entry[0]])
                                  for function in source[1]], depth)
            if source[1] and "alloc" in source[1][0].name.lower() and found[0]:
                # A realloc gives back what it got, but it does not turn one caller's object into another's.
                got = {place_key(place) for function in source[1] for index, variable in enumerate(function.variables)
                       if variable[2] is not None and "*" in variable[1][1]
                       for place in self._pointees(("local", function, index), depth + 1)[0] if place is not ELSEWHERE}
                kept = [place for place in found[0] if place_key(place) not in got]
                if len(kept) < len(found[0]):
                    found = kept, False, False
        else:
            function, index = source[1], source[2]
            parameter = function.variables[index][2]
            values = [value for entry in function.assigns.get(index, ()) for value in entry[0]]
            if parameter is None:
                found = self._targets(function, values, depth)
            else:
                found = self._passed(function, parameter, depth)
                if values:
                    # What callers pass, or what the function puts there instead.
                    places, every, _ = self._targets(function, values, depth)
                    places = [*found[0], *(place for place in places if place not in found[0])]
                    found = places, found[1] and every, False
        self.memo[key] = found
        parts = frozenset(place for place, part in self.moving.pop().items() if part)
        if parts:
            self.partial[key] = parts
        del self.open[key]
        first = self.needs.pop()
        if first < depth_here:
            for other, value in self.early.items():
                if value >= depth_here:
                    self.early[other] = first       # it needed this one, and so what this one needs
            self.early[key] = first
            self.needs[-1] = min(self.needs[-1], first)
        else:
            # This one saw all. Those that needed it start again when they are asked for.
            while self.early and next(reversed(self.early.values())) >= depth_here:
                other, _ = self.early.popitem()
                self.again[other] += 1
                if self.again[other] <= MAX_AGAIN:
                    self.memo.pop(other)
                    self.partial.pop(other, None)
                else:
                    self.memo[other] = self.memo[other][0], False, False
        return found

    @staticmethod
    def _source_key(source):
        if source[0] == "call":
            return "call", source[1][0].name if source[1] else None, source[1][0].path if source[1] else None
        return source[0], *(id(part) if type(part) not in (int, str) else part for part in source[1:2]), *source[2:]

    def _targets(self, function, values, depth):
        """Resolve the values a pointer is set to. Return the same as `_pointees`."""
        places, every, sure = [], bool(values), True
        for value in values:
            spot = value and self.follow(function, value[1], depth + 1)
            if spot and value[0] == "=":
                type_, _ = self.plain(spot.type, spot.file)
                if type_[1] and type_[1][0][0] == "[":
                    spot = self._element_of(spot, None)
                elif self._turns(spot.source):
                    continue        # a cycle: this adds nothing to what the others say
                else:
                    spot = self._deref(spot, depth + 1)
            if not spot:
                every = False
                continue
            every = every and (spot.sure or spot.full)
            sure = sure and spot.sure
            for place in spot.places:
                if self.moving and (spot.part or spot.parts or place_key(place) in self.moving[-1]):
                    known = self.moving[-1]
                    key = place_key(place)
                    known[key] = (spot.part or key in spot.parts) and known.get(key, place not in places)
                if place not in places and (place is not ELSEWHERE or spot.sure):
                    places.append(place)
        return places, every, sure and (len(values) == 1 or len(places) == 1)

    def _turns(self, source):
        """Whether this is a pointer that is being worked out, with nothing known about it yet."""
        if not source or source[0] not in ("local", "global", "call"):
            return False
        key = self._source_key(source)
        first = self.open.get(key)
        if first is None and key in self.early and not self.memo[key][0] and self.memo[key][1]:
            first = self.early[key]
        if first is None:
            return False
        if self.needs:
            self.needs[-1] = min(self.needs[-1], first)
        return True

    def _joined(self, groups, depth):
        """The same for values from several functions, which one pointer can have in turn."""
        places, every, sure, some = [], True, True, 0
        for function, values in groups:
            if not values:
                continue
            some += 1
            found, whole, certain = self._targets(function, values, depth)
            places += [place for place in found if place not in places]
            every, sure = every and whole, sure and certain
        return places, every and some > 0, sure and (some == 1 or len(places) == 1)

    def _targets_of_global(self, item, depth):
        """What a file-scope pointer is ever set to, by its initializer and every assignment."""
        holder = source_c.Function(None, item.path, item.line)
        places, every, sure = self._joined([(holder, item.values), *self.stores.get(item.shown, [])], depth)
        # Code that has the pointer's own address can set it to anything.
        return places, every and item.shown not in self.taken, sure

    def _passed(self, function, parameter, depth):
        """What callers pass for one parameter. Each caller's object is a certain target."""
        places, every, sure, some = [], True, True, False
        for caller, call in self.callers.get((function.name, function.path), ()):
            some = True
            if parameter >= len(call.args):
                every = False
                continue
            values = call.args[parameter]
            if not values:
                continue
            if values == ((("=", (("local", self._own(function, parameter)), ()))),) and caller is function:
                continue        # recursion passes the same pointer on
            found, whole, certain = self._targets(caller, values, depth)
            places += [place for place in found if place not in places]
            every, sure = every and whole, sure and certain
            if len(places) > 4 * MAX_PLACES:
                every = False
                break
        if (function.name, function.path) in self.pointed_at:
            every = False
        return places, every and some, sure

    @staticmethod
    def _own(function, parameter):
        return next(i for i, variable in enumerate(function.variables) if variable[2] == parameter)

    # -- calls

    def everything(self):
        """Every function reading, and each file's initializers as a function with no name."""
        for facts in self.facts.values():
            yield from facts.functions
            yield from facts.outsides

    def _callers(self):
        self.callers, self.stores = {}, {}
        self.outside = {}       # name of a function without a body here -> [(function, call)]
        self.pointed_at = {}    # function -> {(path, line) that uses its address: the slots it goes to}
        self.taken = set()      # globals whose own address is used
        indirect = []
        for function in self.everything():
            for call in function.calls:
                if call.name:
                    local = self.callee(call.name, function.path)
                    for target in {(t.name, t.path) for t in local}:
                        self.callers.setdefault(target, []).append((function, call))
                    if not local and self.variable(call.name, function.path):
                        indirect.append((function, call, (("global", call.name), ())))
                    elif not local:
                        self.outside.setdefault(call.name, []).append((function, call))
                elif call.chain:
                    indirect.append((function, call, call.chain))
            for access in function.accesses:
                if access.kind in ("addr", "escape", "other") and access.chain[0][0] == "global" and not access.chain[1]:
                    item = self.variable(access.chain[0][1], function.path)
                    if item:
                        self.taken.add(item.shown)
            for chain, values, line in function.stores:
                if chain[0][0] == "global" and not chain[1]:
                    item = self.variable(chain[0][1], function.path)
                    if item:
                        self.stores.setdefault(item.shown, []).append((function, values))
        self._pointers(indirect)

    def _pointers(self, indirect):
        """Follow function pointers from where an address is used, through what they are kept in, to the calls."""
        flows = {}              # slot -> slots that its value also goes to. None is a place that is not followed.
        fields = {name for structs in self.structs.values() for struct in structs
                  for name, (type_, _, _) in struct["fields"].items() if self._callable(type_, struct["path"])}

        def kept(function, chain):
            """The slot of a value, if that can be a function pointer."""
            root, steps = chain
            names = [step[1] for step in steps if step[0] in (".", "->")]
            if names:
                return self._slot(function, chain) if names[-1] in fields else None
            if root[0] == "local":
                fits = self._callable(function.variables[root[1]][1], function.path) if root[1] < len(function.variables) else False
            elif root[0] == "global":
                item = self.variable(root[1], function.path)
                fits = item and self._callable(item.type, item.path)
            else:
                found = self.callee(root[1], function.path) if root[0] == "call" else ()
                fits = found and self._callable(found[0].type, found[0].path)
            return self._slot(function, chain) if fits else None

        def give(function, values, slot, line):
            for target in set(self._named(function, values)):
                self.pointed_at.setdefault(target, {}).setdefault((function.path, line), set()).add(slot)
            for value in values:
                if value:
                    known = kept(function, value[1])
                    if known and known != slot:
                        flows.setdefault(known, set()).add(slot)

        for function in self.everything():
            for call in function.calls:
                callees = self.callee(call.name, function.path) if call.name else ()
                for index, values in enumerate(call.args):
                    slots = {("local", f.path, f.name, self._own(f, index)) for f in callees if index < f.params}
                    for slot in slots or (None,):
                        give(function, values, slot, call.line)
            for index, entries in function.assigns.items():
                for values, _, line, _, _ in entries:
                    if any(values):
                        give(function, values, ("local", function.path, function.name, index), line)
            for chain, values, line in function.stores:
                if any(value and (value[1][0][0] != "global" or not value[1][1]) for value in values):
                    if any(True for _ in self._named(function, values)) or any(v and kept(function, v[1]) for v in values):
                        give(function, values, self._slot(function, chain), line)
            for values, _, line, _ in function.returns:
                give(function, values, ("result", function.name), line)
        for item in self.globals.values():
            for where, name, line in item.init:
                for target in {(t.name, t.path) for t in self.callee(name, item.path)}:
                    self.pointed_at.setdefault(target, {}).setdefault((item.path, line), set()).add(self._position(item, where))
        for function in self.everything():
            # Any other use of a function's name, such as a comparison.
            for access in function.accesses:
                root, steps = access.chain
                if root[0] == "global" and root[1] in self.functions and not steps and access.kind != "pass":
                    if self.variable(root[1], function.path) is None:
                        for target in {(t.name, t.path) for t in self.callee(root[1], function.path)}:
                            known = self.pointed_at.setdefault(target, {})
                            if not any((function.path, line) in known for line in range(access.line - 5, access.last + 1)):
                                known[function.path, access.line] = {None}
        calls = {}
        for function, call, chain in indirect:
            calls.setdefault(self._slot(function, chain), []).append((function, call))
        calls.pop(None, None)

        def reach(slots):
            seen, queue = set(slots), list(slots)
            while queue:
                for slot in flows.get(queue.pop(), ()):
                    if slot not in seen:
                        seen.add(slot)
                        queue.append(slot)
            return seen

        def order(edge):
            return edge[0].path, edge[1].line, edge[0].line, edge[1].name or "", str(edge[1].chain)

        leaks = self._leaks(fields) if self.pointed_at else {}
        self.indirect, self.open_uses = {}, {}
        ends = {}               # slots a function starts from -> (calls, whether nothing else can call it)
        answered = set()
        for target, places in self.pointed_at.items():
            for place, slots in places.items():
                key = frozenset(slots)
                if key not in ends:
                    seen = reach(key)
                    ends[key] = (sorted((edge for slot in seen for edge in calls.get(slot, ())), key=order), None not in seen,
                                 [leaks[slot] for slot in seen if slot in leaks])
                edges, whole, given = ends[key]
                self.indirect.setdefault(target, []).extend(edges)
                answered.update(id(call) for _, call in edges)
                if not edges or not whole:
                    self.open_uses.setdefault(target, []).append(place)
                self.open_uses.setdefault(target, []).extend(sorted(given)) if given else None
        self.indirect = {target: list({id(call): (function, call) for function, call in edges}.values())
                         for target, edges in self.indirect.items() if edges}
        self.open_calls = {(function.path, call.line) for function, call, _ in indirect if id(call) not in answered}

    def uses_of(self, name):
        """Where the address of a function from outside the project is used, as sorted [(path, line)]."""
        if name in self.functions or name in self.macros or name in self.enums:
            return []
        found = {(function.path, access.line) for function in self.everything() for access in function.accesses
                 if access.chain == (("global", name), ()) and self.variable(name, function.path) is None}
        found.update((item.path, line) for item in self.globals.values() for _, given, line in item.init if given == name)
        return sorted(found)

    def _leaks(self, fields):
        """Fields with a function pointer in objects that code outside the project gets: slot -> (path, line)."""
        found = {}

        def add(struct, place, depth=0):
            for name, (type_, _, _) in struct["fields"].items():
                if name in fields:
                    found.setdefault(("field", id(struct), name), place)
                type_, file = self.plain(type_, struct["path"])
                pointer = type_[1][:1] == ("*",)
                inner = self._element((type_[0], type_[1][pointer:]), file) if depth < MAX_NEST else None
                # Behind a pointer, only a table: a struct with little else than function pointers.
                if inner and (not pointer or 2 * len(fields & set(inner["fields"])) >= len(inner["fields"])):
                    add(inner, place, depth + 1)

        done = set()
        for function in self.everything():
            for access in function.accesses:
                if access.kind not in ("pass", "escape") or not access.callee or not self._outside(access.callee, function.path):
                    continue
                steps = access.chain[1][:-1] if access.kind == "pass" else access.chain[1]
                spot = self.follow(function, (access.chain[0], steps), MAX_FOLLOW)
                if not spot:
                    continue
                type_, file = self.plain(spot.type, spot.file)
                if access.kind == "pass":
                    if not type_[1]:
                        continue
                    type_ = type_[0], type_[1][1:]
                struct = self._element(type_, file)
                if struct and id(struct) not in done:
                    done.add(id(struct))
                    add(struct, (function.path, access.line))
        return found

    def _outside(self, name, path):
        """Whether a function is not part of this project, and what it does with a pointer is not known."""
        return not (name == POINTER or self.callee(name, path) or name in self.macros or RELEASES.search(name)
                    or any(name in names for names in (CLEARS, COPIES, READERS, PARSERS, WRITERS)))

    def _callable(self, type_, path):
        """Whether a value of this type can be a function pointer."""
        steps = self.plain(type_, path)[0][1]
        return "()" in steps

    def _named(self, function, values):
        for value in values:
            if value and value[1][0][0] == "global" and not value[1][1]:
                if self.variable(value[1][0][1], function.path) is None:
                    yield from {(t.name, t.path) for t in self.callee(value[1][0][1], function.path)}

    def _slot(self, function, chain):
        """The struct field or variable a function pointer is kept in."""
        root, steps = chain
        for field in range(len(steps) - 1, -1, -1):
            if steps[field][0] not in (".", "->", "#"):
                continue
            before = self.follow(function, (root, steps[:field]), MAX_FOLLOW)
            if before is None:
                return None
            type_, file = self.plain(before.type, before.file)
            if steps[field][0] == "#" and type_[1]:
                continue        # a place in an array
            struct = self._element((type_[0], type_[1][1:] if type_[1][:1] == ("*",) else type_[1]), file)
            name = steps[field][1]
            if struct and type(name) is int:
                name = next(itertools.islice(struct["fields"], name, None), None)
            return ("field", id(struct), name) if struct else None
        if any(step[0] == "()" for step in steps):
            return None
        if root[0] == "global":
            item = self.variable(root[1], function.path)
            return ("global", item.shown) if item else None
        if root[0] == "local":
            return "local", function.path, function.name, root[1]
        return ("result", root[1]) if root[0] == "call" else None

    def _position(self, item, where):
        type_, file, slot = item.type, item.path, ("global", item.shown)
        for at in where:
            type_, file = self.plain(type_, file)
            if type_[1] and type_[1][0][0] == "[":
                type_ = (type_[0], type_[1][1:])
                continue
            struct = self.whole(type_, file)
            if not struct:
                return slot
            names = [name for name in struct["fields"]]
            name = names[at] if type(at) is int and at < len(names) else str(at)[1:]
            found = self.member(struct, name)
            if not found:
                return slot
            slot = ("field", id(struct), name)
            type_, file = found[0], found[1]
        return slot

    def edges(self, key):
        """Calls that reach a function: (caller, call, whether through a pointer)."""
        seen = set()
        for found, pointer in ((self.callers, False), (self.indirect, True)):
            for caller, call in found.get(key, ()):
                mark = caller.path, caller.name, call.line, pointer
                if mark not in seen:
                    seen.add(mark)
                    yield caller, call, pointer

    def routes(self, key, limit=3, depth=12, budget=4_000, skip=lambda path: False, homes=(), strict=False, program=None):
        """Call chains from an entry point down to a function. Return (chains, whether all fit).

        Each step of a chain is ((name, file), place of the call to it, whether that goes through a pointer, the
        `#if` conditions of that call). If all chains fit, all are there. If not, those from the `main` of a program
        that has this function come first, by different callers, because the nearest entry is often a callback that few
        builds have. Callers in files that `skip` names are left out, and then the answer is not complete.
        Of several programs, those with all `homes` count, such as the file that defines the variable in question.
        With `strict`, there is no chain if the only ones go through a file of another program. With `program`, the file
        with its `main`, only chains in that program count, and there is none if it does not have this function.
        """
        skip = functools.cache(skip)        # asked about the same few files many thousand times
        programs = self.programs(key[1], skip, program)
        if program and not programs:
            return [], True
        chains, queue, complete = [], [((key, None, None, ()),)], True
        used, visited, cut = 0, {}, False
        while queue and len(chains) < limit and not cut:
            chain = queue.pop(0)
            top = chain[0][0]
            complete = complete and not self.hidden(top)
            used += 1
            if used > budget:
                cut = True
                break
            names = {hop[0] for hop in chain}
            if top[0] == "main" and len(chain) > 1:
                chains.append(chain)        # what calls main(), such as WinMain(), says nothing more
                continue
            above = [(caller, call, pointer) for caller, call, pointer in self.edges(top)
                     if caller.name and (caller.name, caller.path) not in names]
            if above:
                kept = [edge for edge in above if not skip(edge[0].path)]
                complete = complete and len(kept) == len(above)
                if not kept:
                    continue        # only left-out files call this, so it is no entry point
                above = kept
            if not above:
                chains.append(chain)
                continue
            if len(chain) >= depth:
                cut = True
                continue
            for caller, call, pointer in above:
                upper = (caller.name, caller.path)
                visited[upper] = visited.get(upper, 0) + 1
                if visited[upper] > limit:
                    cut = True
                    continue
                queue.append(((upper, None, None, ()), (top, f"{caller.path}:{call.line}", pointer, call.when), *chain[1:]))
        for known in (self.firm, programs):         # a program that has them in every build comes first
            fits = {main: files for main, files in programs.items() if known[main].issuperset(homes)}
            if fits:
                programs = fits
                break
        if program:
            strict, chains = True, [chain for chain in chains if chain[0][0][0] != "main" or chain[0][0][1] == program]
        if not cut and not queue:
            # A chain that starts in another program, or goes through its files, cannot happen.
            ranks = [self._fits(chain, programs) for chain in chains]
            order = {main: place for place, main in enumerate(self.ranked(programs))}
            fits = [chain for _, chain in sorted(zip(ranks, chains), key=lambda row: (
                row[0], row[1][0][0][0] != "main", order.get(row[1][0][0][1], len(order)), row[1][0][0][1] not in self.needs_of[3])) if _ < 2]
            return fits or ([] if strict else chains), complete and 2 not in ranks
        found = self._chosen(key, programs, limit, skip, program)
        for more in (chains, None):         # what the search above met by chance, and then whatever there is
            if more is None:
                more = [] if found else [chain for _, chain in self._nearest(key, None, skip)]
            if program:
                more = [chain for chain in more if chain[0][0][0] != "main" or chain[0][0][1] == program]
            for chain in sorted(more, key=lambda chain: self._fits(chain, programs)):
                if len(found) < limit and chain not in found and self._fits(chain, programs) < (2 if strict or found else 3):
                    found.append(chain)
        return found, False

    def _fits(self, chain, programs):
        """0 if a program has all of a chain, 1 if that is not known, 2 if a file on the way is only in other programs."""
        if not programs:
            return 0
        ranks, (start, first) = [2], chain[0][0]
        known = self._in_programs()
        if start == "main" and first not in programs and first not in self._worked_out():
            return 1                # one of so many that its program was not worked out
        for main, files in programs.items():
            if start != "main" or first == main:
                missing = {hop[0][1] for hop in chain} - files
                ranks.append(0 if not missing else 2 if missing & known else 1)
        return min(ranks)

    def _in_programs(self):
        """The files that some program is known to have. The others can be a plugin or start in another way.

        Programs of tests do not count. An answer must not depend on what was asked before.
        """
        if self.known is None:
            self.programs("", TESTS.search)
            self.known = set().union(*(self.linked[main] for main in [main for main in self.needs_of[2] if not TESTS.search(main)][:MAX_PROGRAMS]))
        return self.known

    def _worked_out(self):
        """The files with `main` whose program is worked out for a question, whatever was asked before."""
        if self.asked is None:
            mains = self.mains()
            self.asked = {*[main for main in mains if not TESTS.search(main)][:MAX_PROGRAMS], *mains[:MAX_PROGRAMS]}
        return self.asked

    def ranked(self, programs):
        """The files with `main` of some programs, with those first that people ask about first.

        Examples are programs too, but come last. Of the others the largest is usually the product, and small ones
        beside it are its clients and tools.
        """
        return sorted(programs, key=lambda main: (
            EXAMPLES.search(main) is not None, main not in self.needs_of[3], -len(programs[main]), main.count("/"), main))

    def _chosen(self, key, programs, limit, skip, program=None):
        """The chains that say most, if not all can be shown."""
        pool, found = [], []
        direct = [upper for upper in dict.fromkeys((caller.name, caller.path) for caller, _, _ in self.edges(key))
                  if upper[0] and upper != key][:8]
        ranked = self.ranked(programs)[:8]
        for main in ranked:
            for caller in (None, *direct):          # with None by any caller, because only some are looked at one by one
                if caller is None or caller[1] in programs[main]:
                    pool += [(EXAMPLES.search(main) is not None, *way) for way in self._nearest(key, programs[main], skip, main, caller)]
        while pool and len(found) < limit:
            callers, mains = {chain[-2][0] for chain in found}, {chain[0][0] for chain in found}
            best = min(pool, key=lambda way: (
                way[2][-2][0] in callers, way[2][0][0] in mains, way[0], bool(found) or way[2][0][0][1] != ranked[0], way[1]))
            pool.remove(best)
            if best[2] not in found:
                found.append(best[2])
        # Where nothing in the program calls it, such as a callback or a thread.
        for files in ([programs[main] for main in ranked] or [None]):
            if len(found) >= limit:
                break
            for _, chain in self._nearest(key, files, skip):
                # Above a main() there is only the system. An entry beside one that is shown already adds nothing.
                known = programs and any(hop[0][0] == "main" for hop in chain) or any(chain[1:] == other[1:] for other in found)
                if len(found) < limit and not known:
                    found.append(chain)
        # Last, through files that no program is known to have, such as a plugin or the code of another system.
        known = self._in_programs()
        for main in ranked:
            for start in (main, None) if len(found) < limit else ():
                for _, chain in self._nearest(key, programs[main], skip, start, known=known):
                    if program and chain[0][0][0] == "main" and chain[0][0][1] != program:
                        continue
                    if len(found) < limit and len(chain) > 1 and self._fits(chain, programs) == 1 and chain not in found:
                        found.append(chain)
        return found

    def _above(self, key):
        """What calls a function, as [(caller, length of that step, the step)], without calls that are no shorter.

        Kept, because each question about paths goes over the same calls many times.
        """
        if key not in self.above:
            shortest, self.above[key] = {}, []
            for caller, call, pointer in self.edges(key):
                upper = caller.name, caller.path
                if not caller.name or upper == key:
                    continue
                built = self.build.state(self, caller.path, call.when) if self.build else None
                step = 1 + (pointer is True) + (100 if built is False else 2 * bool(call.when) if built is None else 0)
                if step < shortest.get(upper, step + 1):
                    shortest[upper] = step
                    self.above[key].append((upper, step, (key, f"{caller.path}:{call.line}", pointer, call.when)))
        return self.above[key]

    def _nearest(self, key, files, skip, main=None, through=None, budget=4_000, known=None):
        """The shortest chain from `main`, or from each function that nothing calls, as [(length, chain)].

        A call that only some builds have, or that goes through a pointer, counts as longer. `files` is where the chain
        may go, and `through` the function that has to make the last call. With `known`, it may also go through files
        that are not in there. If every caller is in a circle, the one farthest up is taken for the start.
        """
        heap, below, done, ends = [(0, 0, key)], {key: None}, set(), []
        best, order = {key: 0}, itertools.count(1)
        while heap and len(done) < budget:
            length, _, top = heapq.heappop(heap)
            if top in done:
                continue
            done.add(top)
            if main and top == ("main", main):
                ends.append((length, top))
                break
            if top[0] == "main" and top != key:     # nothing in a program comes before its main()
                ends += [(length, top)] * (not main)
                continue
            called = left_out = False
            for upper, step, hop in self._above(top):
                called = True
                if skip(upper[1]) or files is not None and upper[1] not in files and (
                        known is None or upper[1] in known):
                    left_out = True
                    continue
                if upper in done or top == key and through and upper != through:
                    continue
                far = length + step
                if far < best.get(upper, far + 1):
                    best[upper], below[upper] = far, hop
                    heapq.heappush(heap, (far, next(order), upper))
            if not called and not left_out and not main:
                ends.append((length, top))
            last = length, top
        if not ends and not main and files is None and last[1] != key:
            ends.append(last)
        out = []
        for length, top in ends[:20]:
            chain = [(top, None, None, ())]
            while below[chain[-1][0]]:
                chain.append(below[chain[-1][0]])
            out.append((length, tuple(chain)))
        return out

    def mains(self):
        """The files that have the `main` of a program."""
        self.programs("", lambda path: True)
        return self.needs_of[2]

    def programs(self, path, skip=lambda path: False, only=None):
        """The programs that a file is linked into: {file with main: files of that program}. Empty if none is known.

        With `only`, just the program with this `main` is looked at.

        There is no build to ask. So this takes the file with `main` and, again and again, the files that define what
        the files so far use. If several define a name, one that is already there counts, then one next to `main`,
        then one next to the user.
        """
        if self.needs_of is None:
            needs = {}              # file -> {files that define one name: whether only some builds need it}
            homes = {}              # file -> functions that it alone may define in a program

            def some(place):
                """Whether only some builds have this, or have it in this form."""
                return bool(place.when) or any(macro.when for macro in self.macros.get(place.macro, ()))

            def need(user, definers, when=False, name=None):
                # A test often brings a stand-in for a real function, or for one that only a header from outside declares.
                if not TESTS.search(user):
                    known = name is None or any(not TESTS.search(item["path"]) for item in self.prototypes.get(name, ()))
                    definers = [path for path in definers if not TESTS.search(path)] or (definers if known else ())
                if definers and user not in definers:
                    known, definers = needs.setdefault(user, {}), frozenset(definers)
                    known[definers] = known.get(definers, True) and bool(when)

            for function in self.everything():
                if function.name and not function.static and not function.when and function.name not in self.weak:
                    homes.setdefault(function.path, set()).add(function.name)
                for call in function.calls:
                    if call.name and call.name != "main":
                        need(function.path, {target.path for target in self.callee(call.name, function.path)}, some(call), call.name)
                for access in function.accesses:
                    if access.chain[0][0] == "global":
                        item = self.variable(access.chain[0][1], function.path)
                        if item and item.declared and not item.static:
                            need(function.path, {item.path, *(path for path, _ in item.also)}, some(access))
            uses = {}
            for (name, target), places in self.pointed_at.items():
                for user, line in places:
                    uses.setdefault((user, line, name), set()).add(target)
            for (user, line, _), definers in uses.items():
                need(user, definers, self.sources[user].when_line(line))
            # A main() under #ifdef X_TEST belongs to no program that anybody ships.
            starts = [function for function in self.functions.get("main", ()) if not any(
                SELF_TEST.search(text) and "!" not in text for _, _, text in function.when)]
            mains = sorted({function.path for function in starts}, key=lambda path: (path.count("/"), path))
            # A file with one main() under an #if can also be linked into another program, in a build without it.
            # Two of them are usually the two sides of an #else.
            count = Counter(function.path for function in starts)
            alone = {function.path for function in starts if not function.when or count[function.path] > 1}
            self.needs_of = needs, homes, mains, alone, {}
        needs, homes, mains, alone, certain = self.needs_of
        found = {}
        for main in [main for main in mains if not skip(main)][:MAX_PROGRAMS] if only is None else [only]:
            if main not in self.linked:
                self.linked[main], self.firm[main] = self._linked(main, needs, homes, {other for other in alone if not TESTS.search(other)}, certain)
            if path in self.linked[main]:
                found[main] = self.linked[main]
        return found

    @staticmethod
    def _linked(main, needs, homes, mains, certain):
        others = mains - {main}

        def sure(path):
            """The files that come with this one in every build, because nothing else defines what they define."""
            if path not in certain:
                found, queue = {path}, [path]
                while queue:
                    for definers, some in needs.get(queue.pop(), {}).items():
                        if not some and len(definers) == 1 and not definers <= found:
                            found |= definers
                            queue += definers
                certain[path] = found
            return certain[path]

        def clash(files, new):
            """Whether these files would bring a second main() or a second definition of a function."""
            names = set().union(*(homes.get(path, ()) for path in files))
            if new & others or any(names & homes.get(path, set()) for path in new - files):
                return True
            # What only a file with another main() defines cannot be there either.
            return any(definers <= others for path in new - files for definers in needs.get(path, ()))

        def grow(files, start):
            """Add a file and all that it needs in every build."""
            files, queue, open_ = files | start, sorted(start), {}
            while queue or open_:
                while queue:
                    user = queue.pop()
                    for definers, some in needs.get(user, {}).items():
                        if some or definers & files:
                            continue
                        if len(definers) > 1:
                            open_.setdefault(definers, user)
                        elif not any(sure(path) & others for path in definers):
                            files |= definers
                            queue += definers
                if open_:
                    definers = min(open_, key=sorted)
                    user = open_.pop(definers)
                    if not definers & files:
                        near = nearest({path for path in definers if not sure(path) & others} or definers - others, user)
                        files |= near
                        queue += sorted(near)
            return files

        def nearest(definers, user):
            for home in (posixpath.dirname(main), posixpath.dirname(user)):
                near = {path for path in definers if posixpath.dirname(path) == home}
                if near:
                    return near
            return set(definers)

        files, refused, more = grow(set(), {main}), set(), True
        firm = files
        while more:
            more = False
            for user in sorted(files):
                for definers, some in needs.get(user, {}).items():
                    if not some or definers & files or definers in refused:
                        continue
                    # Code under #if can be there for another program. It is, if it brings a second main() or a second
                    # definition of a function along.
                    wider = grow(files, nearest(definers, user))
                    if clash(files, wider):
                        refused.add(definers)
                    else:
                        files, more = wider, True
        return files, firm

    def hidden(self, key):
        """Whether something may call this function where no call was found."""
        return bool(self.unfollowed(key))

    def unfollowed(self, key):
        """Lines that use this function in a way that was not followed to a call."""
        return [*self.loose.get(key[0], ()), *self.open_uses.get(key, ()), *self.spoken.get(key[0], ()),
                *self.foreign.get(key[0], ())]

    # -- rows

    def _rows(self):
        self.rows = {}          # field path -> [Row]
        self.typed = {}         # field path of a struct type -> (type text, declared path, declared line)
        self.keys = {}          # printed name -> {field path: (path, line)}
        self.by_function = {}
        self.runs, self.marks = {}, {}
        self.offsets = {}       # field path of a struct type -> {(path, line) of an offsetof}
        for path, facts in self.facts.items():
            for type_, steps, line in facts.offsets:
                struct = self._element(type_, path)
                if struct and steps:
                    full = ".".join((self.some(struct, True).shown, *(name for _, name in steps)))
                    self.offsets.setdefault(full, {})[path, line] = None
        # (name, whether it is a field) -> {(path, line): {reading of the function: every use explained}}
        self.seen = {}
        self.missed = {}        # field name -> {(path, first line): last line} of uses of an unknown object
        for number, function in enumerate(self.everything(), 1):
            server_state.step("Matching struct fields, function by function", number)
            self.counted = Counter()
            for access in function.accesses:
                self._row(function, access)
            for key, chain, line, when in function.keys:
                self._key(function, key, chain, line)
            yield

    def _row(self, function, access):
        root, steps = access.chain
        spot = self.follow(function, (root, steps[:-1]) if access.kind == "pass" else access.chain)
        if access.kind == "pass":
            if spot:
                # An array has its own access, because its name is its address.
                array = self.plain(spot.type, spot.file)[0][1][:1]
                spot = None if array and array[0][0] == "[" else self._step(spot, ("*", "all"), 0)
            # A pointer given to a call. What a function of this project does with it is followed there.
            if (spot is None or access.callee != POINTER and self.callee(access.callee, function.path)
                    or access.callee == POINTER and (function.path, access.line) not in self.open_calls
                    or access.callee in self.macros or RELEASES.search(access.callee)):
                return
        expr = spell_chain(function, access.chain)
        # Pointers on the way have an access of their own, but not what & names.
        names, at = [], len(steps) - 1
        while at >= 0:
            kind, below = steps[at][0], at - 1
            if kind in (".", "->"):
                names.append(((steps[at][1], True), at + 1))
            while below >= 0 and steps[below][0] in ("as", "+"):
                below -= 1
            if below >= 0 and steps[below][0] == "&":
                at = below
            elif kind not in (".", "[]", "&"):
                break
            at -= 1
        else:
            if root[0] == "global":
                names.append(((root[1], False), 0))

        def reached(spot):
            return (spot is not None and spot.type != (("basic", "?"), ())
                    and any(place is not ELSEWHERE for place in spot.places))

        whole = reached(spot)
        for name, end in names:
            clear = whole
            if not whole and end < len(steps) and steps[end][0] == "[]":
                # What a known pointer points at can be unknown. Its own read is listed. An array has none.
                held = self.follow(function, (root, steps[:end]))
                clear = reached(held) and self.plain(held.type, held.file)[0][1][:1] == ("*",)
            for line in range(access.line, access.last + 1):
                uses = self.seen.setdefault(name, {}).setdefault((function.path, line), {})
                uses[id(function)] = uses.get(id(function), True) and clear
            if name[1] and not clear:
                self.missed.setdefault(name[0], {})[function.path, access.line] = access.last
        if spot is None:
            return
        kind = access.kind
        type_, _ = self.plain(spot.type, spot.file)
        array = bool(type_[1]) and type_[1][0][0] == "["
        if kind == "pass":
            known = (CLEARS, COPIES, READERS, PARSERS, WRITERS)
            kind = "escape" if any(access.callee in names for names in known) else "given"
        elif kind == "load":
            if array or not type_[1]:
                return
            kind = "read"
        elif kind == "base":
            if array:
                return
            kind = "read"
        elif kind == "read" and array:
            kind = "escape" if access.callee else "addr"
        method = spot.method
        if method == "direct" and access.macro and not access.macro.startswith("#include"):
            method = "macro"
        mark = (function.path, access.offset, kind, expr, access.callee, access.arg, function.name, access.op,
                access.step, access.value)
        self.counted[mark] += 1
        mark = *mark, self.counted[mark]
        typed = self.some(spot.owner[0], True).shown + spot.owner[1] if spot.owner else None
        for place in spot.places:
            if place is ELSEWHERE:
                continue
            row = Row(place[0].shown + place[1], kind, method, spot.sure, spot.why, spot.index, access, function, expr)
            row.part = spot.part or place_key(place) in spot.parts
            row.shared = row.part and not spot.sure and len(spot.places) > MAX_BYTES
            if typed:
                row.typed = typed
                if row.field == typed:
                    row.sure, row.why = True, None      # whichever object it is, it has this type
            if type(place[0]) is Some:
                row.open = place[0].open
                if row.field not in self.typed:
                    self.typed[row.field] = spell(spot.type), *self._declared(place[0].struct, place[1])
            self._keep(row, mark)

    def _declared(self, struct, inner):
        """Where a field inside a struct is declared."""
        path, line = struct["path"], struct["line"]
        for name in inner.replace("[*]", "").split(".")[1:]:
            found = struct and self.member(struct, name)
            if not found:
                break
            path, line = found[1], found[2]
            struct = self._element(found[0], found[1])
        return path, line

    def _keep(self, row, mark):
        known = self.marks.setdefault((row.field, mark), row)
        if known is not row:
            if row.function is not known.function:
                known.others.append((row.access, row.function))
            return
        row.mark = mark
        if self.build:
            row.built = self.build.state(self, row.path, row.access.when)
        self.rows.setdefault(row.field, []).append(row)
        if row.kind != "given":
            self.by_function.setdefault((row.function.name, row.path), []).append(row)
        if row.kind in CHANGES and row.sure:
            self.runs.setdefault((id(row.function), row.access.run), []).append(row)

    def _key(self, function, key, chain, line):
        if chain[0][0] == "type":
            struct = self._element(chain[0][1], function.path)
            places = [(item, path + "".join("." + s[1] for s in chain[1])) for item, path in
                      self.homes.get(id(struct), ())] if struct else []
        else:
            spot = self.follow(function, chain)
            places = [place for place in spot.places if place is not ELSEWHERE] if spot else []
            for some, inner in [place for place in places if type(place[0]) is Some and place[0].open]:
                places += [(item, path + inner) for item, path in self.homes.get(id(some.struct), ())]
        for item, path in places:
            self.keys.setdefault(key, {}).setdefault(item.shown + path, (function.path, line))

    # -- effects

    def effect(self, row):
        """What passing a field's address does, when the called function is not in the project."""
        name, arg = row.access.callee, row.access.arg
        if row.kind != "escape":
            return None
        if name in CLEARS and arg == 0:
            return "clears"
        if name in COPIES:
            return "overwrites" if arg == 0 else "reads"
        if name in PARSERS and arg == 1:
            return "overwrites"
        if name in READERS or name in PARSERS:
            return "reads"
        if name and self.callee(name, row.path):
            return "followed"
        return "may change"

    def changes(self, row):
        return row.kind in CHANGES or row.kind == "other" or self.effect(row) in ("clears", "overwrites", "may change")

    def below(self, path):
        """The path of a field and those of everything inside it that has a use."""
        found = [path] if path in self.rows else []
        for prefix in (path + ".", path + "["):
            start = bisect.bisect_left(self.order, prefix)
            while start < len(self.order) and self.order[start].startswith(prefix):
                found.append(self.order[start])
                start += 1
        return found

    def _head(self, path):
        """Split a field path into its object, the struct type of that object, and the names below it."""
        parts = path.split(".")
        for size in range(1, len(parts) + 1):
            head = ".".join(parts[:size])
            item, struct = self.globals.get(head.replace("[*]", "")), self.tags.get(head)
            if item or struct:
                return head, struct or self._element(item.type, item.path), parts[size:]
        return path, None, []

    def aliases(self, path):
        """The same field as a part of any object of each struct type around it: (field path, struct)."""
        head, struct, parts = self._head(path)
        found = []
        for index in range(len(parts) + 1):
            if not struct:
                break
            found.append((".".join((self.some(struct, True).shown, *parts[index:])), struct))
            field = index < len(parts) and self.member(struct, parts[index].replace("[*]", ""))
            struct = self._element(field[0], field[1]) if field else None
        return found

    def doubt(self, struct):
        """Why a pointer to this type may or may not be one certain object."""
        homes = len(self.homes.get(id(struct), ()))
        why = "one global has this type" if homes == 1 else f"{homes} globals have this type"
        found = self.elsewhere.get(id(struct))
        return why + (f"; it is also {found}" if found else "")

    def inside(self, struct):
        """Every place inside another struct type where this one lives by value: (field path)."""
        if self.nested is None:
            self.nested = {}
            for structs in self.structs.values():
                for outer in structs:
                    if outer["fields"]:
                        self._nest(self.tag(outer), outer, outer, 0)
        return self.nested.get(id(struct), ())

    def _nest(self, path, struct, outer, depth):
        for name, (type_, _, _) in struct["fields"].items():
            type_, file = self.plain(type_, struct["path"])
            marks = 0
            while type_[1] and type_[1][0][0] == "[":
                marks += 1
                type_, file = self.plain((type_[0], type_[1][1:]), file)
            inner = self.whole(type_, file)
            if not inner or depth > MAX_NEST or inner is outer:
                continue
            if name[0] == "@":
                self._nest(path, inner, outer, depth + 1)
                continue
            self.tags.setdefault(self.tag(outer), outer)
            below = f"{path}.{name}" + "[*]" * marks
            self.nested.setdefault(id(inner), []).append(below)
            self._nest(below, inner, outer, depth + 1)

    # -- unions

    def overlaps(self, path):
        """Other members of a union that share memory with this field or with an object around it."""
        head, struct, parts = self._head(path)
        found = []
        for part in parts:
            name = part.replace("[*]", "")
            if not struct:
                break
            found += [f"{head}.{other}" for other in self._arms(struct, name)]
            field = self.member(struct, name)
            struct = self._element(field[0], field[1]) if field else None
            head += "." + part
        return found

    def _arms(self, struct, name, depth=0):
        """The names in a union that lie over this one. Those in one struct inside it lie side by side."""
        arms = []
        for key, value in struct["fields"].items():
            inner = self.whole(value[0], struct["path"]) if key[0] == "@" and depth < MAX_NEST else None
            arms.append((inner, self._flat(inner, depth) if inner else [key]))
        mine = next((arm for arm in arms if name in arm[1]), None)
        if mine is None:
            return []
        found = [other for arm in arms if arm is not mine for other in arm[1]] if struct["kind"] == "union" else []
        return found + (self._arms(mine[0], name, depth + 1) if mine[0] else [])

    def _flat(self, struct, depth):
        found = []
        for key, value in struct["fields"].items():
            inner = self.whole(value[0], struct["path"]) if key[0] == "@" and depth < MAX_NEST else None
            found += self._flat(inner, depth + 1) if inner else [] if key[0] == "@" else [key]
        return found

    # -- an address that is kept

    # With `typed`, an address in a pointer to a struct counts as followed, because uses are found by that type.

    def kept(self, function, chain, line, typed=False):
        """Whether an address taken here may live on where its uses are not followed."""
        moved = chain[0], chain[1] + (("+", 1),)
        for index, entries in function.assigns.items():
            if any(at == line and any(value and value[1] in (chain, moved) for value in values) for values, _, at, _, _ in entries):
                return self._passes_on(function, index, 0, typed)
        stored = [to for to, values, at in function.stores if at == line and any(v and v[1] in (chain, moved) for v in values)]
        return not (typed and stored and all(self._by_type(function, to) for to in stored))

    def _by_type(self, function, chain):
        """Whether this is a pointer to a struct, so that uses through it are found by its type."""
        spot = self.follow(function, chain, MAX_FOLLOW)
        return bool(spot) and self._aims(spot.type, spot.file)

    def _aims(self, type_, path):
        type_, path = self.plain(type_, path)
        while type_[1] and type_[1][0][0] == "[":
            type_, path = self.plain((type_[0], type_[1][1:]), path)
        return type_[1][:1] == ("*",) and self._element((type_[0], type_[1][1:]), path) is not None

    def _passes_on(self, function, index, depth, typed=False):
        """Whether a local pointer is stored, returned or given to code that may keep it."""
        key = id(function), index, typed
        if key in self.keepers:
            return self.keepers[key]
        if depth > MAX_NEST:
            return True
        self.keepers[key] = False       # reached again through a cycle: nothing new
        mine = ("local", index)
        array = function.variables[index][1][1][:1]
        array = bool(array) and array[0][0] == "["

        def uses(values):
            """Whether one of these is the pointer itself, and not something read through it."""
            for value in values:
                if value and value[1][0] == mine:
                    steps = value[1][1][array and value[1][1][:1] != () and value[1][1][0][0] == "[]":]
                    if value[0] == "&" or not any(step[0] in ("->", "*", "[]") for step in steps):
                        return True
            return False

        found = (any(uses(values) and not (typed and self._by_type(function, to)) for to, values, _ in function.stores)
                 or any(uses(values) for values, _, _, _ in function.returns)
                 and not (typed and function.type and self._aims(function.type, function.path))
                 or any(access.kind in ("addr", "escape", "other") and access.chain == (mine, ())
                        for access in function.accesses)
                 or any(uses(values) and self._passes_on(function, other, depth + 1, typed)
                        for other, entries in function.assigns.items() if other != index for values, *_ in entries)
                 or any(uses(values) and self.keeps(call.name, number, function.path, depth + 1, typed)
                        for call in function.calls for number, values in enumerate(call.args)))
        self.keepers[key] = found
        return found

    def keeps(self, name, argument, path, depth=0, typed=False):
        """Whether a function may keep the pointer it gets as one argument."""
        if name in CLEARS or name in COPIES or name in READERS or name in PARSERS:
            return False
        found = self.callee(name, path) if name else ()
        if not found:
            return True
        return any(argument >= function.params or self._passes_on(function, self._own(function, argument), depth, typed)
                   for function in found)

    # -- names that no answer accounts for

    def _mentions(self):
        """Prepare what `unexplained` needs, and find mentions of functions that are not understood."""
        server_state.step("Looking for uses that are not explained")
        self.order = sorted(self.rows)
        self.keepers, self.reached = {}, {}
        self.nested = None      # filled when it is first needed
        self._words()
        self.bodies, self.loose = {}, {}
        for macros in self.macros.values():
            for macro in macros:
                for word in {token[0] for token in macro.body}:
                    self.bodies.setdefault(word, []).append(macro)
        self.live = set()       # every word that code uses, macros that it expands included
        used = {}               # function name -> places that are understood
        for function in self.everything():
            for call in function.calls:
                if call.name in self.functions:
                    used.setdefault(call.name, set()).update((function.path, line) for line in range(call.line, call.last + 1))
            for access in function.accesses:
                root = access.chain[0]
                name = function.variables[root[1]][0] if root[0] == "local" else root[1]
                if type(name) is str and name in self.functions and access.kind not in ("other", "pass"):
                    used.setdefault(name, set()).update((function.path, line)
                                                        for line in range(access.line, access.last + 1))
        for (name, _), places in self.pointed_at.items():
            used.setdefault(name, set()).update(places)
        yield
        for path, source in self.sources.items():
            for kind, tokens, when, _ in source.items:
                if kind != "text" or self._dead(path, when):
                    continue
                self.live.update(token[0] for token in tokens)
                for index, token in enumerate(tokens):
                    name = token[0]
                    if name in self.functions and (index == 0 or tokens[index - 1][0] not in (".", "->", "struct", "union", "enum", "goto")):
                        if not self._understood(name, path, token[1], used.get(name, ())):
                            self.loose.setdefault(name, []).append((path, token[1]))
            yield
        queue = list(self.live)
        while queue:
            for macro in self.macros.get(queue.pop(), ()):
                new = {token[0] for token in macro.body} - self.live
                self.live |= new
                queue += new
        for name in self.functions:
            places = self._in_macros(name, lambda before: before not in (".", "->"))
            if places:
                self.loose.setdefault(name, []).extend(places)

    def _words(self):
        """Find names in assembler text, in lookups by name, and functions in files that are not plain C."""
        self.spoken, self.foreign = {}, {}

        def scan(tokens, path):
            assembler = False
            for index, token in enumerate(tokens):
                word = token[0]
                if word in ("asm", "__asm__", "__asm"):
                    assembler = True
                elif word in (";", "}"):
                    assembler = False
                elif word[-1:] == '"' and (assembler or any(before[0] in LOOKUPS for before in tokens[max(0, index - 6):index])):
                    for name in set(re.findall(r"[A-Za-z_]\w*", word)):
                        self.spoken.setdefault(name, {})[path, token[1]] = None

        for path, source in self.sources.items():
            for kind, tokens, when, _ in source.items:
                if kind == "text" and not self._dead(path, when):
                    scan(tokens, path)
            for macro in source.macros:
                scan([(token[0], macro.line) for token in macro.body], path)
        for path, text in self.other.items():
            for number, line in enumerate(text.split("\n"), 1):
                for name in set(re.findall(r"[A-Za-z_]\w*", line)):
                    if name in self.functions:
                        self.foreign.setdefault(name, {})[path, number] = None

    def _dead(self, path, when):
        """Whether no build can turn this code on, such as #if 0."""
        if not when:
            return False
        if path in self.facts:
            return when in self.facts[path].dead
        return source_c.reach(when, {}) is None

    def _understood(self, name, path, line, known):
        """Whether a line that spells a name is accounted for: resolved, a declaration, or dropped by a macro."""
        facts = self.facts.get(path)
        if facts is not None and line in facts.stuck:
            return False
        if (path, line) in known or (path, line) in self.named.get(name, ()):
            return True
        if any(place in known for place in self.inlined.get(path, ())):
            return True         # a file read in place has the line of its #include
        return facts is not None and line in facts.replaced and not any(a <= line <= b for a, b in facts.lost)

    def _in_macros(self, name, fits):
        """Definitions that spell a name but were never expanded, and uses of macros that could not be."""
        found = {}
        for macro in self.bodies.get(name, ()):
            words = [token[0] for token in macro.body]
            if name in (macro.params or ()) or macro.name == name:
                continue
            if not any(word == name and fits(words[at - 1] if at else "") for at, word in enumerate(words)):
                continue
            if macro.number not in self.expanded and macro.name in self.live and not (
                    macro.when and source_c.reach(macro.when, {}) is None):
                found[macro.path, macro.line] = None
        if self.unexpanded and name in self.bodies:
            if name not in self.reached:
                # Every macro that spells the name, itself or through another one.
                reach, queue = set(), [name]
                while queue:
                    for macro in self.bodies.get(queue.pop(), ()):
                        if macro.name not in reach:
                            reach.add(macro.name)
                            queue.append(macro.name)
                self.reached[name] = reach
            for path, line, macro in self.unexpanded:
                if macro in self.reached[name]:
                    found[path, line] = None
        return list(found)

    def unexplained(self, name, member=True):
        """Lines of code that spell a name but that no resolved use accounts for.

        `member` asks for a field. Otherwise it is a variable. Return the lines that use the
        name, and those that only give a field its first value by name.
        """
        first = {}
        if not member and name in self.typedefs:
            return [], []
        seen = self.seen.get((name, member), {})
        known = {place for place, uses in seen.items() if any(uses.values())}
        found = {}
        for path, source in self.sources.items():
            for tokens, index, when in source.find(name):
                if self._dead(path, when):
                    continue
                line = tokens[index][1]
                before = tokens[index - 1][0] if index else ""
                after = tokens[index + 1][0] if index + 1 < len(tokens) else ""
                start = index
                while start > 1 and tokens[start - 1][0] == ".":
                    start -= 2      # a nested designator, such as .a.b = 1
                if member and before == "." and tokens[max(0, start)][0] in ("{", ",", "]"):
                    if (path, line) not in known:
                        first[path, line] = None
                    continue
                if (before in (".", "->")) is not member or before in ("goto", "struct", "union", "enum"):
                    continue
                if not member and after == ":" and before in (";", "{", "}", ","):
                    continue
                lost = (path, line) in seen and (path, line) not in known
                if (lost or not self._understood(name, path, line, known)) and not measured(tokens, index):
                    found[path, line] = None
        for (path, line), last in self.missed.get(name, {}).items() if member else ():
            # A macro can make up the use, so that the line does not spell it.
            if (path, line) not in known and not any((path, at) in found for at in range(line, last + 1)):
                found[path, line] = None
        if found and not member:
            # A local variable or a function of the same name explains a line too.
            for path in {path for path, _ in found}:
                for function in self.facts[path].functions if path in self.facts else ():
                    own = {number for number, variable in enumerate(function.variables) if variable[0] == name}
                    for access in function.accesses if own else ():
                        if access.chain[0][0] == "local" and access.chain[0][1] in own:
                            for line in range(access.line, access.last + 1):
                                found.pop((path, line), None)
                    for call in function.calls:
                        if call.name == name:
                            for line in range(call.line, call.last + 1):
                                found.pop((path, line), None)
        found.update(dict.fromkeys(self._in_macros(name, lambda before: (before in (".", "->")) is member)))
        if not member:
            found.update(self.spoken.get(name, {}))
        return list(found), list(first)


def measured(tokens, index):
    """Whether this is inside sizeof(...), which reads nothing."""
    depth = 0
    for step in range(index - 1, max(-1, index - 40), -1):
        word = tokens[step][0]
        depth += {")": 1, "(": -1}.get(word, 0)
        if depth < 0:
            return step > 0 and tokens[step - 1][0] in source_c.SIZEOF
        if word in ";{}":
            break
    return False


def place_key(place):
    return place if place is ELSEWHERE else (place[0].shown, type(place[0]) is Some and place[0].open, place[1])


def tag(struct):
    """A struct type as people name it. One with no tag goes by its typedef, or by its place."""
    name = struct["name"]
    if name[0] == "@":
        name = struct.get("alias") or f"@{struct['path']}:{struct['line']}"
    return f"{struct['kind']} {name}"


def spell(type_):
    base, steps = type_
    name = base[1] if base[0] != "struct" else ("struct" if base[1][0] == "@" else f"struct {base[1]}")
    stars = "".join("*" for step in steps if step == "*")
    return name + (" " + stars if stars else "") + "".join(step for step in steps if step != "*")


def spell_chain(function, chain):
    root, steps = chain
    if root[0] == "local":
        text = function.variables[root[1]][0] or "?"
    elif root[0] == "call":
        text = f"{root[1]}()"
    else:
        text = root[1] if root[0] == "global" else f"({spell(root[1])})"
    for index, step in enumerate(steps):
        if step[0] == "[]":
            text += f"[{step[1]}]"
        elif step[0] in ("*", "&"):
            text = step[0] + text
            if index + 1 < len(steps):
                text = f"({text})"
        elif step[0] == "()":
            text += "()"
        elif step[0] not in ("as", "+"):
            text += step[0] + str(step[1])
    return text


# ---------------------------------------------------------------- an optional compile database


class Build:
    """What a compile database adds: include folders, and which branches a build turns on."""

    def __init__(self, text, paths):
        self.units = {}         # path -> [(defines, undefined, folders)]
        self.unmatched = 0
        ends = {}
        for path in paths:
            ends.setdefault(posixpath.basename(path), []).append(path)
        entries = json.loads(text)
        if type(entries) is not list:
            raise ValueError("not a list")
        for entry in entries:
            folder = str(entry.get("directory", ""))
            full = posixpath.normpath(posixpath.join(folder, str(entry["file"]).replace("\\", "/")))
            path = self._match(full, ends)
            if path is None:
                self.unmatched += 1
                continue
            root = full[:len(full) - len(path)]
            words = entry.get("arguments")
            words = list(map(str, words)) if type(words) is list else shlex.split(str(entry.get("command", "")))
            self.units.setdefault(path, []).append(self._flags(words, folder, root))
        self.known, self.names, self.gaps, self.opened = {}, {}, {}, {}
        self.inside = None      # files that other files include
        self.families = None
        self.guess = False      # take a name that nothing defines as undefined, to choose what to read first

    @staticmethod
    def _match(full, ends):
        found = [path for path in ends.get(posixpath.basename(full), ()) if ("/" + full).endswith("/" + path)]
        return max(found, key=len, default=None)

    @staticmethod
    def _flags(words, folder, root):
        defines, undefined, folders, closed = {}, set(), [], True
        index = 0
        if any(re.search(r"(?i)(?:^|[\\/])(?:clang-)?cl(?:\.exe)?$", word) for word in words[:2]):
            words = [re.sub(r"^/(?=[DUI])", "-", re.sub(r"^/FI", "-include", word)) for word in words]
        while index < len(words):
            word = words[index]
            if word[:1] == "@" or word.startswith(("-Wp,", "-Xpreprocessor", "--define", "--undefine", "-include", "-imacros", "--include", "--imacros")):
                closed = False      # more definitions come from a file that is not read
            for flag in ("-D", "-U", "-iquote", "-isystem", "-I"):
                if word.startswith(flag):
                    value = word[len(flag):]
                    if not value and index + 1 < len(words):
                        index += 1
                        value = words[index]
                    if flag == "-D":
                        name, _, text = value.partition("=")
                        defines[name] = text if "=" in value else "1"
                        undefined.discard(name)
                    elif flag == "-U":
                        undefined.add(value)
                        defines.pop(value, None)
                    else:
                        full = posixpath.normpath(posixpath.join(folder, value))
                        if (full + "/").startswith(root):
                            folders.append(full[len(root):])
                    break
            index += 1
        return defines, undefined, tuple(folders), closed

    def folders(self, path):
        units = self.units.get(path)
        return units[0][2] if units else ()

    def state(self, index, path, when):
        """True if a build includes this code, False if none does, None if that cannot be told."""
        if not path.endswith(".c"):
            return None
        if path not in self.units:
            if self.inside is None:
                self.inside = {target for targets in index.direct.values() for target in targets}
            return None if path in self.inside else False
        key = path, when
        if key not in self.known:
            states = [self._holds(index, path, when, unit, 0) for unit in self.units[path]]
            self.known[key] = True if True in states else None if None in states else False
        return self.known[key]

    def truths(self, index, path):
        """What the first build of a file says about every name its #if lines and macros depend on."""
        if path not in self.units:
            return None
        whens = {item[2] for item in index.sources[path].items if item[2]}
        for other in index.closure[path]:
            whens |= index.whens[other]
        known = {}
        self.guess = True
        for name in {name for when in whens for name in source_c.atoms(when)}:
            value = self._truth(index, path, ("atom", name), self.units[path][0], 0)
            if value is not None:
                known[name] = value
        self.guess = False
        return known

    def _holds(self, index, path, when, unit, depth):
        result = True
        for tree, want, _ in when:
            value = self._truth(index, path, tree, unit, depth)
            if value is None:
                result = None
            elif value is not want:
                return False
        return result

    def _truth(self, index, path, tree, unit, depth):
        if type(tree) is bool:
            return tree
        if tree[0] == "atom":
            if "\0" in tree[1]:
                return None         # the file changes this name on the way
            if tree[1].startswith("D:"):
                return self._defined(index, path, tree[1][2:], unit, depth)[0]
            if source_c.WORD.match(tree[1]) and depth <= 8:
                text = self._defined(index, path, tree[1], unit, depth)[1]
                words = source_c.words(text) if text and re.search(r"&&|\|\||!", text) else ()
                if words:
                    # A name that stands for a whole condition, such as (HAVE_A || HAVE_B).
                    return self._truth(index, path, source_c.condition(words), unit, depth + 1)
            value = self._value(index, path, tree[1], unit, depth)
            return None if value is None else bool(value)
        if tree[0] == "not":
            value = self._truth(index, path, tree[1], unit, depth)
            return None if value is None else not value
        left, right = (self._truth(index, path, part, unit, depth) for part in tree[1:])
        stop = tree[0] == "or"
        if left is stop or right is stop:
            return stop
        return None if left is None or right is None else not stop

    def _defined(self, index, path, name, unit, depth):
        """Return (whether a name is defined, its text)."""
        key = self.guess, id(unit), path, name
        if key not in self.names:
            self.names[key] = None, None        # a definition that depends on itself
            self.names[key] = self._look(index, path, name, unit, depth)
        return self.names[key]

    def _look(self, index, path, name, unit, depth):
        defines, undefined, _, closed = unit
        if not self.guess and any(name in index.sources[other].undefs for other in index.closure[path]):
            return None, None
        if name in defines:
            return True, defines[name]
        if name in undefined and name not in index.macros:
            return False, None
        found, unsure, maybe = {True: [], False: []}, False, False
        for macro in index.macros.get(name, ()):
            if macro.path in index.closure[path] and depth < 8:
                when = [(source_c.without(tree, name), want, text) for tree, want, text in macro.when]
                state = self._holds(index, path, when, unit, depth + 1)
                default = any(part[0] != own[0] for part, own in zip(when, macro.when))
                if state and not default and not self.guess and macro.path == path and (
                        index.sources[path].tests.get(name, macro.line) < macro.line):
                    return None, None       # an #if above the definition asks for it
                if state:
                    found[default].append(" ".join(token[0] for token in macro.body))
                unsure = unsure or state is None and not default
                maybe = maybe or state is None
        # A definition under "if not defined" is a default. Any other one comes before it.
        found = found[False] or [] if found[False] or unsure else found[True]
        if found:
            return True, found[0] if len(set(found)) == 1 and not unsure else None
        # Compilers, system headers and generated headers define names the project does not.
        if not self.guess and (not closed or name in ("linux", "unix", "i386")):
            return None, None
        if (maybe or self._foreign(index, path, name) or name.startswith("_")
                or self._incomplete(index, path, name, unit, depth)):
            return None, None
        return False, None

    def _foreign(self, index, path, name):
        """Whether a system header could define a name that the project defines nowhere."""
        if self.guess or name in index.macros or index.system.isdisjoint(index.closure[path]):
            return False
        if self.families is None:
            self.families = Counter(other.split("_")[0] for other in index.macros)
        family = name.split("_")[0]
        if family in SYSTEM_FAMILIES or self.families[family] < 5:
            return True
        # A library that has its own headers, such as OPENSSL_ from <openssl/ssl.h>.
        return len(family) > 2 and any(family.lower() in header.lower() for header in index.headers)

    def _incomplete(self, index, path, name, unit, depth):
        """Whether this file includes a header, missing from the repository, that could define a name."""
        if path not in self.gaps:
            whens = {when for other in index.closure[path] for _, _, when in index.missing.get(other, ())}
            self.gaps[path] = [(when, {atom.removeprefix("D:") for atom in source_c.atoms(when)})
                               for when in sorted(whens, key=len)]
        for when, names in self.gaps[path]:
            if not when:
                return True
            if name in names:
                state = self._holds(index, path, [(source_c.without(tree, name), want, text) for tree, want, text in when],
                                    unit, depth + 1)
            else:
                key = self.guess, id(unit), path, when
                if key not in self.opened:
                    self.opened[key] = None     # a condition that depends on itself stays open
                    self.opened[key] = self._holds(index, path, when, unit, depth + 1)
                state = self.opened[key]
            if state is not False:
                return True
        return False

    def _value(self, index, path, text, unit, depth):
        if depth > 8:
            return None

        def replace(match):
            state, value = self._defined(index, path, match[0], unit, depth)
            if state is False:
                return "0"
            number = self._value(index, path, value, unit, depth + 1) if value else None
            if number is None:
                raise ValueError(match[0])
            return str(number)

        if re.search(r"\d[lL]*[uU]", text) and re.search(r"[-~]", text):
            return None             # unsigned arithmetic wraps around
        try:
            text = re.sub(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\b", lambda m: str(source_c.number(m[1])), text)
            return arithmetic(re.sub(r"[A-Za-z_]\w*", replace, text))
        except (ValueError, SyntaxError, TypeError, ZeroDivisionError, RecursionError, MemoryError):
            return None


# First parts of names that system headers define and projects often share.
SYSTEM_FAMILIES = frozenset("AF CLOCK E EPOLL EVFILT F FD FIONREAD IFF INADDR INT IP IPPROTO IPV6 LLONG LONG MAP MSG "
                            "O PATH PF POLL PTHREAD RLIMIT S SA SCHED SIG SIZE SO SOCK SSIZE SYS TCP UDP UINT ULLONG "
                            "ULONG WCHAR WIN32".split())


# Folders of tests. How a test reaches a function says little about the product, so product code goes first.
TESTS = re.compile(r"(?:^|/)(?:tests?|unit[-_]?tests?|fuzz(?:ing)?)/")
SELF_TEST = re.compile(r"(?i)(?:^|[^a-z])(?:self|unit)?(?:tests?|testing|main|demo|examples?|bench(?:mark)?)(?:$|[^a-z])")
EXAMPLES = re.compile(r"(?:^|/)(?:(?:examples?|samples?|demos?|contrib|docs?)/|(?:example|demo)[^/]*\.c$)")


def divided(one, two):
    """Division as C does it, toward zero."""
    return abs(one) // abs(two) * (1 if (one < 0) == (two < 0) else -1)


OPERATIONS = {
    ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b,
    ast.FloorDiv: lambda a, b: divided(a, b), ast.Mod: lambda a, b: a - b * divided(a, b), ast.BitAnd: lambda a, b: a & b,
    ast.BitOr: lambda a, b: a | b, ast.BitXor: lambda a, b: a ^ b, ast.Lt: lambda a, b: a < b,
    ast.Gt: lambda a, b: a > b, ast.LtE: lambda a, b: a <= b, ast.GtE: lambda a, b: a >= b,
    ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b,
}


def arithmetic(text):
    """Evaluate a preprocessor comparison of whole numbers. Never runs code."""
    if len(text) > 500:
        raise ValueError("long")

    def value(node):
        if isinstance(node, ast.Expression):
            return value(node.body)
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd, ast.Invert)):
            inner = value(node.operand)
            return -inner if isinstance(node.op, ast.USub) else ~inner if isinstance(node.op, ast.Invert) else inner
        if isinstance(node, ast.BinOp) and type(node.op) in OPERATIONS:
            return OPERATIONS[type(node.op)](value(node.left), value(node.right))
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in OPERATIONS:
            return int(OPERATIONS[type(node.ops[0])](value(node.left), value(node.comparators[0])))
        raise ValueError("operator")

    return value(ast.parse(text.replace("/", "//").strip(), mode="eval"))
