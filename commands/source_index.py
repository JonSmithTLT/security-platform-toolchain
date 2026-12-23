"""Join what each C file says into one picture of a project: fields, pointers, calls and conditions."""

import ast
import bisect
import json
import posixpath
import re
import shlex
from collections import Counter

from commands import source_c


C_FILES = (".c", ".h")
TEXTUAL = (".def", ".inc", ".tbl", ".x")
OTHER_C = (".c.in", ".h.in", ".y", ".yy", ".l", ".ll", ".rl", ".cu", ".H", ".cc", ".cpp", ".cxx", ".c++", ".C", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".inl", ".m", ".mm")
CHANGES = frozenset(("write", "rmw"))
CLEARS = frozenset("memset bzero explicit_bzero __builtin_memset".split())
COPIES = frozenset("memcpy memmove strcpy strncpy strlcpy strcat strncat strlcat sprintf snprintf vsnprintf "
                   "__builtin_memcpy __builtin_memmove".split())
READERS = frozenset("printf fprintf dprintf syslog puts fputs strlen strcmp strncmp strcasecmp strncasecmp memcmp "
                    "write send sendto fwrite strchr strrchr strstr atoi free".split())
PARSERS = frozenset("strtol strtoul strtoll strtoull strtod strtof strtold strtoimax strtoumax".split())
MAX_FIELDS = 400_000
MAX_NEST = 10
MAX_FOLLOW = 60
ELSEWHERE = "elsewhere"     # a local or heap object, so not a global


class Global:
    __slots__ = ("name", "type", "path", "line", "static", "shown", "values", "init", "declared")

    def __init__(self, variable):
        self.name, self.type, self.path, self.line = variable.name, variable.type, variable.path, variable.line
        self.static, self.values, self.init = variable.static, list(variable.values), variable.init
        self.shown, self.declared = variable.name, not variable.extern


class Row:
    """One resolved use of one field."""

    __slots__ = ("field", "kind", "method", "sure", "why", "index", "access", "function", "path", "expr", "built",
                 "mark", "others")

    def __init__(self, field, kind, method, sure, why, index, access, function, expr):
        self.field, self.kind, self.method, self.sure, self.why = field, kind, method, sure, why
        self.index, self.access, self.function, self.expr = index, access, function, expr
        self.path, self.built = function.path, None
        self.mark = None        # tells one use from another, whatever field it can mean
        self.others = []        # (access, function) of the same use, read with other #if branches on

    @property
    def line(self):
        return self.access.line


class Spot:
    """Where a chain leads so far: the objects it can be, and the type there.

    `sure` means that it is each of these places. `full` means that it can be no other place.
    """

    __slots__ = ("places", "type", "file", "method", "sure", "why", "owner", "index", "source", "full")

    def __init__(self, places, type_, file, method="direct", sure=True, why=None, owner=None, index=None, source=None,
                 full=None):
        self.places, self.type, self.file, self.method = places, type_, file, method
        self.sure, self.why, self.owner, self.index, self.source = sure, why, owner, index, source
        self.full = sure if full is None else full

    def at(self, places, type_, file, owner=None, index=None, source=None):
        """The same certainty at another place."""
        return Spot(places, type_, file, self.method, self.sure, self.why, owner, index, source, self.full)


class Index:
    def __init__(self, texts, build=None, wait=True):
        """`texts` maps each path to its text. `build` is a parsed compile database, or None.

        Without `wait`, nothing is read yet: go through `work` to the end, in as many parts as needed.
        """
        self.texts, self.build = texts, build
        self.other = {path: text for path, text in texts.items() if path.endswith(OTHER_C)}
        self.work = self._work()
        if wait:
            for _ in self.work:
                pass

    def _work(self):
        self.sources, self.unread = {}, []
        for path, text in self.texts.items():
            if path.endswith(C_FILES + TEXTUAL):
                try:
                    self.sources[path] = source_c.Source(path, text)
                except Exception:       # whatever is wrong with one file, the others still count
                    self.sources[path] = source_c.Source(path, "")
                    self.unread.append(path)
                yield
        self.includes = source_c.Includes(set(self.sources))
        self.missing, self.system = {}, set()
        self._closures()
        self._macros()
        typedefs = {name for source in self.sources.values() for name in source.typedefs}
        self.facts = {}
        for path, source in self.sources.items():
            if path.endswith(C_FILES):
                try:
                    self.facts[path] = source_c.read(source, self._macro_lookup(path), self._resolver, typedefs,
                                                     self.build.truths(self, path) if self.build else None)
                except Exception:
                    # One absurd file must not take the answer about all others away.
                    self.facts[path] = source_c.Facts(path)
                    self.unread.append(path)
                if self.facts[path].over and path not in self.unread:
                    self.unread.append(path)
                yield
        self._names()
        self._instances()
        yield
        self._callers()
        yield
        self._conversions()
        yield
        yield from self._rows()
        yield from self._mentions()

    # -- files and macros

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
        self.direct, self.closure = direct, {}
        for path in direct:
            seen, queue = {path}, [path]
            while queue:
                for target in direct[queue.pop()]:
                    if target not in seen:
                        seen.add(target)
                        queue.append(target)
            self.closure[path] = seen

    def _macros(self):
        self.macros, self.defined = {}, set()
        self.whens = {path: {macro.when for macro in source.macros if macro.when}
                      for path, source in self.sources.items()}
        for source in self.sources.values():
            self.defined |= source.defined
            for macro in source.macros:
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
                if known[name] and name in self.defined:
                    # The project also has a function of this name. Read the code both ways, and
                    # start from the name as written if the macro only renames it.
                    known[name].insert(len(known[name]) if known[name][0].params is not None else 0, None)
            return known[name]

        return lookup

    # -- names

    def _names(self):
        self.structs, self.typedefs, self.functions, self.prototypes = {}, {}, {}, {}
        self.enums, self.chosen = {}, {}
        self.named = {}         # name -> {(path, line) that declares something with this name}
        self.expanded, self.inlined, self.unexpanded = set(), {}, []
        shared, private = {}, {}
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
        self.globals, self.memo = {}, {}
        self.shared, self.private = {}, {}
        for name, found in shared.items():
            # Definitions first. One with a value or a size says more.
            found.sort(key=lambda v: (v.extern, not v.values, "[]" in v.type[1], v.path))
            item = Global(found[0])
            for other in found[1:]:
                item.values += other.values
            self.shared[name] = item
        for key, found in private.items():
            found.sort(key=lambda v: not v.values)
            self.private[key] = Global(found[0])
        names = {}
        for item in [*self.shared.values(), *self.private.values()]:
            names.setdefault(item.name, []).append(item)
        for name, items in names.items():
            for item in items:
                item.shown = name if len(items) == 1 or not item.static else f"{name}@{item.path}"
                self.globals[item.shown] = item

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
        found = self.private.get((name, path))
        if found is None:
            for other in self.closure.get(path, ()):
                if (name, other) in self.private:
                    return self.private[name, other]
            found = self.shared.get(name)
        return found

    def callee(self, name, path):
        """Every reading of the function a file means by this name."""
        found = self.functions.get(name, ())
        if len(found) < 2:
            return found
        own = [f for f in found if f.path == path]
        if own:
            return own
        near = [f for f in found if f.path in self.closure.get(path, ())]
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
                    if call.name and "alloc" in call.name.lower():
                        self._allocated(function, call)

    def _element(self, type_, path):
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
        if root[0] == "local":
            if root[1] >= len(function.variables):
                return None
            _, type_, _, _ = function.variables[root[1]]
            spot = Spot([ELSEWHERE], type_, path, source=("local", function, root[1]))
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
            spot = Spot([ELSEWHERE], type_, file, source=("call", found))
        else:
            spot = Spot([ELSEWHERE], root[1], path, source=("cast",))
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
            return spot.at(spot.places, step[1], spot.file, None, spot.index, source)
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
                spot = self._deref(spot, depth)
            return spot if spot is None or kind == "*" else self._field(spot, step[1])
        if kind == "[]":
            type_, _ = self.plain(spot.type, spot.file)
            if type_[1] and type_[1][0] == "*":
                spot = self._deref(spot, depth)
                if spot:
                    spot.index = step[1]
                return spot
            return self._element_of(spot, step[1])
        return self._field(spot, step[1])

    def _element_of(self, spot, index):
        type_, file = self.plain(spot.type, spot.file)
        if not type_[1]:
            return None
        places = [place if place is ELSEWHERE else (place[0], place[1] + "[*]") for place in spot.places]
        owner = spot.owner and (spot.owner[0], spot.owner[1] + "[*]")
        return spot.at(places, (type_[0], type_[1][1:]), file, owner, index)

    def _field(self, spot, name):
        struct = self.whole(spot.type, spot.file)
        found = struct and self.member(struct, name)
        if not found:
            return None
        places = [place if place is ELSEWHERE else (place[0], f"{place[1]}.{name}") for place in spot.places]
        owner = spot.owner or (struct, "")
        return spot.at(places, found[0], found[1], (owner[0], f"{owner[1]}.{name}"), spot.index)

    def _deref(self, spot, depth):
        """Follow one pointer to what it can point at."""
        type_, file = self.plain(spot.type, spot.file)
        if type_[1][:1] != ("*",):
            if type_[1] or type_[0][0] == "struct":
                return None
            target = (("basic", "?"), ())
        else:
            target = (type_[0], type_[1][1:])
        source = spot.source
        if source and source[0] == "address":
            return source[1]
        struct = self._element(target, file)
        homes = self.homes.get(id(struct), []) if struct else []
        doubt = self.elsewhere.get(id(struct)) if struct else None

        def made(places, method, sure=True, why=None, full=None):
            return Spot(places, target, file, method, sure, why, (struct, "") if struct else None, full=full)

        known, full = [], False
        kind = source[0] if source else None
        parameter = kind == "local" and source[1].variables[source[2]][2] is not None
        if parameter and len(homes) == 1 and not doubt and not source[1].assigns.get(source[2]):
            # A parameter whose type has one global. Looking at each caller would not say more.
            return made(homes, "type")
        if kind in ("local", "global", "call"):
            known, full, certain = self._pointees(source, depth)
            if known and full:
                method = "join" if parameter or kind == "call" else "alias" if kind == "local" else "global-alias"
                return made(known, method, certain, None if certain else "this pointer is also set to something else", True)
        known = [place for place in known if place is not ELSEWHERE]
        if len(homes) == 1 and not doubt:
            return made(homes, "type")
        if known and not doubt and set(map(place_key, known)) == set(map(place_key, homes)):
            return made(known, "join", parameter, None if parameter else "this pointer is also set to something else", True)
        if homes:
            why = f"{len(homes)} globals have this type" if len(homes) > 1 else "one global has this type"
            if doubt:
                why += f"; it is also {doubt}"
            # Call sites that name an object are certain. The rest of the list stays open.
            return made(homes, "type", False, why)
        if known:
            return made(known, "join", False, "some callers pass something else" if parameter else
                        "this pointer is also set to something that is not known")
        return made([ELSEWHERE], "type", False, "no global has this type" if struct else "unknown target")

    def _pointees(self, source, depth):
        """What a variable or a call's result points at, worked out once for each.

        Return (places, whether these are all, whether it is certainly each of them for some caller).
        """
        key = source[0], *(id(part) if type(part) not in (int, str) else part for part in source[1:2]), *source[2:]
        if source[0] == "call":
            key = "call", source[1][0].name if source[1] else None, source[1][0].path if source[1] else None
        if key in self.memo:
            return self.memo[key]
        if depth >= MAX_FOLLOW:
            return [], False, False
        # Reached again while working it out: a cycle. Say "not sure" there, never more.
        self.memo[key] = [], False, False
        if source[0] == "global":
            found = self._targets_of_global(source[1], depth)
        elif source[0] == "call":
            found = self._joined([(function, [value for entry in function.returns for value in entry[0]])
                                  for function in source[1]], depth)
        else:
            function, index = source[1], source[2]
            parameter = function.variables[index][2]
            values = [value for entry in function.assigns.get(index, ()) for value in entry[0]]
            if parameter is None:
                found = self._targets(function, values, depth)
            elif values:
                found = [], False, False
            else:
                found = self._passed(function, parameter, depth)
        self.memo[key] = found
        return found

    def _targets(self, function, values, depth):
        """Resolve the values a pointer is set to. Return the same as `_pointees`."""
        places, every, sure = [], bool(values), True
        for value in values:
            spot = value and self.follow(function, value[1], depth + 1)
            if spot and value[0] == "=":
                type_, _ = self.plain(spot.type, spot.file)
                if type_[1] and type_[1][0][0] == "[":
                    spot = self._element_of(spot, None)
                else:
                    spot = self._deref(spot, depth + 1)
            if not spot or not (spot.sure or spot.full):
                every = False
                continue
            sure = sure and spot.sure
            for place in spot.places:
                if place not in places:
                    places.append(place)
        return places, every, sure and (len(values) == 1 or len(places) == 1)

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
        self.callers, self.stores, self.pointed_at = {}, {}, {}
        self.taken = set()      # globals whose own address is used
        self.valued = {}        # function name -> {(path, line) that uses its address}
        slots, indirect = {}, []
        for function in self.everything():
            for call in function.calls:
                if call.name:
                    local = self.callee(call.name, function.path)
                    for target in {(t.name, t.path) for t in local}:
                        self.callers.setdefault(target, []).append((function, call))
                    if not local and self.variable(call.name, function.path):
                        indirect.append((function, call, (("global", call.name), ())))
                elif call.chain:
                    indirect.append((function, call, call.chain))
            for access in function.accesses:
                if access.kind in ("addr", "escape", "other") and access.chain[0][0] == "global" and not access.chain[1]:
                    item = self.variable(access.chain[0][1], function.path)
                    if item:
                        self.taken.add(item.shown)
            for entries in function.assigns.values():
                for values, _, line, _, _ in entries:
                    for name, _ in self._named(function, values):
                        self.valued.setdefault(name, set()).add((function.path, line))
            for chain, values, line in function.stores:
                if chain[0][0] == "global" and not chain[1]:
                    item = self.variable(chain[0][1], function.path)
                    if item:
                        self.stores.setdefault(item.shown, []).append((function, values))
        passed = {}
        for function in self.everything():
            for call in function.calls:
                for index, values in enumerate(call.args):
                    for target in self._named(function, values):
                        self.pointed_at.setdefault(target, []).append((function.path, call.line))
                        for callee in {(t.name, t.path) for t in self.callee(call.name, function.path)} if call.name else ():
                            passed.setdefault((callee, index), set()).add(target)
        for function in self.everything():
            for chain, values, line in function.stores:
                targets = set(self._named(function, values))
                for value in values:
                    if value and value[1][0][0] == "local" and not value[1][1]:
                        parameter = function.variables[value[1][0][1]][2]
                        targets |= passed.get(((function.name, function.path), parameter), set())
                if targets:
                    slot = self._slot(function, chain)
                    for target in targets:
                        self.pointed_at.setdefault(target, []).append((function.path, line))
                        slots.setdefault(slot, set()).add(target)
        for item in self.globals.values():
            for where, name, line in item.init:
                for target in {(t.name, t.path) for t in self.callee(name, item.path)}:
                    self.pointed_at.setdefault(target, []).append((item.path, line))
                    slots.setdefault(self._position(item, where), set()).add(target)
        self.indirect = {}
        self.open_calls = []
        for function, call, chain in indirect:
            targets = slots.get(self._slot(function, chain), set())
            if chain[0][0] == "local" and not chain[1]:
                parameter = function.variables[chain[0][1]][2]
                if parameter is not None:
                    targets = targets | passed.get(((function.name, function.path), parameter), set())
                for entry in function.assigns.get(chain[0][1], ()):
                    targets = targets | set(self._named(function, entry[0]))
                    for value in entry[0]:
                        if value:
                            targets = targets | slots.get(self._slot(function, value[1]), set())
            for target in targets:
                self.indirect.setdefault(target, []).append((function, call))
            if not targets:
                self.open_calls.append((function.path, call.line))

    def _named(self, function, values):
        for value in values:
            if value and value[1][0][0] == "global" and not value[1][1]:
                if self.variable(value[1][0][1], function.path) is None:
                    yield from {(t.name, t.path) for t in self.callee(value[1][0][1], function.path)}

    def _slot(self, function, chain):
        """The struct field or variable a function pointer is kept in."""
        root, steps = chain
        if not steps or all(step[0] in ("[]", "*") for step in steps):
            if root[0] == "global":
                item = self.variable(root[1], function.path)
                return ("global", item.shown) if item else None
            return ("local", function.path, function.name, root[1]) if root[0] == "local" else None
        field = next((i for i in range(len(steps) - 1, -1, -1) if steps[i][0] in (".", "->")), None)
        if field is None:
            return None
        before = self.follow(function, (root, steps[:field]), MAX_FOLLOW)
        if before is None:
            return None
        type_, file = self.plain(before.type, before.file)
        struct = self._element((type_[0], type_[1][1:] if type_[1][:1] == ("*",) else type_[1]), file)
        return ("field", id(struct), steps[field][1]) if struct else None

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

    def routes(self, key, limit=3, depth=12, budget=4_000, skip=lambda path: False):
        """Shortest call chains from an entry point down to a function. Return (chains, whether all fit).

        Callers in files that `skip` names are left out, and then the answer is not complete.
        """
        chains, queue, complete = [], [((key, None, None),)], True
        used, visited = 0, {}
        while queue and len(chains) < limit:
            chain = queue.pop(0)
            top = chain[0][0]
            complete = complete and not self.hidden(top)
            used += 1
            if used > budget:
                return chains, False
            names = {hop[0] for hop in chain}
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
                complete = False
                continue
            for caller, call, pointer in above:
                upper = (caller.name, caller.path)
                visited[upper] = visited.get(upper, 0) + 1
                if visited[upper] > limit:
                    complete = False
                    continue
                queue.append(((upper, None, None), (top, f"{caller.path}:{call.line}", pointer), *chain[1:]))
        return chains, complete and not queue

    def hidden(self, key):
        """Whether something may call this function where no call was found."""
        return key[0] in self.loose or key in self.pointed_at and key not in self.indirect

    # -- rows

    def _rows(self):
        self.rows = {}          # field path -> [Row]
        self.typed = {}         # field path of a struct type -> (type text, declared path, declared line)
        self.keys = {}          # printed name -> {field path: (path, line)}
        self.by_function = {}
        self.runs, self.marks = {}, {}
        self.tags = {}          # name of a struct type -> the struct
        self.seen = {}          # field name -> {(path, line): {reading of the function: every use explained}}
        for function in self.everything():
            self.counted = Counter()
            for access in function.accesses:
                self._row(function, access)
            for key, chain, line, when in function.keys:
                self._key(function, key, chain, line)
            yield

    def _row(self, function, access):
        spot = self.follow(function, access.chain)
        expr = spell_chain(function, access.chain)
        names = [step[1] for step in access.chain[1] if step[0] in (".", "->")]
        if access.chain[0][0] == "global":
            names.append(access.chain[0][1])
        for name in names:
            for line in range(access.line, access.last + 1):
                uses = self.seen.setdefault(name, {}).setdefault((function.path, line), {})
                uses[id(function)] = uses.get(id(function), True) and spot is not None
        if spot is None:
            return
        kind = access.kind
        type_, _ = self.plain(spot.type, spot.file)
        array = bool(type_[1]) and type_[1][0][0] == "["
        if kind == "load":
            if array or not type_[1]:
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
        for place in spot.places:
            if place is ELSEWHERE:
                if spot.owner and spot.owner[1]:
                    struct, inner = spot.owner
                    self.tags.setdefault(tag(struct), struct)
                    row = Row(f"{tag(struct)}{inner}", kind, method, spot.sure, spot.why, spot.index, access, function,
                              expr)
                    if row.field not in self.typed:
                        found = self.member(struct, inner[1:])
                        self.typed[row.field] = spell(spot.type), struct["path"], found[2] if found else struct["line"]
                    self._keep(row, mark)
                continue
            row = Row(place[0].shown + place[1], kind, method, spot.sure, spot.why, spot.index, access, function, expr)
            self._keep(row, mark)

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

    # -- unions

    def overlaps(self, path):
        """Other members of a union that share memory with this field or with an object around it."""
        parts = path.split(".")
        for size in range(1, len(parts) + 1):
            head = ".".join(parts[:size])
            item, struct = self.globals.get(head.replace("[*]", "")), self.tags.get(head)
            if item or struct:
                break
        else:
            return []
        struct = struct or self._element(item.type, item.path)
        found = []
        for part in parts[size:]:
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

    def kept(self, function, chain, line):
        """Whether an address taken here may live on where its uses are not followed."""
        for index, entries in function.assigns.items():
            if any(at == line and any(value and value[1] == chain for value in values) for values, _, at, _, _ in entries):
                return self._passes_on(function, index, 0)
        return True

    def _passes_on(self, function, index, depth):
        """Whether a local pointer is stored, returned or given to code that may keep it."""
        key = id(function), index
        if key in self.keepers:
            return self.keepers[key]
        if depth > MAX_NEST:
            return True
        self.keepers[key] = False       # reached again through a cycle: nothing new
        mine = ("local", index)

        def uses(values):
            return any(value and value[1][0] == mine for value in values)

        found = (any(uses(values) for _, values, _ in function.stores)
                 or any(uses(values) for values, _, _, _ in function.returns)
                 or any(access.kind in ("addr", "escape", "other") and access.chain == (mine, ())
                        for access in function.accesses)
                 or any(uses(values) and self._passes_on(function, other, depth + 1)
                        for other, entries in function.assigns.items() if other != index for values, *_ in entries)
                 or any(uses(values) and self.keeps(call.name, number, function.path, depth + 1)
                        for call in function.calls for number, values in enumerate(call.args)))
        self.keepers[key] = found
        return found

    def keeps(self, name, argument, path, depth=0):
        """Whether a function may keep the pointer it gets as one argument."""
        if name in CLEARS or name in COPIES or name in READERS or name in PARSERS:
            return False
        found = self.callee(name, path) if name else ()
        if not found:
            return True
        return any(argument >= function.params or self._passes_on(function, self._own(function, argument), depth)
                   for function in found)

    # -- names that no answer accounts for

    def _mentions(self):
        """Prepare what `unexplained` needs, and find mentions of functions that are not understood."""
        self.order = sorted(self.rows)
        self.keepers, self.reached = {}, {}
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
                if type(name) is str and name in self.functions and access.kind != "other":
                    used.setdefault(name, set()).update((function.path, line)
                                                        for line in range(access.line, access.last + 1))
        for name, places in self.valued.items():
            used.setdefault(name, set()).update(places)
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
                    if name in self.functions and (index == 0 or tokens[index - 1][0] not in (".", "->", "struct", "goto")):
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
            if id(macro) not in self.expanded and macro.name in self.live and not (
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
        found, first = {}, {}
        if not member and name in self.typedefs:
            return [], []
        known = {place for place, uses in self.seen.get(name, {}).items() if any(uses.values())}
        for path, source in self.sources.items():
            if name not in source.text:
                continue
            for kind, tokens, when, _ in source.items:
                if kind != "text" or self._dead(path, when):
                    continue
                for index, token in enumerate(tokens):
                    if token[0] != name:
                        continue
                    before = tokens[index - 1][0] if index else ""
                    after = tokens[index + 1][0] if index + 1 < len(tokens) else ""
                    if member and before == "." and tokens[max(0, index - 2)][0] in "{,]":
                        if (path, token[1]) not in known:
                            first[path, token[1]] = None
                        continue
                    if (before in (".", "->")) is not member or before in ("goto", "struct", "union", "enum"):
                        continue
                    if not member and after == ":" and before in (";", "{", "}", ","):
                        continue
                    if not self._understood(name, path, token[1], known) and not measured(tokens, index):
                        found[path, token[1]] = None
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
    return place if place is ELSEWHERE else (place[0].shown, place[1])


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
        elif step[0] != "as":
            text += step[0] + step[1]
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
        while index < len(words):
            word = words[index]
            if word[:1] == "@" or word.startswith(("-include", "-imacros", "--include", "--imacros")):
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
        if name in undefined:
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
        return family in SYSTEM_FAMILIES or self.families[family] < 5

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
