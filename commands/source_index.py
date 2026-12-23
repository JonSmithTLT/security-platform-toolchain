"""Join what each C file says into one picture of a project: fields, pointers, calls and conditions."""

import ast
import json
import posixpath
import re
import shlex
from collections import Counter

from commands import source_c


C_FILES = (".c", ".h")
TEXTUAL = (".def", ".inc", ".tbl", ".x")
OTHER_C = (".cc", ".cpp", ".cxx", ".c++", ".C", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".inl", ".m", ".mm")
CHANGES = frozenset(("write", "rmw"))
CLEARS = frozenset("memset bzero explicit_bzero __builtin_memset".split())
COPIES = frozenset("memcpy memmove strcpy strncpy strlcpy strcat strncat strlcat sprintf snprintf vsnprintf "
                   "__builtin_memcpy __builtin_memmove".split())
READERS = frozenset("printf fprintf dprintf syslog puts fputs strlen strcmp strncmp strcasecmp strncasecmp memcmp "
                    "write send sendto fwrite strchr strrchr strstr strtol strtoul strtoull atoi free".split())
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

    __slots__ = ("field", "kind", "method", "sure", "why", "index", "access", "function", "path", "expr", "built")

    def __init__(self, field, kind, method, sure, why, index, access, function, expr):
        self.field, self.kind, self.method, self.sure, self.why = field, kind, method, sure, why
        self.index, self.access, self.function, self.expr = index, access, function, expr
        self.path, self.built = function.path, None

    @property
    def line(self):
        return self.access.line


class Spot:
    """Where a chain leads so far: the objects it can be, and the type there."""

    __slots__ = ("places", "type", "file", "method", "sure", "why", "owner", "index", "source")

    def __init__(self, places, type_, file, method="direct", sure=True, why=None, owner=None, index=None, source=None):
        self.places, self.type, self.file, self.method = places, type_, file, method
        self.sure, self.why, self.owner, self.index, self.source = sure, why, owner, index, source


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
                self.sources[path] = source_c.Source(path, text)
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
                except RecursionError:
                    # One file with absurd nesting must not take the answer about all others away.
                    self.facts[path] = source_c.Facts(path)
                    self.unread.append(path)
                yield
        self._names()
        self._instances()
        yield
        self._callers()
        yield
        yield from self._rows()

    # -- files and macros

    def _folders(self, path):
        return self.build.folders(path) if self.build else ()

    def _resolver(self, path, name):
        found = self.includes.resolve(path, name, self._folders(path))
        return self.sources.get(found)

    def _closures(self):
        direct = {}
        for path, source in self.sources.items():
            found = direct[path] = []
            for name, quoted, line, when in source.includes:
                target = self.includes.resolve(path, name, self._folders(path))
                if target:
                    found.append(target)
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
        shared, private = {}, {}
        for path, facts in self.facts.items():
            for name, struct in facts.structs.items():
                self.structs.setdefault(name, []).append(struct)
            for name, type_ in facts.typedefs.items():
                self.typedefs.setdefault(name, []).append({"path": path, "type": type_})
                if type_[0][0] == "struct" and type_[0][1][0] == "@" and not type_[1] and type_[0][1] in facts.structs:
                    facts.structs[type_[0][1]].setdefault("alias", name)
            self.enums.update(facts.enums)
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
                        self.elsewhere.setdefault(id(struct), f"a local at {function.path}:{line}")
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
                    self.elsewhere.setdefault(id(struct), f"allocated at {function.path}:{call.line}")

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
            return Spot(spot.places, step[1], spot.file, spot.method, spot.sure, spot.why, None, spot.index, source)
        if kind == "&":
            return Spot(spot.places, (spot.type[0], ("*",) + spot.type[1]), spot.file, spot.method, spot.sure, spot.why,
                        spot.owner, spot.index, ("address", spot))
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
        return Spot(places, (type_[0], type_[1][1:]), file, spot.method, spot.sure, spot.why, owner, index)

    def _field(self, spot, name):
        struct = self.whole(spot.type, spot.file)
        found = struct and self.member(struct, name)
        if not found:
            return None
        places = [place if place is ELSEWHERE else (place[0], f"{place[1]}.{name}") for place in spot.places]
        owner = spot.owner or (struct, "")
        return Spot(places, found[0], found[1], spot.method, spot.sure, spot.why, (owner[0], f"{owner[1]}.{name}"),
                    spot.index)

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

        def made(places, method, sure=True, why=None):
            return Spot(places, target, file, method, sure, why, (struct, "") if struct else None)

        known = whole = None
        kind = source[0] if source else None
        if kind == "local" and source[1].variables[source[2]][2] is not None and len(homes) == 1 and not doubt:
            # A parameter whose type has one global. Looking at each caller would not say more.
            if not source[1].assigns.get(source[2]):
                return made(homes, "type")
        if kind in ("local", "global", "call"):
            known, whole = self._pointees(source, depth)
            if known and whole:
                parameter = kind == "local" and source[1].variables[source[2]][2] is not None
                return made(known, "join" if parameter or kind == "call" else "alias" if kind == "local" else "global-alias")
        known = [place for place in known or () if place is not ELSEWHERE]
        if len(homes) == 1 and not doubt:
            return made(homes, "type")
        if known and set(map(place_key, known)) == set(map(place_key, homes)):
            return made(known, "join")
        if homes:
            why = f"{len(homes)} globals have this type" if len(homes) > 1 else "one global has this type"
            if doubt:
                why += f"; it is also {doubt}"
            # Call sites that name an object are certain. The rest of the list stays open.
            return made(homes, "type", False, why)
        if known:
            return made(known, "join", False, "some callers pass something else")
        return made([ELSEWHERE], "type", False, "no global has this type" if struct else "unknown target")

    def _pointees(self, source, depth):
        """What a variable or a call's result points at, worked out once for each."""
        key = source[0], *(id(part) if type(part) not in (int, str) else part for part in source[1:2]), *source[2:]
        if source[0] == "call":
            key = "call", source[1][0].name if source[1] else None, source[1][0].path if source[1] else None
        if key in self.memo:
            return self.memo[key]
        if depth >= MAX_FOLLOW:
            return [], False
        # Reached again while working it out: a cycle. Say "not sure" there, never more.
        self.memo[key] = [], False
        if source[0] == "global":
            found = self._targets_of_global(source[1], depth)
        elif source[0] == "call":
            found = [], bool(source[1])
            for function in source[1]:
                places, every = self._targets(function, [v for entry in function.returns for v in entry[0]], depth)
                found = found[0] + [place for place in places if place not in found[0]], found[1] and every
        else:
            function, index = source[1], source[2]
            parameter = function.variables[index][2]
            values = [value for entry in function.assigns.get(index, ()) for value in entry[0]]
            if parameter is None:
                found = self._targets(function, values, depth)
            elif values:
                found = [], False
            else:
                found = self._passed(function, parameter, depth)
        self.memo[key] = found
        return found

    def _targets(self, function, values, depth):
        """Resolve pointer values. Return (places, whether every value was understood)."""
        places, every = [], bool(values)
        for value in values:
            spot = value and self.follow(function, value[1], depth + 1)
            if spot and value[0] == "=":
                type_, _ = self.plain(spot.type, spot.file)
                if type_[1] and type_[1][0][0] == "[":
                    spot = self._element_of(spot, None)
                else:
                    spot = self._deref(spot, depth + 1)
            if not spot or not spot.sure:
                every = False
                continue
            for place in spot.places:
                if place not in places:
                    places.append(place)
        return places, every

    def _targets_of_global(self, item, depth):
        """What a file-scope pointer is ever set to, by its initializer and every assignment."""
        places, every, some = [], True, False
        holder = source_c.Function(None, item.path, item.line)
        groups = [(holder, item.values)] if item.values else []
        groups += self.stores.get(item.shown, [])
        for function, values in groups:
            if not values:
                continue
            some = True
            found, whole = self._targets(function, values, depth)
            places += [place for place in found if place not in places]
            every = every and whole
        return places, every and some

    def _passed(self, function, parameter, depth):
        """What callers pass for one parameter."""
        places, every, some = [], True, False
        for caller, call in self.callers.get((function.name, function.path), ()):
            some = True
            if parameter >= len(call.args):
                every = False
                continue
            found, whole = self._targets(caller, call.args[parameter], depth)
            if not call.args[parameter]:
                continue
            if call.args[parameter] == ((("=", (("local", self._own(function, parameter)), ()))),) and caller is function:
                continue        # recursion passes the same pointer on
            places += [place for place in found if place not in places]
            every = every and whole
        if (function.name, function.path) in self.pointed_at:
            every = False
        return places, every and some

    @staticmethod
    def _own(function, parameter):
        return next(i for i, variable in enumerate(function.variables) if variable[2] == parameter)

    # -- calls

    def everything(self):
        """Every function reading, and each file's initializers as a function with no name."""
        for facts in self.facts.values():
            yield from facts.functions
            if facts.outside:
                yield facts.outside

    def _callers(self):
        self.callers, self.stores, self.pointed_at = {}, {}, {}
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

    # -- rows

    def _rows(self):
        self.rows = {}          # field path -> [Row]
        self.typed = {}         # field path of a struct type -> (type text, declared path, declared line)
        self.keys = {}          # printed name -> {field path: (path, line)}
        self.by_function = {}
        self.runs, self.marks = {}, set()
        self.seen = {}          # field name -> {(path, line): {reading of the function: every use explained}}
        for function in self.everything():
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
        for place in spot.places:
            if place is ELSEWHERE:
                if spot.owner and spot.owner[1] and not spot.sure:
                    struct, inner = spot.owner
                    row = Row(f"{tag(struct)}{inner}", kind, method, False, spot.why, spot.index, access, function, expr)
                    if row.field not in self.typed:
                        found = self.member(struct, inner[1:])
                        self.typed[row.field] = spell(spot.type), struct["path"], found[2] if found else struct["line"]
                    self._keep(row)
                continue
            row = Row(place[0].shown + place[1], kind, method, spot.sure, spot.why, spot.index, access, function, expr)
            self._keep(row)

    def _keep(self, row):
        mark = (row.field, row.path, row.line, row.kind, row.expr, row.access.callee, row.access.arg, row.function.name)
        if mark in self.marks:
            return
        self.marks.add(mark)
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
        if name in READERS:
            return "reads"
        if name and self.callee(name, row.path):
            return "followed"
        return "may change"

    def changes(self, row):
        return row.kind in CHANGES or row.kind == "other" or self.effect(row) in ("clears", "overwrites", "may change")

    def unexplained(self, name):
        """Lines of code that spell a field's name but that no resolved use accounts for.

        Return those that use the field, and those that only give it a first value by name.
        """
        known = {place for place, uses in self.seen.get(name, {}).items() if any(uses.values())}
        found, first = {}, {}
        for path, source in self.sources.items():
            if name not in source.text:
                continue
            lines = {struct["fields"][name][1] for structs in self.structs.values() for struct in structs
                     if struct["path"] == path and name in struct["fields"]}
            for kind, tokens, when, _ in source.items:
                if kind != "text" or when and source_c.reach(when, {}) is None:
                    continue        # never compiled, such as #if 0
                for index, token in enumerate(tokens):
                    if token[0] != name or not index or token[1] in lines or (path, token[1]) in known:
                        continue
                    before = tokens[index - 1][0]
                    if before == "." and tokens[max(0, index - 2)][0] in "{,]":
                        first[path, token[1]] = None
                    elif before in (".", "->") and not measured(tokens, index):
                        found[path, token[1]] = None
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
        self.families = None
        self.guess = False      # take a name that nothing defines as undefined, to choose what to read first

    @staticmethod
    def _match(full, ends):
        found = [path for path in ends.get(posixpath.basename(full), ()) if ("/" + full).endswith("/" + path)]
        return max(found, key=len, default=None)

    @staticmethod
    def _flags(words, folder, root):
        defines, undefined, folders = {}, set(), []
        index = 0
        while index < len(words):
            word = words[index]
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
        return defines, undefined, tuple(folders)

    def folders(self, path):
        units = self.units.get(path)
        return units[0][2] if units else ()

    def state(self, index, path, when):
        """True if a build includes this code, False if none does, None if that cannot be told."""
        if not path.endswith(".c"):
            return None
        if path not in self.units:
            return False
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
        defines, undefined, _ = unit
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
                if state:
                    found[default].append(" ".join(token[0] for token in macro.body))
                unsure = unsure or state is None and not default
                maybe = maybe or state is None
        # A definition under "if not defined" is a default. Any other one comes before it.
        found = found[False] or [] if found[False] or unsure else found[True]
        if found:
            return True, found[0] if len(set(found)) == 1 and not unsure else None
        # Compilers, system headers and generated headers define names the project does not.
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

        try:
            text = re.sub(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\b", lambda m: str(source_c.number(m[1])), text)
            return arithmetic(re.sub(r"[A-Za-z_]\w*", replace, text))
        except (ValueError, SyntaxError, TypeError, ZeroDivisionError, RecursionError, MemoryError):
            return None


# First parts of names that system headers define and projects often share.
SYSTEM_FAMILIES = frozenset("AF CLOCK E EPOLL EVFILT F FD FIONREAD IFF INADDR INT IP IPPROTO IPV6 LLONG LONG MAP MSG "
                            "O PATH PF POLL PTHREAD RLIMIT S SA SCHED SIG SIZE SO SOCK SSIZE SYS TCP UDP UINT ULLONG "
                            "ULONG WCHAR WIN32".split())

OPERATIONS = {
    ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b,
    ast.FloorDiv: lambda a, b: a // b, ast.Mod: lambda a, b: a % b, ast.BitAnd: lambda a, b: a & b,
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
