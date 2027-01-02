#!/usr/bin/env python3
"""Count how one C component writes struct fields, to size a source index for it.

Run it on your own checkout. It reads the sources and the compile database, runs the
project's compiler with -E for each unit (output to a pipe, never into the tree) and
prints counts only: no identifiers, paths, strings or code. A self-check refuses to
print a result that holds anything else. See docs/tasks/source-census.md.

Python 3.10 or later, standard library only. tree-sitter is used when it is importable.
"""

import argparse
from collections import Counter, deque
import concurrent.futures
import fnmatch
import json
import math
import os
import re
import shlex
import subprocess
import sys
import time

CENSUS_VERSION = 1

# ---------------------------------------------------------------- output contract

# Every key the report may hold. The self-check rejects any other key.
ALLOWED_KEYS = frozenset("""
census_version status error self_check
compile_database loaded problem entries invalid_entries units units_in_scope duplicate_entries
missing_sources outside_root excluded cpp_units_skipped other_language_skipped with_arguments with_command
preprocess attempted ok failed failure_classes missing_header error_directive unknown_option
compiler_not_found directory_missing source_missing timeout other compiler_version output_megabytes
analysis_failed response_file empty_output
structs struct_types union_types anonymous_types file_scope_struct_globals of_which_static
of_which_arrays of_which_unions file_scope_struct_pointer_globals types_with_file_scope_instance
field_writes total direct pointer local_struct unresolved sites via_macro indexed
from_parameter from_local from_global from_member from_call from_cast from_unknown type_unknown
by_operation assign compound increment decrement read_modify_write field_address_passed
scalar_pointer_param_writes in_field_address_callee
pointer_struct_types types one_instance several_instances no_instance sites_one_instance
sites_several_instances sites_no_instance
conditionals files lines directives per_kloc files_with_conditionals include_guards
inside_braces max_depth lines_inside_share unreadable_files
submodules declared unit_share line_share
raw_parse reason files_with_errors error_regions error_line_share sites_checked sites_in_error
sites_without_function
labels string_equals_field_read format_label_field_read json_label_field_read string_with_offsetof
fields_labelled
wall_seconds analysis compiler_summed
""".split())

# Every string value the report may hold, besides keys.
ALLOWED_VALUES = frozenset("""
ok partial error passed skipped not_found unreadable invalid_json not_a_list empty no_units
not_importable api_mismatch no_files internal_error self_check_failed bad_config root_not_found
""".split())

FAILURE_CLASSES = ("missing_header", "error_directive", "unknown_option", "compiler_not_found",
                   "directory_missing", "source_missing", "response_file", "empty_output", "timeout",
                   "other")


class CensusError(Exception):
    """A failure reported by code only, never with a path or message."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def check_counts_only(report):
    """Fail closed unless the report holds only allowed keys, numbers and enum words.

    Every word in the serialized report must be one of the tool's own, so no identifier,
    path part or string from the project can appear, whatever its spelling.
    """
    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str) or key not in ALLOWED_KEYS:
                    raise CensusError("self_check_failed")
                walk(item)
        elif isinstance(value, list):
            for item in value:
                if type(item) is not int:
                    raise CensusError("self_check_failed")
        elif isinstance(value, str):
            if value not in ALLOWED_VALUES:
                raise CensusError("self_check_failed")
        elif value is None or type(value) in (bool, int):
            pass
        elif type(value) is float:
            if not math.isfinite(value):
                raise CensusError("self_check_failed")
        else:
            raise CensusError("self_check_failed")

    walk(report)
    text = json.dumps(report, sort_keys=True)
    words = set(re.findall(r"(?<![\w.$])[A-Za-z_$][\w$]*", text))
    if words - (ALLOWED_KEYS | ALLOWED_VALUES | {"true", "false", "null"}):
        raise CensusError("self_check_failed")
    return text


# ---------------------------------------------------------------- C vocabulary

KEYWORDS = frozenset("""
auto break case char const continue default do double else enum extern float for goto if inline
int long register restrict return short signed sizeof static struct switch typedef union unsigned
void volatile while _Alignas _Alignof _Atomic _Bool _Complex _Generic _Imaginary _Noreturn
_Static_assert _Thread_local typeof __typeof__ __typeof __alignof__ __alignof alignof
__builtin_offsetof __builtin_va_arg __builtin_types_compatible_p __label__ __inline __inline__
__const __volatile__ __volatile __signed__ __signed __thread __int128 __auto_type bool
""".split())
STORAGE = frozenset("typedef extern static auto register _Thread_local __thread thread_local "
                    "inline __inline __inline__ _Noreturn constexpr".split())
QUALIFIERS = frozenset("const volatile __const __volatile__ __volatile _Atomic restrict __restrict "
                       "__restrict__".split())
BUILTIN_TYPES = frozenset("void char short int long float double signed unsigned _Bool bool _Complex "
                          "__complex__ __int128 __int128_t __uint128_t __builtin_va_list __signed__ "
                          "__signed __unsigned __auto_type _Decimal32 _Decimal64 _Decimal128".split())
FLOAT_N = re.compile(r"_Float\d+x?\Z")
DROP_WORDS = frozenset("__extension__ __restrict __restrict__ restrict".split())
GROUP_WORDS = frozenset("__attribute__ __attribute __declspec __asm__ __asm asm _Alignas alignas".split())
ASM_WORDS = frozenset("__asm__ __asm asm".split())
ASM_QUALS = frozenset("volatile __volatile__ __volatile goto inline __inline".split())
ASSIGN_OPS = frozenset("= += -= *= /= %= &= |= ^= <<= >>=".split())
OPENERS = {"(": ")", "[": "]", "{": "}"}
CLOSERS = {")": "(", "]": "[", "}": "{"}
ID_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$")
ID_END = ID_START | frozenset("0123456789")
C_SOURCE = (".c",)
C_FILES = (".c", ".h")
CPP_SOURCE = (".cc", ".cpp", ".cxx", ".c++", ".C", ".cp", ".CPP", ".ii", ".mm", ".M")
LAUNCHERS = frozenset("ccache sccache distcc icecc buildcache".split())

TOKEN = re.compile(r"""(?:u8|[uUL])?"(?:\\.|[^"\\\n])*"?|(?:u8|[uUL])?'(?:\\.|[^'\\\n])*'?"""
                   r"""|\.?\d(?:[eEpP][+-]|[\w.])*|[A-Za-z_$][\w$]*|\.\.\.|<<=|>>=|->|\+\+|--|<<|>>"""
                   r"""|<=|>=|==|!=|&&|\|\||[*/%+\-&|^]=|\#\#|[{}()\[\];,.<>=!~?:*/%+\-&|^#]""")
MARKER = re.compile(r'#\s*(?:line\s+)?(\d+)(?:\s+"((?:\\.|[^"\\])*)")?')
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# `name=`, `name:` and the JSON forms `"name":` once escapes are undone.
FORMAT_WORD = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\"?\s*[=:]")
JSON_WORD = re.compile(r"\"([A-Za-z_][A-Za-z0-9_]*)\"\s*:")
ESCAPE = re.compile(r"\\(.)", re.S)
ESCAPED = {"n": " ", "t": " ", "r": " ", "v": " ", "f": " ", "a": " ", "b": " ", "0": " "}
SCALAR = (None, 0, False, None)


def is_ident(t):
    return t[0] in ID_START and t[-1] in ID_END


def is_string(t):
    return t[-1] == '"' or '"' in t[:3]


def operand_end(t):
    if t in (")", "]"):
        return True
    if t[0] in ID_START:
        return t not in KEYWORDS or t[-1] in "\"'"
    return t[0].isdigit() or t[-1] in "\"'" or (t[0] == "." and len(t) > 1)


def literal_int(t):
    text = t.rstrip("uUlL")
    try:
        return int(text, 0)
    except ValueError:
        return int(text) if text.isdigit() else None


def string_text(t):
    """The text of a string literal with simple escapes undone: `\\"` is `"`, `\\n` a space."""
    start = t.index('"') + 1 if '"' in t else 0
    end = len(t) - 1 if t.endswith('"') and len(t) > start else len(t)
    return ESCAPE.sub(lambda m: ESCAPED.get(m.group(1), m.group(1)), t[start:end])


class Unbalanced(Exception):
    pass


# ---------------------------------------------------------------- shared state


class Registry:
    """What every unit adds to: files, struct definitions, globals and sites, deduplicated."""

    def __init__(self, root, excludes, submodules):
        self.root = root
        self.excludes = excludes
        self.submodules = submodules
        self.paths = ["<unknown>"]
        self.project = [False]
        self.ids = {"<unknown>": 0}
        self.marker_ids = {}
        self.structs = {}
        self.struct_defs = {}
        self.globals = {}
        self.sites = {}
        self.escapes = set()
        self.labels = {}
        self.labelled = set()
        self.escape_callees = set()
        self.raw = {}

    def relative(self, path):
        if path == self.root:
            return ""
        prefix = self.root.rstrip(os.sep) + os.sep
        if not path.startswith(prefix):
            return None
        return path[len(prefix):].replace(os.sep, "/")

    def excluded(self, rel):
        return any(fnmatch.fnmatchcase(rel, pattern) for pattern in self.excludes)

    def file_id(self, directory, name):
        key = (directory, name)
        gid = self.marker_ids.get(key)
        if gid is None:
            path = name if name.startswith("<") else os.path.realpath(os.path.join(directory, name))
            gid = self.ids.get(path)
            if gid is None:
                gid = len(self.paths)
                rel = None if name.startswith("<") else self.relative(path)
                self.ids[path] = gid
                self.paths.append(path)
                self.project.append(rel is not None and not self.excluded(rel))
            self.marker_ids[key] = gid
        return gid

    def define(self, key, members, gid, line, union, anonymous):
        if key in self.structs:
            return
        self.structs[key] = members
        if self.project[gid]:
            self.struct_defs[key] = (union, anonymous)

    def lines(self, gid):
        text = self.raw.get(gid)
        if text is None:
            try:
                with open(self.paths[gid], "rb") as handle:
                    text = handle.read().decode("latin-1").split("\n")
            except OSError:
                text = []
            self.raw[gid] = text
        return text


# ---------------------------------------------------------------- one preprocessed unit


def tokenize(text, directory, reg):
    toks, gids, lines = [], [], []
    gid, line = 0, 1
    for raw in text.split("\n"):
        stripped = raw.lstrip()
        if stripped.startswith("#"):
            found = MARKER.match(stripped)
            if found:
                line = int(found.group(1))
                if found.group(2) is not None:
                    name = found.group(2).replace('\\"', '"').replace("\\\\", "\\")
                    gid = reg.file_id(directory, name)
                continue
        elif stripped:
            for tok in TOKEN.findall(raw):
                toks.append(tok)
                gids.append(gid)
                lines.append(line)
        line += 1
    return toks, gids, lines


def strip_gnu(toks, gids, lines):
    """Drop attributes, asm groups and qualifiers that only get in the way of declarations."""
    out_t, out_g, out_l = [], [], []
    i, n = 0, len(toks)
    while i < n:
        tok = toks[i]
        if tok in DROP_WORDS:
            i += 1
            continue
        if tok in GROUP_WORDS:
            j = i + 1
            if tok in ASM_WORDS:
                while j < n and toks[j] in ASM_QUALS:
                    j += 1
            if j < n and toks[j] == "(":
                depth = 0
                while j < n:
                    if toks[j] == "(":
                        depth += 1
                    elif toks[j] == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                i = j + 1
                continue
            i = j
            continue
        out_t.append(tok)
        out_g.append(gids[i])
        out_l.append(lines[i])
        i += 1
    return out_t, out_g, out_l


def pair(toks):
    match = [-1] * len(toks)
    stack = []
    for i, tok in enumerate(toks):
        if tok in OPENERS:
            stack.append(i)
        elif tok in CLOSERS:
            if not stack or toks[stack[-1]] != CLOSERS[tok]:
                raise Unbalanced()
            j = stack.pop()
            match[i], match[j] = j, i
    if stack:
        raise Unbalanced()
    return match


class Statement:
    __slots__ = ("where", "strings", "reads", "offsets")

    def __init__(self):
        self.where = None
        self.strings = []
        self.reads = Counter()
        self.offsets = set()


class Unit:
    def __init__(self, reg, text, directory):
        self.reg = reg
        toks, gids, lines = tokenize(text, directory, reg)
        self.toks, self.gids, self.lines = strip_gnu(toks, gids, lines)
        self.match = pair(self.toks)
        self.typedefs = {}
        self.globals = {}
        self.funcs = {}
        self.scopes = []
        self.nth = Counter()
        # Tag (`s:name`) to the definition this unit sees. Two units may define one tag
        # differently, so a definition is keyed by where it is, and a reference keeps the
        # tag until it crosses into the registry.
        self.tags = {}
        self.added_globals = []
        self.current = None

    def resolve(self, key):
        """The definition key for a tag reference, or the key itself."""
        return self.tags.get(key, key) if key else key

    # -- declarations

    def skip(self, i, end, stop):
        """Index of the first `stop` token at depth 0 from i, or end."""
        toks, match = self.toks, self.match
        while i < end and toks[i] not in stop:
            i = match[i] + 1 if toks[i] in OPENERS else i + 1
        return i

    def specifiers(self, i, end, loose):
        toks = self.toks
        base, seen, storage = None, False, set()
        while i < end:
            tok = toks[i]
            if tok in STORAGE:
                storage.add(tok)
            elif tok in QUALIFIERS:
                pass
            elif tok in BUILTIN_TYPES or FLOAT_N.match(tok):
                seen = True
            elif tok in ("struct", "union"):
                i, base = self.aggregate(i, end)
                seen = True
                continue
            elif tok == "enum":
                i += 1
                if i < end and is_ident(toks[i]) and toks[i] not in KEYWORDS:
                    i += 1
                if i < end and toks[i] == "{":
                    i = self.match[i] + 1
                seen = True
                continue
            elif tok in ("typeof", "__typeof__", "__typeof") and i + 1 < end and toks[i + 1] == "(":
                i = self.match[i + 1] + 1
                seen = True
                continue
            elif is_ident(tok) and not seen and tok not in KEYWORDS:
                known = self.typedefs.get(tok)
                if known is not None:
                    base = known
                elif not (loose and i + 1 < end and (is_ident(toks[i + 1]) or toks[i + 1] == "*")):
                    break
                seen = True
            else:
                break
            i += 1
        if not seen and not storage:
            return None
        return i, base or SCALAR, storage

    def aggregate(self, i, end):
        toks = self.toks
        kind = toks[i][0]
        i += 1
        tag = None
        if i < end and is_ident(toks[i]) and toks[i] not in KEYWORDS:
            tag = toks[i]
            i += 1
        if i < end and toks[i] == "{":
            close = self.match[i]
            # Keyed by where it is defined: a header definition is one type in every unit
            # that includes it, and a tag reused in two files is two types.
            where = f"@{self.gids[i]}:{self.lines[i]}"
            key = f"{kind}:{tag}{where}" if tag else f"{kind}{where}"
            if tag:
                # Registered before the members, so `struct n { struct n *next; }` finds itself.
                self.tags[f"{kind}:{tag}"] = key
            members = self.members(i + 1, close)
            members = {name: (self.resolve(t[0]),) + t[1:] for name, t in members.items()}
            self.reg.define(key, members, self.gids[i], self.lines[i], kind == "u", tag is None)
            return close + 1, (key, 0, False, None)
        if tag:
            return i, (f"{kind}:{tag}", 0, False, None)
        return i, SCALAR

    def members(self, a, b):
        found = {}
        i = a
        while i < b:
            j = self.skip(i, b, (";",))
            spec = self.specifiers(i, j, True)
            if spec:
                k, base, _ = spec
                if k >= j:
                    nested = self.reg.structs.get(self.resolve(base[0])) if base[0] else None
                    if nested:
                        found.update(nested)
                elif self.toks[k] != ":":
                    for name, tref, _, _, _ in self.declarators(k, j, base)[0]:
                        if name:
                            found[name] = tref
            i = j + 1
        return found

    def declarator(self, i, end):
        toks, match = self.toks, self.match
        ptr, name, arr, count, func, fnptr = 0, None, False, None, None, False
        while i < end and (toks[i] == "*" or toks[i] in QUALIFIERS):
            ptr += toks[i] == "*"
            i += 1
        if i < end and toks[i] == "(" and i + 1 < end and toks[i + 1] in ("*", "^"):
            close = match[i]
            name, inner, _, _, _, _, _ = self.declarator(i + 1, close)
            i = close + 1
            if i < end and toks[i] == "(":
                fnptr = True
                i = match[i] + 1
            while i < end and toks[i] == "[":
                i = match[i] + 1
            return name, ptr + inner, False, None, None, fnptr, i
        if i < end and is_ident(toks[i]) and toks[i] not in KEYWORDS:
            name = toks[i]
            i += 1
        while i < end:
            tok = toks[i]
            if tok == "[":
                close = match[i]
                size = literal_int(toks[i + 1]) if close == i + 2 and toks[i + 1][0].isdigit() else None
                count = (size if count is None or not arr else (count * size if size else None)) \
                    if size is not None else None
                arr = True
                i = close + 1
            elif tok == "(" and func is None and not arr:
                func = (i + 1, match[i])
                i = match[i] + 1
            else:
                break
        return name, ptr, arr, count, func, fnptr, i

    def declarators(self, i, end, base):
        """Parse `a, *b = x, c[3]` after the specifiers. Returns (rows, stop index)."""
        toks = self.toks
        rows = []
        while i < end:
            name, ptr, arr, count, func, fnptr, i = self.declarator(i, end)
            if fnptr:
                tref = (None, max(ptr, 1), False, None)
            elif arr:
                tref = (base[0], base[1] + ptr, True, count)
            elif ptr:
                tref = (base[0], base[1] + ptr, False, None)
            else:
                tref = base
            if i < end and toks[i] == ":":
                i = self.skip(i, end, (",",))
            init = None
            if i < end and toks[i] == "=":
                j = self.skip(i + 1, end, (",",))
                init = (i + 1, j)
                i = j
            rows.append((name, tref, func if not fnptr else None, init, fnptr))
            if i < end and toks[i] == ",":
                i += 1
                continue
            break
        return rows, i

    def params(self, a, b):
        found = {}
        i = a
        while i < b:
            j = self.skip(i, b, (",",))
            spec = self.specifiers(i, j, True)
            if spec:
                k, base, _ = spec
                name, ptr, arr, _, _, fnptr, _ = self.declarator(k, j)
                if name:
                    if fnptr:
                        tref = (None, max(ptr, 1), False, None)
                    else:
                        tref = (base[0], base[1] + ptr + (1 if arr else 0), False, None)
                    found[name] = ("param", tref)
            i = j + 1
        return found

    def type_name(self, a, b):
        """The type in a cast `( a..b )`, or None when it is not a type name."""
        spec = self.specifiers(a, b, False)
        if spec is None:
            return None
        k, base, storage = spec
        if storage:
            return None
        ptr = 0
        while k < b and (self.toks[k] == "*" or self.toks[k] in QUALIFIERS):
            ptr += self.toks[k] == "*"
            k += 1
        if k != b:
            return (None, 0, False, None) if k < b and self.toks[k] == "(" else None
        return (base[0], base[1] + ptr, base[2] and not ptr, base[3] if not ptr else None)

    # -- the whole unit

    def run(self):
        toks, match = self.toks, self.match
        n = len(toks)
        i = start = 0
        assigned = False
        while i < n:
            tok = toks[i]
            if tok in ("(", "["):
                i = match[i] + 1
                continue
            if tok == "=":
                assigned = True
            elif tok == "{":
                if i > start and toks[i - 1] == ")" and not assigned:
                    self.function(start, i)
                    i = match[i] + 1
                    start, assigned = i, False
                    continue
                i = match[i] + 1
                continue
            elif tok == ";":
                if i > start:
                    self.file_declaration(start, i)
                start, assigned = i + 1, False
            i += 1
        self.settle_globals()

    def file_declaration(self, a, b):
        spec = self.specifiers(a, b, True)
        if spec is None:
            return
        k, base, storage = spec
        rows, _ = self.declarators(k, b, base)
        for name, tref, func, init, _ in rows:
            if not name:
                continue
            if "typedef" in storage:
                self.typedefs[name] = tref
            elif func is not None:
                self.funcs[name] = tref
            else:
                self.globals[name] = ("global", tref)
                if "extern" not in storage or init is not None:
                    self.add_global(name, tref, a, "static" in storage)
            if init is not None:
                self.initializer_labels(*init)

    def add_global(self, name, tref, at, static):
        gid = self.gids[at]
        if not self.reg.project[gid]:
            return
        identity = ("s", gid, name) if static else ("e", name)
        if identity not in self.reg.globals:
            self.reg.globals[identity] = (tref, static)
            self.added_globals.append(identity)

    def settle_globals(self):
        """Point this unit's globals at the definitions it saw, once the whole unit is read."""
        for identity in self.added_globals:
            tref, static = self.reg.globals[identity]
            self.reg.globals[identity] = ((self.resolve(tref[0]),) + tref[1:], static)

    def function(self, a, brace):
        spec = self.specifiers(a, brace, True)
        if spec is None:
            return
        k, base, _ = spec
        rows, _ = self.declarators(k, brace, base)
        params = {}
        self.current = None
        for name, tref, func, _, _ in rows[:1]:
            if func is not None:
                if name:
                    self.funcs[name] = tref
                    self.current = name
                params = self.params(*func)
        self.body(brace, self.match[brace], params)
        self.current = None

    # -- function bodies

    def lookup(self, name):
        for scope in reversed(self.scopes):
            found = scope.get(name)
            if found:
                return found
        return self.globals.get(name)

    def starts_declaration(self, i, end):
        tok = self.toks[i]
        if tok in STORAGE or tok in QUALIFIERS or tok in BUILTIN_TYPES or FLOAT_N.match(tok):
            return True
        if tok in ("struct", "union", "enum", "typeof", "__typeof__", "__typeof"):
            return True
        if tok in self.typedefs and i + 1 < end and self.lookup(tok) is None:
            nxt = self.toks[i + 1]
            return nxt in ("*", "(") or (is_ident(nxt) and nxt not in KEYWORDS)
        return False

    def local_declaration(self, i, end, statement):
        j = self.skip(i, end, (";",))
        spec = self.specifiers(i, j, False)
        if spec is None:
            return None
        k, base, storage = spec
        rows, _ = self.declarators(k, j, base)
        for name, tref, func, init, _ in rows:
            if name and "typedef" in storage:
                self.typedefs[name] = tref
            elif name and func is None:
                self.scopes[-1][name] = ("local", tref)
            if init is not None:
                for p in range(*init):
                    self.token(p, statement)
        return j + 1

    def body(self, open_, close, params):
        toks = self.toks
        self.scopes = [params, {}]
        statement = Statement()
        i, start = open_ + 1, True
        while i < close:
            tok = toks[i]
            if start:
                start = False
                if (is_ident(tok) and tok not in KEYWORDS and i + 1 < close and toks[i + 1] == ":"
                        and (i == open_ + 1 or toks[i - 1] in (";", "{", "}", ":"))):
                    i += 2
                    start = True
                    continue
                if self.starts_declaration(i, close):
                    nxt = self.local_declaration(i, close, statement)
                    if nxt is not None:
                        self.flush(statement)
                        statement = Statement()
                        i, start = nxt, True
                        continue
            if tok == "{":
                self.scopes.append({})
                start = True
            elif tok == "}":
                if len(self.scopes) > 2:
                    self.scopes.pop()
                start = True
            elif tok == ";":
                start = True
            elif tok in ("else", "do"):
                start = True
            elif tok == "for" and i + 1 < close and toks[i + 1] == "(":
                i += 2
                start = True
                continue
            else:
                self.token(i, statement)
                i += 1
                continue
            self.flush(statement)
            statement = Statement()
            i += 1
        self.flush(statement)
        self.scopes = []

    def token(self, i, statement):
        toks = self.toks
        tok = toks[i]
        if statement.where is None:
            statement.where = (self.gids[i], self.lines[i])
        if tok in ASSIGN_OPS:
            self.assignment(i, statement)
        elif tok in ("++", "--"):
            self.step(i, statement)
        elif tok == "&":
            self.address(i)
        elif tok in (".", "->"):
            if i + 1 < len(toks) and is_ident(toks[i + 1]) and i > 0 and operand_end(toks[i - 1]):
                statement.reads[toks[i + 1]] += 1
        elif tok == "__builtin_offsetof" and i + 1 < len(toks) and toks[i + 1] == "(":
            last = toks[self.match[i + 1] - 1]
            if is_ident(last):
                statement.offsets.add(last)
        elif is_string(tok):
            statement.strings.append(string_text(tok))

    def back(self, k, lo):
        """Start of the postfix expression that ends at k, or None."""
        toks, match = self.toks, self.match
        while k > lo:
            tok = toks[k]
            if tok == "]":
                k = match[k] - 1
                continue
            if tok == ")":
                opener = match[k]
                if opener - 1 > lo and is_ident(toks[opener - 1]) and toks[opener - 1] not in KEYWORDS:
                    start = opener - 1
                else:
                    start = opener
            elif is_ident(tok) and tok not in KEYWORDS:
                start = k
            else:
                return None
            if start - 1 > lo and toks[start - 1] in (".", "->"):
                k = start - 2
                if k <= lo or not operand_end(toks[k]):
                    return None
                continue
            return start
        return None

    def forward(self, s, hi):
        toks, match = self.toks, self.match
        k = s
        while k < hi and toks[k] == "*":
            k += 1
        if k >= hi:
            return None
        if toks[k] == "(":
            k = match[k] + 1
        elif is_ident(toks[k]) and toks[k] not in KEYWORDS:
            k += 1
        else:
            return None
        while k < hi:
            tok = toks[k]
            if tok in (".", "->") and k + 1 < hi and is_ident(toks[k + 1]):
                k += 2
            elif tok in ("[", "("):
                k = match[k] + 1
            else:
                break
        return s, k - 1

    def member(self, tref, name):
        if tref is None or tref[0] is None:
            return None
        found = self.reg.structs.get(self.resolve(tref[0]))
        return found.get(name) if found else None

    def chain(self, s, e):
        """Describe the lvalue s..e: its root, type, member steps and pointer hops."""
        toks, match = self.toks, self.match
        derefs = 0
        while s <= e and toks[s] == "*":
            derefs += 1
            s += 1
        if s > e:
            return None
        tok = toks[s]
        if tok == "&":
            # `&x.f` as a value. Address macros expand to `(&x.f)->g` and `*(&x.f)`,
            # which name the same object as `x.f.g` and `x.f`, with no pointer hop.
            if derefs:
                return None
            inner = self.chain(s + 1, e)
            if inner is None or inner["derefs"] or inner.get("group_deref") or inner.get("address_of"):
                return None
            inner["address_of"] = True
            return inner
        pending = through_address = False
        info = {"root": "unknown", "members": 0, "arrows": [], "indexed": False, "field": None,
                "derefs": derefs, "rtype": None, "field_at": None}
        if tok == "(":
            close = match[s]
            if close > e:
                return None
            cast = self.type_name(s + 1, close)
            if cast is not None:
                return None
            inner = self.chain(s + 1, close - 1)
            if inner is None:
                inner = self.cast_group(s + 1, close - 1)
                if inner is None:
                    return None
            if inner.get("address_of"):
                info.update(inner, derefs=derefs, address_of=False)
                through_address = True
            elif inner["derefs"]:
                if inner["members"] or inner["arrows"]:
                    return None
                # `(*p)`: the next `.` goes through the pointer, like `->`.
                info.update(root=inner["root"], rtype=inner["rtype"], cur=inner["cur"],
                            group_deref=True)
                pending = True
            else:
                info.update(inner, derefs=derefs)
            k = close + 1
        elif is_ident(tok) and tok not in KEYWORDS:
            if s + 1 <= e and toks[s + 1] == "(":
                info.update(root="call", cur=self.funcs.get(tok))
                k = match[s + 1] + 1
            else:
                found = self.lookup(tok)
                if found:
                    info.update(root=found[0], rtype=found[1], cur=found[1])
                else:
                    info["cur"] = None
                k = s + 1
        else:
            return None
        while k <= e:
            tok = toks[k]
            cur = info["cur"]
            if tok in (".", "->") and k + 1 <= e and is_ident(toks[k + 1]):
                name = toks[k + 1]
                if through_address and tok == "->":
                    tok = "."
                through_address = False
                if tok == "->" and cur and cur[2] and cur[1] == 0:
                    # `array->f` is element 0 of an array, not a pointer hop.
                    tok = "."
                    cur = (cur[0], 0, False, None)
                    info["indexed"] = True
                if tok == "->" or pending:
                    if cur and ((cur[1] == 1 and not cur[2]) or (cur[1] == 0 and cur[2])):
                        skey = cur[0]
                    else:
                        skey = None
                    info["arrows"].append((info["members"], skey))
                    info["cur"] = self.member((skey, 0, False, None), name) if skey else None
                    pending = False
                else:
                    info["cur"] = self.member(cur, name) if cur and not cur[1] and not cur[2] else None
                info["members"] += 1
                info["field"] = name
                info["field_at"] = k + 1
                k += 2
            elif tok == "[":
                close = match[k]
                if close > e or through_address:
                    return None
                if cur and cur[2]:
                    info["cur"] = (cur[0], cur[1], False, None)
                elif cur and cur[1] >= 1:
                    info["arrows"].append((info["members"], cur[0] if cur[1] == 1 else None))
                    info["cur"] = (cur[0], cur[1] - 1, False, None)
                else:
                    info["cur"] = None
                info["indexed"] = True
                k = close + 1
            elif tok == "(":
                close = match[k]
                if close > e:
                    return None
                info.update(cur=None, root="call" if not info["members"] else info["root"])
                through_address = False
                k = close + 1
            else:
                return None
        if through_address:
            if info["derefs"]:
                info["derefs"] -= 1
            else:
                info["address_of"] = True
        return info

    def cast_group(self, s, e):
        """`(T)x` inside parentheses: the value has type T."""
        if s > e or self.toks[s] != "(":
            return None
        close = self.match[s]
        if close >= e:
            return None
        cast = self.type_name(s + 1, close)
        if cast is None:
            return None
        return {"root": "cast", "members": 0, "arrows": [], "indexed": False, "field": None,
                "derefs": 0, "rtype": cast, "cur": cast, "field_at": None}

    def classify(self, info):
        """(form, origin, struct key) for a write, or None when it is not a field write."""
        if info.get("address_of"):
            return None
        if info["derefs"] or (info.get("group_deref") and not info["members"]):
            if info["members"] or info["arrows"]:
                return None
            rtype = info["rtype"]
            if info["root"] == "param" and rtype and rtype[0] is None and rtype[1] >= 1:
                return "passed_pointer", None, None
            return None
        if not info["members"]:
            return None
        if info["arrows"]:
            position, skey = info["arrows"][-1]
            origin = info["root"] if position == 0 else "member"
            return "pointer", origin, skey
        if info["root"] == "global":
            return "direct", None, None
        if info["root"] in ("local", "param"):
            return "local_struct", None, None
        return "unresolved", None, None

    def record(self, info, op, op_at):
        form = self.classify(info)
        if form is None:
            return
        at = info["field_at"] if info["field_at"] is not None else op_at
        gid = self.gids[at]
        if not self.reg.project[gid]:
            return
        line = self.lines[at]
        field = info["field"]
        base = (gid, line, form[0], op, field)
        self.nth[base] += 1
        key = base + (self.nth[base],)
        if key not in self.reg.sites:
            form = (form[0], form[1], self.resolve(form[2]))
            self.reg.sites[key] = (form, info["indexed"], self.toks[op_at], self.gids[op_at],
                                   self.lines[op_at], self.current)

    def with_derefs(self, start):
        """Move start left over unary `*` operators that apply to the lvalue."""
        toks = self.toks
        while start >= 2 and toks[start - 1] == "*" and not operand_end(toks[start - 2]):
            start -= 1
        if start == 1 and toks[0] == "*":
            start = 0
        return start

    def assignment(self, i, statement):
        start = self.back(i - 1, 0)
        if start is None:
            return
        info = self.chain(self.with_derefs(start), i - 1)
        if info is None:
            return
        if info["field"] and not info["derefs"]:
            statement.reads[info["field"]] -= 1
        self.record(info, "assign" if self.toks[i] == "=" else "compound", i)

    def postfix(self, i):
        """True when the `++` or `--` at i follows its operand."""
        prev = self.toks[i - 1] if i else ";"
        if prev == "]":
            return True
        if prev == ")":
            opener = self.match[i - 1]
            return not (opener > 0 and self.toks[opener - 1] in ("if", "while", "for", "switch"))
        return is_ident(prev) and prev not in KEYWORDS

    def step(self, i, statement):
        toks = self.toks
        op = "increment" if toks[i] == "++" else "decrement"
        if self.postfix(i):
            start = self.back(i - 1, 0)
            if start is None:
                return
            info = self.chain(start, i - 1)
        else:
            span = self.forward(i + 1, len(toks))
            if span is None:
                return
            info = self.chain(*span)
        if info is None:
            return
        if info["field"] and not info["derefs"]:
            statement.reads[info["field"]] -= 1
        self.record(info, op, i)

    def address(self, i):
        toks = self.toks
        if i == 0 or operand_end(toks[i - 1]):
            return
        span = self.forward(i + 1, len(toks))
        if span is None:
            return
        info = self.chain(*span)
        if not info or info["derefs"] or not info["members"] or info["arrows"] or info["root"] != "global":
            return
        callee = self.call_argument(i)
        if callee is None:
            return
        if callee:
            self.reg.escape_callees.add(callee)
        at = info["field_at"]
        gid = self.gids[at]
        if self.reg.project[gid]:
            base = ("escape", gid, self.lines[at], info["field"])
            self.nth[base] += 1
            self.reg.escapes.add(base + (self.nth[base],))

    def call_argument(self, i):
        """For `&` at i as a call argument: the callee's name, or "" if unnamed. Else None."""
        toks, match = self.toks, self.match
        p = i - 1
        if p >= 0 and toks[p] == ",":
            # Walk back to the opening parenthesis of this argument list.
            p -= 1
            while p >= 0 and toks[p] not in ("(", "{", ";"):
                p = match[p] - 1 if toks[p] in CLOSERS else p - 1
        if p <= 0 or toks[p] != "(":
            return None
        before = toks[p - 1]
        if before == ")":
            return ""
        return before if is_ident(before) and before not in KEYWORDS else None

    # -- label signals

    def flush(self, statement):
        if not statement.strings or statement.where is None:
            return
        reads = {name for name, count in statement.reads.items() if count > 0}
        self.labels(statement.where, statement.strings, reads, statement.offsets)

    def labels(self, where, strings, reads, offsets):
        gid, line = where
        if not self.reg.project[gid]:
            return
        # A quoted name held alone, `"\"name\""`, equals the name too.
        exact = {text.strip(' "') for text in strings}
        exact = {text for text in exact if WORD.fullmatch(text)}
        hits = {}
        same = exact & reads
        if same:
            hits["string_equals_field_read"] = same
        fmt, json_keys = set(), set()
        for text in strings:
            fmt.update(FORMAT_WORD.findall(text))
            json_keys.update(JSON_WORD.findall(text))
        json_keys = (json_keys & reads) - same
        if json_keys:
            hits["json_label_field_read"] = json_keys
        fmt = (fmt & reads) - same - json_keys
        if fmt:
            hits["format_label_field_read"] = fmt
        off = exact & offsets
        if off:
            hits["string_with_offsetof"] = off
        for kind, names in hits.items():
            self.reg.labels[(gid, line, kind)] = True
            self.reg.labelled.update(names)

    def initializer_labels(self, a, b):
        toks = self.toks
        stack = [Statement()]
        for i in range(a, b):
            tok = toks[i]
            top = stack[-1]
            if top.where is None:
                top.where = (self.gids[i], self.lines[i])
            if tok == "{":
                stack.append(Statement())
            elif tok == "}":
                done = stack.pop() if len(stack) > 1 else Statement()
                self.flush(done)
            elif tok in (".", "->"):
                if i + 1 < b and is_ident(toks[i + 1]) and operand_end(toks[i - 1]):
                    top.reads[toks[i + 1]] += 1
            elif tok == "__builtin_offsetof" and i + 1 < b and toks[i + 1] == "(":
                last = toks[self.match[i + 1] - 1]
                if is_ident(last):
                    top.offsets.add(last)
            elif is_string(tok):
                top.strings.append(string_text(tok))
        for left in stack:
            self.flush(left)


# ---------------------------------------------------------------- compile database


def load_database(path):
    try:
        with open(path, "rb") as handle:
            data = json.loads(handle.read())
    except FileNotFoundError:
        return None, "not_found", 0
    except OSError:
        return None, "unreadable", 0
    except ValueError:
        return None, "invalid_json", 0
    if not isinstance(data, list):
        return None, "not_a_list", 0
    if not data:
        return None, "empty", 0
    entries, invalid = [], 0
    for row in data:
        ok = (isinstance(row, dict) and isinstance(row.get("directory"), str)
              and isinstance(row.get("file"), str)
              and (isinstance(row.get("arguments"), list) and row["arguments"]
                   and all(isinstance(a, str) for a in row["arguments"])
                   or isinstance(row.get("command"), str) and row["command"].strip()))
        if ok:
            entries.append(row)
        else:
            invalid += 1
    return entries, None, invalid


# Flags that write a file, pick another output, or change what -E prints (line markers,
# comments, macro dumps). Long GCC aliases are listed with their short forms. Every flag
# that starts with -M is a dependency flag and is dropped.
DROP_FLAGS = frozenset("""
-c -S -E -P -C -CC -save-temps --save-temps -fsyntax-only -fstack-usage -ftest-coverage
-fprofile-arcs --coverage -pipe --compile --assemble --preprocess --no-line-commands --comments
--comments-in-macros --dependencies --user-dependencies --write-dependencies
--write-user-dependencies --print-missing-file-dependencies
""".split())
DROP_WITH_VALUE = frozenset("-o --output -MF -MT -MQ -MJ -dumpbase -dumpdir -aux-info "
                            "--serialize-diagnostics -serialize-diagnostics".split())
DROP_PREFIXES = ("-o", "--output=", "-M", "-save-temps=", "-fdump-", "-fcallgraph-info", "-fprofile-",
                 "-fstack-usage", "-dumpbase", "-dumpdir", "-flto", "-Wl,", "-fplugin", "-fdiagnostics-",
                 "-ftime-trace", "--serialize-diagnostics=")
DUMP_FLAG = re.compile(r"-d[A-Z]+\Z")
WRITES = ("-M", "-o", "-P", "-C", "@")


class ResponseFileError(Exception):
    pass


def expand_response_files(arguments, directory, depth=0):
    """Replace each `@file` with the arguments it holds, as GCC and Clang do."""
    out = list(arguments[:1])
    for arg in arguments[1:]:
        if not (arg.startswith("@") and len(arg) > 1):
            out.append(arg)
            continue
        if depth >= 8:
            raise ResponseFileError()
        try:
            with open(os.path.join(directory, arg[1:]), "rb") as handle:
                inner = shlex.split(handle.read().decode("latin-1"))
        except (OSError, ValueError):
            raise ResponseFileError() from None
        out.extend(expand_response_files([None] + inner, directory, depth + 1)[1:])
    return out


def preprocess_command(arguments, source, directory, compiler):
    args = list(arguments)
    while args and os.path.basename(args[0]) in LAUNCHERS:
        args = args[1:]
    if not args:
        return None
    kept = []
    rest = args[1:]
    skip = 0
    for n, arg in enumerate(rest):
        if skip:
            skip -= 1
            continue
        if arg in DROP_WITH_VALUE:
            skip = 1
            continue
        if arg == "-Xpreprocessor" and n + 1 < len(rest):
            value = rest[n + 1]
            if value.startswith(WRITES):
                # `-Xpreprocessor -MF -Xpreprocessor x.d` drops both pairs.
                skip = 3 if value in DROP_WITH_VALUE else 1
                continue
        if arg in DROP_FLAGS or arg.startswith(DROP_PREFIXES) or DUMP_FLAG.match(arg):
            continue
        if arg.startswith("-Wp,") and any(part.startswith(WRITES) for part in arg.split(",")[1:]):
            continue
        if not arg.startswith("-"):
            full = os.path.normpath(os.path.join(directory, arg))
            if full == source or arg.endswith((".o", ".obj", ".a", ".so")):
                continue
        kept.append(arg)
    prefix = [part.replace("{directory}", directory) for part in compiler] if compiler else [args[0]]
    return prefix + kept + ["-E", source]


def language(arguments, source):
    args = list(arguments)
    for i, arg in enumerate(args):
        if arg == "-x" and i + 1 < len(args):
            return "c" if args[i + 1] == "c" else "cpp" if args[i + 1].startswith("c++") else "other"
        if arg.startswith("-x") and len(arg) > 2:
            value = arg[2:]
            return "c" if value == "c" else "cpp" if value.startswith("c++") else "other"
    compiler = [a for a in args if os.path.basename(a) not in LAUNCHERS][:1]
    if source.endswith(CPP_SOURCE) or (compiler and "++" in os.path.basename(compiler[0])):
        return "cpp"
    return "c" if source.endswith(C_SOURCE) else "other"


def failure_class(stderr):
    text = stderr.decode("latin-1").lower()
    if "#error" in text:
        return "error_directive"
    if "no such file or directory" in text and ("fatal error" in text or "include" in text):
        return "missing_header"
    if any(word in text for word in ("unrecognized command", "unrecognized option",
                                     "unknown argument", "invalid option", "unknown option")):
        return "unknown_option"
    return "other"


# Compiler messages in English, so failure classes do not depend on the site's locale.
C_LOCALE = dict(os.environ, LC_ALL="C", LANGUAGE="C")


LINE_MARKER = re.compile(rb'^#(?:line)? *\d+ +"', re.M)


def run_unit(unit, timeout):
    command, directory = unit["command"], unit["directory"]
    if unit.get("refused"):
        return unit, None, unit["refused"]
    if not os.path.isdir(directory):
        return unit, None, "directory_missing"
    if not os.path.isfile(unit["source"]):
        return unit, None, "source_missing"
    try:
        result = subprocess.run(command, cwd=directory, stdin=subprocess.DEVNULL, env=C_LOCALE,
                                capture_output=True, timeout=timeout, check=False)
    except (FileNotFoundError, PermissionError, NotADirectoryError):
        return unit, None, "compiler_not_found"
    except subprocess.TimeoutExpired:
        return unit, None, "timeout"
    except OSError:
        return unit, None, "other"
    if result.returncode != 0:
        return unit, None, failure_class(result.stderr)
    if not LINE_MARKER.search(result.stdout):
        # Without line markers nothing can be tied to a project file, so a pass here would
        # read as a unit with no field writes. Output sent elsewhere ends here too.
        return unit, None, "empty_output"
    return unit, result.stdout, None


def timed_unit(unit, timeout):
    """run_unit and its wall time. Summed over units, this is compiler time, not elapsed time."""
    started = time.monotonic()
    result = run_unit(unit, timeout)
    return result, time.monotonic() - started


def compiler_version(command, directory, timeout):
    try:
        result = subprocess.run(command + ["--version"], cwd=directory, stdin=subprocess.DEVNULL,
                                env=C_LOCALE, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    found = re.search(rb"(\d+)\.(\d+)(?:\.(\d+))?", result.stdout)
    if result.returncode != 0 or not found:
        return None
    return [int(part) for part in found.groups() if part is not None]


# ---------------------------------------------------------------- raw sources


COMMENT_OR_STRING = re.compile(r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""", re.S)
DIRECTIVE = re.compile(r"\s*#\s*(ifdef|ifndef|if|elifdef|elifndef|elif|else|endif|define)\b\s*(\w*)(.*)")


def blank(match):
    text = match.group(0)
    return "\n" * text.count("\n") if text.startswith("/*") else ('""' if text[0] != "/" else "")


def conditional_counts(text, header):
    """Directive counts for one file; an include guard is counted apart."""
    lines = COMMENT_OR_STRING.sub(blank, text).split("\n")
    directives = guards = inside = braces_inside = 0
    depth = max_depth = brace = 0
    # Per open conditional: [kind, brace depth at the #if, whether it tests __cplusplus].
    # Each arm starts from the depth at the #if, so `#if A / f() { / #else / g() { / #endif`
    # opens one brace, and braces inside `#ifdef __cplusplus` (extern "C") are not counted.
    stack = []
    candidate = None  # name of a first `#ifndef` in a header, until the next directive
    first = True
    for line in lines:
        found = DIRECTIVE.match(line)
        if not found:
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                first = False
                if depth > 0:
                    inside += 1
                brace += stripped.count("{") - stripped.count("}")
            continue
        word, name, rest = found.groups()
        if candidate is not None:
            if word == "define" and name == candidate:
                stack[-1][0] = "guard"
                guards += 1
            else:
                directives += 1
                depth += 1
                max_depth = max(max_depth, depth)
            candidate = None
        if word == "define":
            first = False
            continue
        if word in ("if", "ifdef", "ifndef"):
            stack.append(["if", brace, "__cplusplus" in name + rest])
            if first and header and word == "ifndef" and name:
                candidate = name
            else:
                directives += 1
                depth += 1
                max_depth = max(max_depth, depth)
                braces_inside += brace > 0
        elif word.startswith("el"):
            if stack:
                brace = stack[-1][1]
            if word != "else":
                directives += 1
                braces_inside += brace > 0
        elif word == "endif" and stack:
            kind, saved, cplusplus = stack.pop()
            if cplusplus:
                brace = saved
            if kind != "guard":
                depth = max(depth - 1, 0)
        first = False
    if candidate is not None:
        directives += 1
        max_depth = max(max_depth, depth + 1)
    return {"lines": len(lines), "directives": directives, "guards": guards, "inside": inside,
            "inside_braces": braces_inside, "max_depth": max_depth}


def read_text(path):
    with open(path, "rb") as handle:
        return handle.read().decode("latin-1")


def scope_files(reg, components, unit_sources, walk_all):
    files = set()
    roots = [os.path.join(reg.root, c) for c in components] if components else ([reg.root] if walk_all else [])
    for top in roots:
        for directory, dirs, names in os.walk(top):
            dirs[:] = sorted(d for d in dirs if d != ".git")
            for name in names:
                if name.endswith(C_FILES):
                    path = os.path.realpath(os.path.join(directory, name))
                    rel = reg.relative(path)
                    if rel is not None and not reg.excluded(rel):
                        files.add(path)
    files.update(unit_sources)
    for gid, path in enumerate(reg.paths):
        if reg.project[gid] and path.endswith(C_FILES) and os.path.isfile(path):
            files.add(path)
    return sorted(files)


def submodule_paths(root):
    paths = []
    try:
        text = read_text(os.path.join(root, ".gitmodules"))
    except OSError:
        return paths
    for line in text.splitlines():
        found = re.match(r"\s*path\s*=\s*(.+?)\s*$", line)
        if found:
            paths.append(found.group(1).strip("/"))
    return paths


def in_submodule(rel, submodules):
    return any(rel == s or rel.startswith(s + "/") for s in submodules)


# ---------------------------------------------------------------- tree-sitter (optional)


def load_tree_sitter():
    try:
        import tree_sitter
        import tree_sitter_c
    except Exception:  # noqa: BLE001 - any import failure means "not available"
        return None, "not_importable"
    try:
        language = tree_sitter.Language(tree_sitter_c.language())
        try:
            parser = tree_sitter.Parser(language)
        except TypeError:
            parser = tree_sitter.Parser()
            parser.set_language(language)
        parser.parse(b"int x;")
    except Exception:  # noqa: BLE001 - an unknown binding version is reported, not raised
        return None, "api_mismatch"
    return parser, None


def raw_regions(parser, data):
    """Line ranges (0-based, inclusive) of outermost ERROR nodes and of function definitions."""
    tree = parser.parse(data)
    errors, functions = [], []
    stack = [(tree.root_node, False)]
    while stack:
        node, inside_error = stack.pop()
        kind = node.type
        if kind == "ERROR" and not inside_error:
            errors.append((node.start_point[0], node.end_point[0]))
        elif kind == "function_definition":
            functions.append((node.start_point[0], node.end_point[0]))
        for child in node.children:
            stack.append((child, inside_error or kind == "ERROR"))
    return errors, functions


# ---------------------------------------------------------------- census


def share(part, whole):
    return round(part / whole, 4) if whole else 0.0


def instances(reg):
    """File-scope instance count per struct key, including arrays and nested members."""
    memo = {}

    def multiplier(tref):
        if tref[2]:
            return tref[3] if tref[3] else 2
        return 1

    def inside(key, target, depth):
        if depth > 8:
            return 0
        cache = (key, target)
        if cache in memo:
            return memo[cache]
        memo[cache] = 0
        total = 0
        for tref in reg.structs.get(key, {}).values():
            if tref[0] and tref[1] == 0:
                total += multiplier(tref) * ((tref[0] == target) + inside(tref[0], target, depth + 1))
        memo[cache] = total
        return total

    def count(target):
        total = 0
        for tref, _ in reg.globals.values():
            if tref[0] and tref[1] == 0:
                total += multiplier(tref) * ((tref[0] == target) + inside(tref[0], target, 0))
        return total

    return count


def census(options, log):
    started = time.monotonic()
    root = os.path.realpath(options.root)
    if not os.path.isdir(root):
        raise CensusError("root_not_found")
    config = options.config_data
    components = [c.strip("/") for c in (options.component or config.get("component", []))]
    excludes = list(config.get("exclude", []))
    submodules = submodule_paths(root) + [s.strip("/") for s in config.get("submodules", [])]
    compiler = shlex.split(options.compiler) if options.compiler else (
        shlex.split(config["compiler"]) if config.get("compiler") else None)
    jobs = options.jobs or config.get("jobs") or max(1, min(4, os.cpu_count() or 1))
    timeout = options.timeout or config.get("timeout") or 120
    reg = Registry(root, excludes, submodules)
    report = {"census_version": CENSUS_VERSION}

    db_path = options.compile_commands or os.path.join(root, "compile_commands.json")
    entries, problem, invalid = load_database(db_path)
    db = {"loaded": entries is not None, "problem": problem, "entries": len(entries or []) + invalid,
          "invalid_entries": invalid}
    units, seen = [], set()
    counts = Counter()
    for row in entries or []:
        directory = os.path.realpath(row["directory"])
        try:
            arguments = row["arguments"] if row.get("arguments") else shlex.split(row["command"])
        except ValueError:
            counts["invalid_entries"] += 1
            continue
        counts["with_arguments" if row.get("arguments") else "with_command"] += 1
        source = os.path.normpath(os.path.join(directory, row["file"]))
        real = os.path.realpath(source)
        rel = reg.relative(real)
        if rel is None:
            counts["outside_root"] += 1
            continue
        if reg.excluded(rel) or (components and not any(rel == c or rel.startswith(c + "/")
                                                         for c in components)):
            counts["excluded"] += 1
            continue
        if real in seen:
            counts["duplicate_entries"] += 1
            continue
        seen.add(real)
        # A response file can hold -o, -MD, -x or the source itself, so it is read first.
        # One that cannot be read fails the unit rather than being passed on as it is.
        try:
            arguments = expand_response_files(arguments, directory)
            refused = None
        except ResponseFileError:
            arguments = [a for a in arguments if not a.startswith("@")]
            refused = "response_file"
        lang = language(arguments, source)
        if lang == "cpp":
            counts["cpp_units_skipped"] += 1
            continue
        if lang != "c":
            counts["other_language_skipped"] += 1
            continue
        if not os.path.isfile(real):
            counts["missing_sources"] += 1
        command = preprocess_command(arguments, source, directory, compiler)
        if command is None:
            counts["invalid_entries"] += 1
            continue
        units.append({"directory": directory, "source": source, "real": real, "rel": rel,
                      "command": command, "refused": refused})
    db["invalid_entries"] += counts["invalid_entries"]
    for key in ("with_arguments", "with_command", "outside_root", "excluded", "duplicate_entries",
                "cpp_units_skipped", "other_language_skipped", "missing_sources"):
        db[key] = counts[key]
    db["units"] = len(seen)
    db["units_in_scope"] = len(units)
    if entries is not None and not units and db["problem"] is None:
        db["problem"] = "no_units"
    report["compile_database"] = db

    pre = {"attempted": len(units), "ok": 0, "failed": 0,
           "failure_classes": {name: 0 for name in FAILURE_CLASSES},
           "compiler_version": None, "output_megabytes": 0.0, "analysis_failed": 0}
    output_bytes = 0
    preprocess_seconds = analysis_seconds = 0.0
    ok_sources = set()
    if units:
        first = units[0]
        version_command = ([p.replace("{directory}", first["directory"]) for p in compiler]
                           if compiler else first["command"][:1])
        pre["compiler_version"] = compiler_version(version_command, first["directory"], timeout)
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            queue = deque()
            pending = iter(units)

            def submit():
                unit = next(pending, None)
                if unit is not None:
                    queue.append(pool.submit(timed_unit, unit, timeout))

            for _ in range(jobs * 2):
                submit()
            done = 0
            while queue:
                (unit, output, failure), seconds = queue.popleft().result()
                preprocess_seconds += seconds
                submit()
                done += 1
                if failure:
                    pre["failed"] += 1
                    pre["failure_classes"][failure] += 1
                else:
                    pre["ok"] += 1
                    output_bytes += len(output)
                    ok_sources.add(unit["real"])
                    tick = time.monotonic()
                    try:
                        Unit(reg, output.decode("latin-1"), unit["directory"]).run()
                    except Exception:  # noqa: BLE001 - one unit the reader cannot follow is counted
                        pre["analysis_failed"] += 1
                    analysis_seconds += time.monotonic() - tick
                if log and (done % 25 == 0 or done == len(units)):
                    log(f"census: {done} of {len(units)} units preprocessed")
    pre["output_megabytes"] = round(output_bytes / 1e6, 2)
    report["preprocess"] = pre

    tick = time.monotonic()
    param_writes = split_param_writes(reg)
    report["structs"] = struct_counts(reg)
    report["field_writes"], pointer_sites = write_counts(reg, param_writes)
    report["pointer_struct_types"] = pointer_counts(reg, pointer_sites)
    report["labels"] = {
        **{kind: sum(1 for key in reg.labels if key[2] == kind)
           for kind in ("string_equals_field_read", "format_label_field_read", "json_label_field_read",
                        "string_with_offsetof")},
        "fields_labelled": len(reg.labelled),
    }
    analysis_seconds += time.monotonic() - tick

    files = scope_files(reg, components, ok_sources | {u["real"] for u in units}, entries is None)
    report["conditionals"], line_counts = conditional_report(reg, files)
    report["submodules"] = submodule_report(reg, submodules, units, line_counts)

    tick = time.monotonic()
    report["raw_parse"] = raw_parse_report(reg, files, units, entries is None)
    raw_seconds = time.monotonic() - tick

    failed = pre["failed"] or pre["analysis_failed"] or not db["loaded"] or not units
    report["status"] = "partial" if failed else "ok"
    report["wall_seconds"] = {"total": round(time.monotonic() - started, 2),
                              "compiler_summed": round(preprocess_seconds, 2),
                              "analysis": round(analysis_seconds, 2),
                              "raw_parse": round(raw_seconds, 2)}
    report["self_check"] = "passed"
    return report


def struct_counts(reg):
    project_types = reg.struct_defs
    globals_ = list(reg.globals.values())
    count = instances(reg)
    with_instance = sum(1 for key in project_types if count(key) > 0)
    struct_globals = [(t, s) for t, s in globals_ if t[0] and t[1] == 0]
    return {
        "struct_types": sum(1 for union, _ in project_types.values() if not union),
        "union_types": sum(1 for union, _ in project_types.values() if union),
        "anonymous_types": sum(1 for _, anonymous in project_types.values() if anonymous),
        "file_scope_struct_globals": len(struct_globals),
        "of_which_static": sum(1 for _, static in struct_globals if static),
        "of_which_arrays": sum(1 for t, _ in struct_globals if t[2]),
        "of_which_unions": sum(1 for t, _ in struct_globals if t[0].startswith("u")),
        "file_scope_struct_pointer_globals": sum(1 for t, _ in globals_ if t[0] and t[1] >= 1),
        "types_with_file_scope_instance": with_instance,
    }


ORIGINS = {"param": "from_parameter", "local": "from_local", "global": "from_global",
           "member": "from_member", "call": "from_call", "cast": "from_cast"}


def split_param_writes(reg):
    """Take writes through scalar pointer parameters out of the field-write sites.

    `*out = 0` in any function with an `int *out` parameter has this form, so these are an
    upper bound, not field writes. They are counted apart and left out of `total`.
    """
    taken = {key: value for key, value in reg.sites.items() if key[2] == "passed_pointer"}
    for key in taken:
        del reg.sites[key]
    return taken


def via_macro(reg, key, value, patterns):
    """True when the site's source line does not show both the field and the operator."""
    gid, line, field = key[0], key[1], key[4]
    op_text, op_gid, op_line = value[2], value[3], value[4]
    pattern = patterns.get(op_text)
    if pattern is None:
        pattern = re.compile(r"(?<![=!<>+\-*/%&|^])=(?!=)" if op_text == "=" else re.escape(op_text))
        patterns[op_text] = pattern
    lines = reg.lines(gid)
    source = lines[line - 1] if 0 < line <= len(lines) else ""
    op_lines = reg.lines(op_gid)
    op_source = op_lines[op_line - 1] if 0 < op_line <= len(op_lines) else ""
    has_field = field is None or re.search(r"(?<![\w$])" + re.escape(field) + r"(?![\w$])", source)
    return not (has_field and op_gid == gid and pattern.search(op_source))


def write_counts(reg, param_writes):
    blocks = {name: Counter() for name in ("direct", "pointer", "local_struct", "unresolved")}
    operations = Counter()
    pointer_sites = []
    patterns = {}
    for key, value in reg.sites.items():
        form_name, op = key[2], key[3]
        (form, origin, skey), indexed = value[0], value[1]
        block = blocks[form_name]
        block["sites"] += 1
        operations[op] += 1
        if via_macro(reg, key, value, patterns):
            block["via_macro"] += 1
        if indexed and form_name == "direct":
            block["indexed"] += 1
        if form_name == "pointer":
            block[ORIGINS.get(origin, "from_unknown")] += 1
            if skey is None:
                block["type_unknown"] += 1
            pointer_sites.append(skey)
    params = Counter()
    for key, value in param_writes.items():
        params["sites"] += 1
        params["via_macro"] += via_macro(reg, key, value, patterns)
        params["read_modify_write"] += key[3] != "assign"
        params["in_field_address_callee"] += value[5] in reg.escape_callees
    out = {"total": sum(b["sites"] for b in blocks.values())}
    shapes = {
        "direct": ("sites", "via_macro", "indexed"),
        "pointer": ("sites", "via_macro", "from_parameter", "from_local", "from_global", "from_member",
                    "from_call", "from_cast", "from_unknown", "type_unknown"),
        "local_struct": ("sites", "via_macro"),
        "unresolved": ("sites", "via_macro"),
    }
    for name, keys in shapes.items():
        out[name] = {key: blocks[name][key] for key in keys}
    out["by_operation"] = {op: operations[op] for op in ("assign", "compound", "increment", "decrement")}
    out["field_address_passed"] = len(reg.escapes)
    out["scalar_pointer_param_writes"] = {
        key: params[key] for key in ("sites", "via_macro", "read_modify_write", "in_field_address_callee")}
    return out, pointer_sites


def pointer_counts(reg, pointer_sites):
    count = instances(reg)
    buckets = {}
    for skey in set(s for s in pointer_sites if s):
        found = count(skey)
        buckets[skey] = "no_instance" if found == 0 else "one_instance" if found == 1 else "several_instances"
    out = {"types": len(buckets)}
    for name in ("one_instance", "several_instances", "no_instance"):
        out[name] = sum(1 for b in buckets.values() if b == name)
        out["sites_" + name] = sum(1 for s in pointer_sites if s and buckets[s] == name)
    out["type_unknown"] = sum(1 for s in pointer_sites if not s)
    return out


def conditional_report(reg, files):
    totals = Counter()
    line_counts = {}
    for path in files:
        try:
            counts = conditional_counts(read_text(path), path.endswith(".h"))
        except OSError:
            totals["unreadable_files"] += 1
            continue
        line_counts[path] = counts["lines"]
        totals["files"] += 1
        totals["lines"] += counts["lines"]
        totals["directives"] += counts["directives"]
        totals["include_guards"] += counts["guards"]
        totals["inside_braces"] += counts["inside_braces"]
        totals["inside"] += counts["inside"]
        totals["files_with_conditionals"] += counts["directives"] > 0
        totals["max_depth"] = max(totals["max_depth"], counts["max_depth"])
    return {
        "files": totals["files"],
        "lines": totals["lines"],
        "directives": totals["directives"],
        "per_kloc": round(1000 * totals["directives"] / totals["lines"], 2) if totals["lines"] else 0.0,
        "files_with_conditionals": totals["files_with_conditionals"],
        "include_guards": totals["include_guards"],
        "inside_braces": totals["inside_braces"],
        "max_depth": totals["max_depth"],
        "lines_inside_share": share(totals["inside"], totals["lines"]),
        "unreadable_files": totals["unreadable_files"],
    }, line_counts


def submodule_report(reg, submodules, units, line_counts):
    sub_units = sum(1 for u in units if in_submodule(u["rel"], submodules))
    sub_lines = sum(n for path, n in line_counts.items()
                    if in_submodule(reg.relative(path) or "", submodules))
    sub_files = sum(1 for path in line_counts if in_submodule(reg.relative(path) or "", submodules))
    total_lines = sum(line_counts.values())
    return {"declared": len(submodules), "units": sub_units, "unit_share": share(sub_units, len(units)),
            "files": sub_files, "lines": sub_lines, "line_share": share(sub_lines, total_lines)}


def raw_parse_report(reg, files, units, walk_all):
    out = {"status": "skipped", "reason": None, "files": 0, "files_with_errors": 0, "error_regions": 0,
           "error_line_share": 0.0, "sites_checked": 0, "sites_in_error": 0, "sites_without_function": 0}
    parser, reason = load_tree_sitter()
    if parser is None:
        out["reason"] = reason
        return out
    site_lines = {}
    for key in reg.sites:
        site_lines.setdefault(reg.paths[key[0]], []).append(key[1])
    targets = {u["real"] for u in units if u["real"].endswith(C_SOURCE)} | set(site_lines)
    if walk_all or not units:
        targets |= {f for f in files if f.endswith(C_SOURCE)}
    if not targets:
        out["reason"] = "no_files"
        return out
    lines_total = error_lines = 0
    for path in sorted(targets):
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError:
            continue
        try:
            errors, functions = raw_regions(parser, data)
        except Exception:  # noqa: BLE001 - a parser failure on one file is counted as an error region
            errors, functions = [(0, data.count(b"\n"))], []
        out["files"] += 1
        lines_total += data.count(b"\n") + 1
        if errors:
            out["files_with_errors"] += 1
            out["error_regions"] += len(errors)
            covered = set()
            for first, last in errors:
                covered.update(range(first, last + 1))
            error_lines += len(covered)
        for line in site_lines.get(path, []):
            row = line - 1
            out["sites_checked"] += 1
            if any(first <= row <= last for first, last in errors):
                out["sites_in_error"] += 1
            if not any(first <= row <= last for first, last in functions):
                out["sites_without_function"] += 1
    out["status"] = "ok"
    out["error_line_share"] = share(error_lines, lines_total)
    return out


# ---------------------------------------------------------------- command line


def load_config(path):
    if not path:
        return {}
    try:
        with open(path, "rb") as handle:
            data = json.loads(handle.read())
    except (OSError, ValueError):
        raise CensusError("bad_config") from None
    lists = ("component", "exclude", "submodules")
    if (not isinstance(data, dict)
            or any(k not in lists + ("compiler", "jobs", "timeout") for k in data)
            or any(k in data and not (isinstance(data[k], list) and all(isinstance(v, str) for v in data[k]))
                   for k in lists)
            or ("compiler" in data and not isinstance(data["compiler"], str))
            or ("jobs" in data and not (type(data["jobs"]) is int and data["jobs"] > 0))
            or ("timeout" in data and not (type(data["timeout"]) in (int, float) and data["timeout"] > 0))):
        raise CensusError("bad_config")
    return data


class Arguments(argparse.ArgumentParser):
    """An argument error is a code too: argparse would echo the argument back."""

    def error(self, message):
        print(f"This works: {CALL}\nAll options: python3 {os.path.basename(sys.argv[0])} --help", file=sys.stderr)
        raise CensusError("bad_arguments")


# This file travels alone, without command_help.py.
CALL = f"python3 {os.path.basename(sys.argv[0])} --root . --output census.json"


def parse_args(argv):
    parser = Arguments(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Counts how C code writes to the fields of its structs. Prints counts only, and no name from your code.\n\n"
                    f"Most often\n  In the root of a project with a compile_commands.json, where its compiler is:\n    {CALL}",
        epilog="Guide: docs/tasks/source-census.md in SPT's folder\nNext:  Read census.json before you hand it on. It has numbers and fixed words only.")
    parser.add_argument("--root", default=".", help="repository root (default: current directory)")
    parser.add_argument("--compile-commands", help="compile database (default: ROOT/compile_commands.json)")
    parser.add_argument("--component", action="append",
                        help="directory under ROOT to count; repeat for several (default: every unit)")
    parser.add_argument("--config", help="JSON file with component, exclude, submodules, compiler, jobs, timeout (default: none)")
    parser.add_argument("--compiler", help="compiler command to use (default: each entry's own)")
    parser.add_argument("--jobs", type=int, help="preprocessor processes in parallel (default: up to 4)")
    parser.add_argument("--timeout", type=float, help="seconds per unit (default: 120)")
    parser.add_argument("--output", help="write the counts here (default: standard output)")
    parser.add_argument("--quiet", action="store_true", help="no progress lines on standard error")
    return parser.parse_args(argv)


def main(argv=None):
    try:
        options = parse_args(argv)
        log = None if options.quiet else (lambda text: print(text, file=sys.stderr, flush=True))
        options.config_data = load_config(options.config)
        report = census(options, log)
        text = check_counts_only(report)
    except CensusError as problem:
        print(f"census: {problem.code}", file=sys.stderr)
        return 2
    except Exception:  # noqa: BLE001 - never print a traceback, which could hold paths or names
        print("census: internal_error", file=sys.stderr)
        return 2
    pretty = json.dumps(json.loads(text), indent=2, sort_keys=True) + "\n"
    if options.output:
        try:
            with open(options.output, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(pretty)
        except OSError:
            print("census: output_unwritable", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(pretty)
    return 0


if __name__ == "__main__":
    sys.exit(main())
