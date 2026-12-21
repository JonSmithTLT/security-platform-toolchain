#!/usr/bin/env python3
"""Regenerate the compiler-visible part of the access key from a compiler.

    oracle.py ROOT --backend clang|gcc [--compiler PATH] [--globals g_a,g_b]
    oracle.py ROOT --backend clang|gcc --check expected.json --config base

ROOT is a built fixture with compile_commands.json (see compile_db.py). Each unit is
compiled with its own arguments from that file, plus what the backend needs:

- clang: `-fsyntax-only -Xclang -ast-dump=json`, read node by node;
- gcc: `-fdump-tree-gimple-lineno`, the GIMPLE dump with a location on every statement.

Each row is an access the compiler can see: file, line, enclosing function, kind, the
lvalue as written (`expr`, temporaries and macros undone), and for an escape the callee
and argument index. A row is kept when its lvalue is rooted at a tracked file-scope
variable (checked by declaration, so a local of the same name is not one), or when it
goes through a pointer.

What a compiler cannot say is not here: which instance a pointer reaches, the resolution
method, guards, dump labels and call paths. The key holds those by hand. GIMPLE lowers
`++`, `+= 1` and `x = x + 1` to the same load, add and store, so the gcc backend gives
`rmw` without the operator. It also has no rows for file-scope initializers.

--check compares the rows with the key's projection for one configuration and exits 1,
printing both differences, if they are not equal.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


DEFAULT_GLOBALS = ("g_link", "g_store", "g_conf", "g_pool", "g_tally")
FIELDS = ("file", "line", "function", "kind", "expr", "callee", "arg")


def row(file, line, function, kind, expr, callee=None, arg=None):
    return dict(file=file, line=line, function=function, kind=kind, expr=expr, callee=callee, arg=arg)


def unit_arguments(entry):
    """The unit's own arguments without the compiler, -c and -o."""
    args = list(entry["arguments"])[1:]
    kept, skip = [], False
    for arg in args:
        if skip:
            skip = False
        elif arg == "-o":
            skip = True
        elif arg != "-c":
            kept.append(arg)
    return kept


# ---------------------------------------------------------------- clang JSON AST


def fill_locations(node, state=None):
    """Clang writes a location's file and line only when they change. Fill them in."""
    state = state if state is not None else {"file": None, "line": None}
    if isinstance(node, dict):
        if "spellingLoc" in node or "expansionLoc" in node:
            for key in ("spellingLoc", "expansionLoc"):
                if key in node:
                    fill_locations(node[key], state)
            return
        if "col" in node or "offset" in node:
            if "file" in node:
                state["file"] = node["file"]
            if "line" in node:
                state["line"] = node["line"]
            node["file"], node["line"] = state["file"], state["line"]
            return
        for value in node.values():
            fill_locations(value, state)
    elif isinstance(node, list):
        for value in node:
            fill_locations(value, state)


def where(node):
    """File and line of a node's start, at its macro expansion point if any."""
    loc = node.get("range", {}).get("begin") or node.get("loc") or {}
    loc = loc.get("expansionLoc", loc)
    return loc.get("file"), loc.get("line")


def position(items, item):
    """Index of item in items by identity: equal dictionaries are different nodes."""
    return next(i for i, value in enumerate(items) if value is item)


def strip(node):
    while node.get("kind") in ("ParenExpr", "ImplicitCastExpr"):
        node = node["inner"][0]
    return node


class ClangUnit:
    def __init__(self, ast, tracked):
        self.tracked = set(tracked)
        self.globals = {}
        self.rows = []
        for decl in ast.get("inner", []):
            if decl.get("kind") == "VarDecl":
                self.globals[decl["id"]] = decl["name"]
        for decl in ast.get("inner", []):
            file, _ = where(decl)
            if not file or file.startswith(("/", "<")):
                continue
            if decl.get("kind") == "FunctionDecl" and any(
                    child.get("kind") == "CompoundStmt" for child in decl.get("inner", [])):
                self.visit(decl, [], decl["name"])
            elif decl.get("kind") == "VarDecl" and decl.get("inner"):
                self.visit(decl, [], None)

    def spell(self, node):
        """(text, through_pointer, root_name, root_is_global) for an lvalue, or None."""
        node = strip(node)
        kind = node.get("kind")
        if kind == "DeclRefExpr":
            decl = node.get("referencedDecl", {})
            if decl.get("kind") != "VarDecl" and decl.get("kind") != "ParmVarDecl":
                return None
            return decl["name"], False, decl["name"], decl.get("id") in self.globals
        if kind == "MemberExpr":
            base = self.spell(node["inner"][0])
            if base is None:
                return None
            text, pointer, root, is_global = base
            arrow = node.get("isArrow", False)
            return f"{text}{'->' if arrow else '.'}{node['name']}", pointer or arrow, root, is_global
        if kind == "UnaryOperator" and node.get("opcode") == "*":
            base = self.spell(node["inner"][0])
            if base is None:
                return None
            return "*" + base[0], True, base[2], base[3]
        if kind == "CallExpr":
            callee = strip(node["inner"][0])
            if callee.get("kind") == "DeclRefExpr":
                name = callee["referencedDecl"]["name"]
                return f"{name}()", False, name, False
        return None

    def wanted(self, node):
        spelled = self.spell(node)
        if spelled is None:
            return None
        text, pointer, root, is_global = spelled
        if pointer or (is_global and root in self.tracked):
            return text
        return None

    def visit(self, node, parents, function):
        if not isinstance(node, dict):
            return
        kind = node.get("kind")
        if kind in ("DeclRefExpr", "MemberExpr") or (kind == "UnaryOperator" and node.get("opcode") == "*"):
            self.consider(node, parents, function)
        if kind == "UnaryExprOrTypeTraitExpr":
            return
        for child in node.get("inner", []):
            self.visit(child, parents + [node], function)

    def consider(self, node, parents, function):
        text = self.wanted(node)
        if text is None or node.get("suppressed"):
            return
        chain = [p for p in parents if p.get("kind") != "ParenExpr"]
        if not chain:
            return
        parent = chain[-1]
        pkind = parent.get("kind")
        if pkind == "MemberExpr" and not parent.get("isArrow"):
            return
        file, line = where(node)
        add = lambda kind, **extra: self.rows.append(row(file, line, function, kind, text, **extra))
        child = node if parents[-1] is parent else parents[position(parents, parent) + 1]
        if pkind == "UnaryOperator" and parent["opcode"] in ("++", "--"):
            add("rmw:inc" if parent["opcode"] == "++" else "rmw:dec")
        elif pkind == "CompoundAssignOperator" and parent["inner"][0] is child:
            add("rmw:compound")
        elif pkind == "BinaryOperator" and parent["opcode"] == "=" and parent["inner"][0] is child:
            same = [n for n in self.lvalues(parent["inner"][1]) if self.wanted(n) == text]
            for other in same:
                other["suppressed"] = True
            add("rmw:compound" if same else "write")
        elif pkind == "ImplicitCastExpr" and parent.get("castKind") == "LValueToRValue":
            add("read")
        elif pkind == "UnaryOperator" and parent["opcode"] == "&":
            above = [p for p in chain[:-1] if p.get("kind") != "ImplicitCastExpr"]
            call = above[-1] if above else None
            if call is not None and call.get("kind") == "CallExpr":
                inner = call["inner"]
                holder = parents[position(parents, call) + 1] if parents[-1] is not call else node
                arg = position(inner, holder) - 1
                callee = strip(inner[0])
                add("escape", callee=callee.get("referencedDecl", {}).get("name"), arg=arg)
            else:
                add("addr")
        elif pkind == "ImplicitCastExpr":
            return
        else:
            add("other:" + str(pkind))

    def lvalues(self, node):
        found = []
        if isinstance(node, dict):
            kind = node.get("kind")
            if kind in ("DeclRefExpr", "MemberExpr") or (kind == "UnaryOperator" and node.get("opcode") == "*"):
                found.append(node)
            for child in node.get("inner", []):
                found.extend(self.lvalues(child))
        return found


def clang_rows(root, entries, compiler, tracked):
    rows = []
    for entry in entries:
        command = [compiler, *unit_arguments(entry), "-fsyntax-only", "-Xclang", "-ast-dump=json"]
        result = subprocess.run(command, cwd=entry["directory"], capture_output=True, check=True, timeout=120)
        ast = json.loads(result.stdout)
        fill_locations(ast)
        rows.extend(ClangUnit(ast, tracked).rows)
    return rows


# ---------------------------------------------------------------- GCC GIMPLE dump


LOCATION = re.compile(r"\[([^\[\]\s]+):(\d+):\d+\] ")
TEMP = r"(?:_\d+|D\.\d+|[A-Za-z_]\w*\.\d+(?:_\d+)?)"
NAME = r"[A-Za-z_]\w*"
LVALUE = re.compile(rf"(\*)?({TEMP}|{NAME})((?:(?:->|\.){NAME})*)")
# GCC 8 prints no return type on the header line; later versions do.
HEADER = re.compile(rf"^(?:[A-Za-z_][\w\s\*]*?[\s\*])?({NAME}) \(.*\)$")
DECL = re.compile(rf"^\s+[A-Za-z_][\w\s\*]*?[\s\*]({NAME}|{TEMP})(?:\[\d*\])?;$")
CALL = re.compile(rf"^({NAME}) \((.*)\)$")


def split_args(text):
    """Split call arguments at top-level commas, keeping string literals whole."""
    args, depth, quote, current, i = [], 0, False, "", 0
    while i < len(text):
        ch = text[i]
        if quote:
            current += ch
            if ch == "\\":
                current += text[i + 1]
                i += 1
            elif ch == '"':
                quote = False
        elif ch == '"':
            quote = True
            current += ch
        elif ch in "([":
            depth += 1
            current += ch
        elif ch in ")]":
            depth -= 1
            current += ch
        elif ch == "," and depth == 0:
            args.append(current.strip())
            current = ""
        else:
            current += ch
        i += 1
    if current.strip():
        args.append(current.strip())
    return args


class GimpleFunction:
    def __init__(self, name, tracked):
        self.name, self.tracked = name, tracked
        self.locals, self.temps, self.seen = set(), {}, {}

    def resolve(self, text):
        """The lvalue as written, or None when text is not an lvalue. A bare temporary is a value."""
        match = LVALUE.fullmatch(text.strip())
        if not match:
            return None
        star, base, rest = match.groups()
        if not star and not rest and re.fullmatch(TEMP, base):
            return None
        base = self.temps.get(base, base)
        return (star or "") + base + rest

    def keep(self, expr):
        if expr is None:
            return False
        if "->" in expr or expr.startswith("*"):
            return True
        root = re.match(NAME, expr).group(0)
        return root in self.tracked and root not in self.locals

    def note(self, file, line, kind, expr, callee=None, arg=None):
        if self.keep(expr):
            self.seen.setdefault((file, line, expr, callee, arg), set()).add(kind)

    def statement(self, file, line, text):
        text = text.rstrip(";").strip()
        if text.startswith(("if (", "goto ", "return", "switch ", "<", "//")) or not text:
            if text.startswith("if ("):
                for operand in re.split(r" (?:[<>=!]=|[<>]) ", text[4:text.index(")")]):
                    self.note(file, line, "load", self.resolve(operand))
            return
        lhs, sep, rhs = text.partition(" = ")
        if not sep:
            lhs, rhs = None, text
        call = CALL.match(rhs)
        if call:
            for index, arg in enumerate(split_args(call.group(2))):
                if arg.startswith("&"):
                    self.note(file, line, "escape", self.resolve(arg[1:]), call.group(1), index)
                else:
                    self.note(file, line, "load", self.resolve(arg))
            if lhs and re.fullmatch(TEMP, lhs):
                self.temps[lhs] = call.group(1) + "()"
        elif rhs.startswith("&"):
            self.note(file, line, "addr", self.resolve(rhs[1:]))
        else:
            loaded = self.resolve(rhs)
            if loaded is not None:
                self.note(file, line, "load", loaded)
            if loaded is not None and lhs and re.fullmatch(TEMP, lhs):
                self.temps[lhs] = loaded
        if lhs is not None and not re.fullmatch(TEMP, lhs):
            self.note(file, line, "store", self.resolve(lhs))

    def rows(self):
        out = []
        for (file, line, expr, callee, arg), kinds in self.seen.items():
            if "escape" in kinds:
                out.append(row(file, line, self.name, "escape", expr, callee, arg))
            elif "addr" in kinds:
                out.append(row(file, line, self.name, "addr", expr))
            elif "store" in kinds:
                out.append(row(file, line, self.name, "rmw" if "load" in kinds else "write", expr))
            else:
                out.append(row(file, line, self.name, "read", expr))
        return out


def parse_gimple(text, tracked):
    rows, function = [], None
    for raw in text.splitlines():
        header = HEADER.match(raw)
        if header and not raw.startswith((" ", "[", "{", "}")):
            if function:
                rows.extend(function.rows())
            function = GimpleFunction(header.group(1), set(tracked))
            continue
        if function is None:
            continue
        located = LOCATION.match(raw.strip())
        if not located:
            decl = DECL.match(raw)
            if decl and "=" not in raw:
                function.locals.add(decl.group(1))
            continue
        file, line = located.group(1), int(located.group(2))
        function.statement(file, line, LOCATION.sub("", raw.strip()))
    if function:
        rows.extend(function.rows())
    return rows


def gcc_rows(root, entries, compiler, tracked):
    rows = []
    with tempfile.TemporaryDirectory() as work:
        for number, entry in enumerate(entries):
            dump = Path(work) / f"unit{number}.gimple"
            command = [compiler, *unit_arguments(entry), "-c", "-o", str(Path(work) / f"unit{number}.o"),
                       f"-fdump-tree-gimple-lineno={dump}"]
            subprocess.run(command, cwd=entry["directory"], capture_output=True, check=True, timeout=120)
            rows.extend(parse_gimple(dump.read_text(encoding="utf-8"), tracked))
    return rows


# ---------------------------------------------------------------- key projection


def projection(key, config, backend):
    """The rows a compiler backend should report for the key in one configuration."""
    out = []
    for item in key["rows"]:
        if config not in item["configs"]:
            continue
        if backend == "gcc" and item["function"] is None:
            continue
        kind = item["kind"]
        if kind == "rmw":
            kind = "rmw" if backend == "gcc" else f"rmw:{item['op']}"
        out.append(row(item["file"], item["line"], item["function"], kind, item["expr"],
                       item.get("callee"), item.get("arg")))
    return out


def as_set(rows):
    return {tuple(r[name] for name in FIELDS) for r in rows}


def compare(found, expected):
    found, expected = as_set(found), as_set(expected)
    return sorted(expected - found, key=str), sorted(found - expected, key=str)


def run(root, backend, compiler=None, tracked=DEFAULT_GLOBALS):
    entries = json.loads((Path(root) / "compile_commands.json").read_text(encoding="utf-8"))
    compiler = compiler or shutil.which(backend)
    if not compiler:
        raise SystemExit(f"no {backend} compiler found")
    collect = clang_rows if backend == "clang" else gcc_rows
    rows = collect(root, entries, compiler, tracked)
    return sorted(rows, key=lambda r: (r["file"], r["line"], r["expr"], r["kind"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", type=Path)
    parser.add_argument("--backend", choices=("clang", "gcc"), required=True)
    parser.add_argument("--compiler", help="compiler program (default: the backend name on PATH)")
    parser.add_argument("--globals", help="comma-separated tracked globals (default: the key's, or the fixture's)")
    parser.add_argument("--check", type=Path, metavar="KEY", help="compare with this answer key")
    parser.add_argument("--config", help="configuration the compile database was written for")
    args = parser.parse_args(argv)
    key = json.loads(args.check.read_text(encoding="utf-8")) if args.check else None
    tracked = (args.globals.split(",") if args.globals else key["globals"] if key else DEFAULT_GLOBALS)
    rows = run(args.root, args.backend, args.compiler, tracked)
    if key is None:
        json.dump({"backend": args.backend, "rows": rows}, sys.stdout, indent=1)
        sys.stdout.write("\n")
        return 0
    if not args.config:
        parser.error("--check needs --config")
    missing, extra = compare(rows, projection(key, args.config, args.backend))
    for label, items in (("missing from the compiler's rows", missing), ("not in the key", extra)):
        for item in items:
            print(f"{label}: {dict(zip(FIELDS, item))}")
    print(f"{args.backend} {args.config}: {len(rows)} rows, {len(missing)} missing, {len(extra)} extra")
    return 1 if missing or extra else 0


if __name__ == "__main__":
    sys.exit(main())
