#!/usr/bin/env python3
"""Check the answer key's hand-written columns against the fixture's source text.

    check_key.py [--key expected.json]

A compiler cannot say which instance a pointer reaches, so the key holds by hand each row's
path and method, its guard, the dump labels and the call paths. These checks read the
fixture's sources and headers and list each place where those columns disagree with the
text. They need no compiler. The exit status is 1 if anything is listed.

- path: every field exists in the struct definitions, in each of the row's configurations.
  For a pointer row, the fields after the last dereference end the path, and the rest of
  the path is an instance of the type the pointer points to.
- method: `direct` and `macro` rows name the path, in the line or in the macro's body.
  `type` goes through a parameter, and the instance is the only one of its type. `alias`
  and `global-alias` go through a local or file-scope pointer set to `&` that instance.
  `join` goes through a getter that returns `&` it, or through `*param` of a function whose
  caller passes its address (an escape row).
- guard: the kind matches the statement on the guard line, the text matches its condition,
  the row is in the arm and no other guard lies between. An early exit's arm returns, and
  it is the last early exit before the row. A row with no guard is at the function's top
  level, after no early exit.
- labels: the path is the printf argument in the same position as its dump key.
- call paths: each call line is in the caller and calls the callee by name, or for an
  indirect edge calls through a function pointer, with the callee named in the caller's file.

The fixture keeps its code simple (one statement per line; function braces in column 0),
and these checks rely on that.
"""

import argparse
import json
import re
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
SUBMODULE = "lib/tally"
CONTROL = re.compile(r"^\s*(?:\}\s*)?(?:if \(|for \(|while \(|switch \(|case\b|default:|else\b)")
FIELD = re.compile(r"^(struct\s+\w+|unsigned|int)\s*(\*?)\s*(\w+);$")
DECLARED = r"(struct\s+\w+|unsigned|int)\s*\*\s*"
STRING = r'"((?:[^"\\]|\\.)*)"'


def sources(folder=HERE):
    """Every fixture file as {path in the built project: lines}."""
    found = {}
    for top, prefix in (("main", ""), ("tally", SUBMODULE + "/")):
        for path in sorted((folder / top).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
                found[prefix + path.relative_to(folder / top).as_posix()] = text.splitlines()
    return found


def type_name(text):
    """'struct link_stats' gives 'link_stats'; a scalar type stays as it is."""
    return text.split()[-1]


def indent(text):
    return len(text) - len(text.lstrip())


def parenthesized(text, start):
    """The text inside the parentheses that open at or after start."""
    begin = text.index("(", start)
    depth = 0
    for i in range(begin, len(text)):
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        if depth == 0:
            return text[begin + 1:i]
    return None


# ---------------------------------------------------------------- macros, structs, functions


def macros(files):
    """Every function-like #define: {name: (parameter, body)}."""
    found = {}
    for lines in files.values():
        i = 0
        while i < len(lines):
            text = lines[i]
            if text.startswith("#define"):
                while text.endswith("\\") and i + 1 < len(lines):
                    i += 1
                    text = text[:-1] + " " + lines[i]
                match = re.match(r"#define (\w+)\((\w*)\)\s*(.*)$", text)
                if match:
                    found[match.group(1)] = (match.group(2), " ".join(match.group(3).split()))
            i += 1
    return found


def expand(defined, name, argument=""):
    parameter, body = defined[name]
    return re.sub(rf"\b{parameter}\b", argument, body) if parameter else body


def list_items(defined, name):
    """The names an X-macro list passes to its parameter, such as frames_in in X(frames_in)."""
    parameter, body = defined[name]
    return re.findall(rf"\b{parameter}\((\w+)\)", body)


def structs(files, configs):
    """Struct types in the headers, and the globals' types.

    Returns ({type: {field: (type, is_pointer, configs)}}, {global: type}). A field under
    #ifdef NAME exists in the configurations whose flags define NAME.
    """
    defined, every = macros(files), frozenset(configs)
    types, globals_ = {}, {}
    for name, lines in files.items():
        if not name.endswith(".h"):
            continue
        active, conditions, nesting, continued = [every], [], [], False
        for line in lines:
            text = line.strip()
            if continued or text.startswith("#define"):
                continued = text.endswith("\\")
                continue
            match = re.match(r"#if(n?)def (\w+)$", text)
            if match:
                on = frozenset(c for c, flags in configs.items() if f"-D{match.group(2)}" in flags)
                condition = every - on if match.group(1) else on
                conditions.append(condition)
                active.append(active[-1] & condition)
                continue
            if text == "#else":
                active[-1] = active[-2] & (every - conditions[-1])
                continue
            if text == "#endif":
                active.pop()
                conditions.pop()
                continue
            match = re.match(r"extern struct (\w+) (\w+);$", text)
            if match:
                globals_[match.group(2)] = match.group(1)
                continue
            match = re.match(r"struct (\w+) \{$", text)
            if match and not nesting:
                nesting.append(match.group(1))
                types[match.group(1)] = {}
                continue
            if not nesting:
                continue
            if text == "struct {":
                anonymous = f"{nesting[-1]}.{len(types)}"
                types[anonymous] = {}
                nesting.append(anonymous)
                continue
            match = re.match(r"\} (\w+);$", text)
            if match:
                anonymous = nesting.pop()
                types[nesting[-1]][match.group(1)] = (anonymous, False, active[-1])
                continue
            if text == "};":
                nesting.pop()
                continue
            fields = [text]
            match = re.match(r"(\w+)\((\w+)\)$", text)
            if match and match.group(1) in defined:
                fields = [expand(defined, match.group(2), item) for item in list_items(defined, match.group(1))]
            for field in fields:
                match = FIELD.match(field)
                if match:
                    types[nesting[-1]][match.group(3)] = (type_name(match.group(1)), bool(match.group(2)), active[-1])
    return types, globals_


def walk(types, globals_, path, config):
    """(type, is_pointer) at the end of a field path in one configuration, or None."""
    head, *fields = path.split(".")
    if head not in globals_:
        return None
    current, pointer = globals_[head], False
    for field in fields:
        entry = types.get(current, {}).get(field)
        if pointer or entry is None or config not in entry[2]:
            return None
        current, pointer, _ = entry
    return current, pointer


def instances(types, globals_, wanted, config):
    """Every path from a global to an instance of a type, without going through pointers."""
    found = []

    def visit(path, current):
        if current == wanted:
            found.append(path)
        for field, (sub, pointer, configs) in types.get(current, {}).items():
            if not pointer and config in configs:
                visit(f"{path}.{field}", sub)

    for name, current in sorted(globals_.items()):
        visit(name, current)
    return found


def functions(files):
    """{name: (file, parameters, first body line, closing line)} for each function definition."""
    found = {}
    for name, lines in files.items():
        for i, line in enumerate(lines):
            match = re.match(r"^[A-Za-z_][\w\s*]*?\b(\w+)\((.*)\)$", line)
            if match and i + 1 < len(lines) and lines[i + 1] == "{":
                found[match.group(1)] = (name, match.group(2), i + 3, lines.index("}", i + 1) + 1)
    return found


# ---------------------------------------------------------------- statements


def arm(lines, number):
    """(first, last, end) lines of the statement or block that the line at number controls."""
    if lines[number - 1].rstrip().endswith("{"):
        depth = 1
        for other in range(number + 1, len(lines) + 1):
            depth += lines[other - 1].count("{") - lines[other - 1].count("}")
            if depth == 0:
                return number + 1, other - 1, other
    return number + 1, number + 1, number + 1


def if_condition(text):
    return parenthesized(text, text.index("if (")) if "if (" in text else None


def returns(lines, number):
    first, last, _ = arm(lines, number)
    return any(lines[n - 1].strip().startswith("return") for n in range(first, last + 1))


def early_exits(lines, first, upto, level):
    """Lines of the top-level ifs before upto whose arm returns."""
    return [n for n in range(first, upto)
            if indent(lines[n - 1]) == level and if_condition(lines[n - 1]) is not None
            and returns(lines, n) and arm(lines, n)[2] < upto]


def controls_between(lines, start, stop):
    return [n for n in range(start, stop) if CONTROL.match(lines[n - 1])]


def guard_problems(row, lines, function):
    _, _, first, last = function
    guard, line = row["guard"], row["line"]
    level = indent(lines[first - 1])
    if guard is None:
        if indent(lines[line - 1]) != level:
            return ["no guard, but the row is not at the function's top level"]
        if early_exits(lines, first, line, level):
            return ["no guard, but an early exit comes before the row"]
        return []
    number, kind, text = guard["line"], guard["kind"], guard["text"]
    if not first <= number <= line <= last:
        return ["the guard line is not in the row's function, before the row"]
    at = lines[number - 1]
    condition = if_condition(at)
    if kind in ("if", "else", "early-exit") and condition is None:
        return [f"the guard line has no if for kind {kind}"]
    if kind == "if":
        start, end, _ = arm(lines, number)
        if text != condition or not start <= line <= end or controls_between(lines, number + 1, line):
            return [f"not the innermost if ({condition}) around the row"]
    elif kind == "else":
        _, _, close = arm(lines, number)
        other = close if lines[close - 1].strip().startswith("} else") else close + 1
        if not lines[other - 1].strip().lstrip("} ").startswith("else"):
            return ["the if on the guard line has no else"]
        start, end, _ = arm(lines, other)
        if text != f"!({condition})" or not start <= line <= end or controls_between(lines, other + 1, line):
            return [f"not in the else arm of if ({condition})"]
    elif kind == "early-exit":
        if text != f"!({condition})" or not returns(lines, number):
            return [f"if ({condition}) on the guard line is not an early exit with that text"]
        exits = early_exits(lines, first, line, level)
        if indent(lines[line - 1]) != level or not exits or exits[-1] != number:
            return [f"if ({condition}) is not the last early exit before the row"]
    elif kind == "loop":
        condition = None
        if "for (" in at:
            parts = parenthesized(at, at.index("for (")).split(";")
            condition = parts[1].strip() if len(parts) == 3 else None
        elif "while (" in at:
            condition = parenthesized(at, at.index("while ("))
        start, end, _ = arm(lines, number)
        if condition is None or text != condition or not start <= line <= end \
                or controls_between(lines, number + 1, line):
            return ["the guard line is not the innermost loop with that condition"]
    elif kind == "case":
        match = re.fullmatch(r"switch \((.*)\) (case .+|default)", text)
        switch = match and next((n for n in range(number - 1, first - 1, -1)
                                 if lines[n - 1].strip().startswith(f"switch ({match.group(1)})")), None)
        if not switch or at.strip() != f"{match.group(2)}:" or line <= number \
                or controls_between(lines, number + 1, line):
            return ["the guard line is not the innermost case label of that switch"]
    elif kind == "short-circuit":
        found = [at.find(f"{text} {op} ") for op in ("&&", "||")]
        found = [i + len(text) + 4 for i in found if i >= 0]
        if number != line or not found or at.find(row["expr"], found[0]) < 0:
            return ["the row is not the right operand of a short circuit on that text"]
    else:
        return [f"unknown guard kind {kind}"]
    return []


# ---------------------------------------------------------------- rows


def pointer_type(name, files, file):
    """The type that a named pointer, or a function returning a pointer, points to."""
    pattern = re.compile(rf"{DECLARED}{re.escape(name)}\b")
    for path in [file, *sorted(p for p in files if p.endswith(".h"))]:
        for line in files[path]:
            match = pattern.search(line)
            if match:
                return type_name(match.group(1))
    return None


def pointee(base, files, file, types):
    """The type the pointer expression base points to: a name or a call, then members."""
    parts = re.split(r"(->|\.)", base)
    current = pointer_type(parts[0].removesuffix("()"), files, file)
    pointer = True
    for op, field in zip(parts[1::2], parts[2::2]):
        entry = types.get(current, {}).get(field)
        if (op == "->") != pointer or entry is None:
            return None
        current, pointer, _ = entry
    return current if pointer else None


def resolution(row, key, files, types, globals_, defined, known):
    """Problems with a row's path and method."""
    path, expr, method, file = row["path"], row["expr"], row["method"], row["file"]
    lines = files[file]
    text = lines[row["line"] - 1]
    out = []
    missing = [config for config in row["configs"] if walk(types, globals_, path, config) is None]
    if missing:
        out.append(f"path is not a field in configuration {', '.join(missing)}")
    if method in ("direct", "macro"):
        if expr != path:
            out.append("a named access whose expr is not its path")
        if method == "direct" and path not in text:
            out.append("direct, but the line does not name the path")
        if method == "macro":
            named = []
            for name, argument in re.findall(r"\b([A-Z][A-Z_]+)\((\w*)\)", text):
                if name in defined:
                    named.append(expand(defined, name))
                    if argument in defined:
                        named += [expand(defined, argument, item) for item in list_items(defined, name)]
            if not any(re.search(rf"{re.escape(path)}\b", body) for body in named):
                out.append("macro, but no macro on the line names the path")
        return out
    if expr.startswith("*"):
        base, after = expr[1:], []
    elif "->" in expr:
        base, _, rest = expr.rpartition("->")
        after = rest.split(".")
    else:
        return out + [f"method {method}, but expr is not through a pointer"]
    fields = path.split(".")
    if after and fields[-len(after):] != after:
        return out + ["the path does not end with the fields after the pointer"]
    prefix = ".".join(fields[:len(fields) - len(after)])
    target = pointee(base, files, file, types)
    if any(walk(types, globals_, prefix, config) != (target, False) for config in row["configs"]):
        out.append(f"{prefix} is not a {target}, the type the pointer points to")
    head = re.match(r"\w+", base).group(0)
    function = known.get(row["function"])
    if function is None or function[0] != file:
        return out + ["the row's function is not defined in its file"]
    _, parameters, first, last = function
    body = lines[first - 1:last - 1]
    # Lines outside every function in the file, from each header line to its closing brace.
    inside = {i for other_file, _, start, end in known.values() if other_file == file
              for i in range(start - 3, end)}
    outside = [line for i, line in enumerate(lines) if i not in inside]
    assigned = rf"\*\s*{head}\s*=\s*&([\w.]+);"
    if base.startswith(head + "()"):
        getter = known.get(head)
        lines_of = files[getter[0]][getter[2] - 1:getter[3] - 1] if getter else []
        expected = "join" if any(line.strip() == f"return &{prefix};" for line in lines_of) else None
    elif expr.startswith("*"):
        passed = any(other["kind"] == "escape" and other["callee"] == row["function"] and other["path"] == path
                     for other in key["rows"])
        expected = "join" if passed and re.search(rf"\*\s*{head}\b", parameters) else None
    elif re.search(rf"\*\s*{head}\b", parameters):
        unique = all(instances(types, globals_, target, config) == [prefix] for config in row["configs"])
        expected = "type" if unique else None
    else:
        local = [m.group(1) for m in (re.search(assigned, line) for line in body) if m]
        file_scope = [m.group(1) for m in (re.search(assigned, line) for line in outside) if m]
        expected = "alias" if local == [prefix] else "global-alias" if file_scope == [prefix] else None
    if expected != method:
        out.append(f"method {method}, but the source gives {expected or 'no resolution to ' + prefix}")
    return out


def label_problems(item, files, defined):
    text = files[item["file"]][item["line"] - 1]
    match = re.search(rf"printf\({STRING}(.*)\);", text)
    if match and re.search(r"\\\"(\w+)\\\": %", match.group(1)):
        keys = re.findall(r"\\\"(\w+)\\\": %", match.group(1))
        arguments = [a.strip() for a in match.group(2).split(",")][1:]
        if item["key"] not in keys or keys.index(item["key"]) >= len(arguments):
            return ["the dump key is not printed on that line"]
        if arguments[keys.index(item["key"])] != item["path"]:
            return [f"the key's printf argument is {arguments[keys.index(item['key'])]}"]
        return []
    match = re.fullmatch(r"\s*(\w+)\((\w+)\)", text)
    if match and match.group(1) in defined and match.group(2) in defined:
        if item["key"] not in list_items(defined, match.group(1)):
            return ["the dump key is not in the macro list on that line"]
        printed = expand(defined, match.group(2), item["key"])
        argument = re.search(r",\s*([\w.]+)\);$", printed)
        if f"#{item['key']}" not in printed or not argument or argument.group(1) != item["path"]:
            return ["the macro does not print the path under that key"]
        return []
    return ["no dump on that line"]


def call_path_problems(item, files, known):
    out = []
    chain = item["chain"]
    for caller, step in zip(chain, chain[1:]):
        found = known.get(caller["function"])
        if found is None:
            out.append(f"{caller['function']} is not defined")
            continue
        file, _, first, last = found
        if not first <= step["line"] <= last:
            out.append(f"line {step['line']} is not in {caller['function']}")
            continue
        text, callee = files[file][step["line"] - 1], step["function"]
        if step["edge"] == "direct":
            ok = re.search(rf"\b{callee}\s*\(", text)
        else:
            whole = "\n".join(files[file])
            ok = re.search(r"(?:\.|->)\w+\s*\(", text) and re.search(rf"\b{callee}\b(?!\s*\()", whole)
        if not ok:
            out.append(f"line {step['line']} in {file} has no {step['edge']} call to {callee}")
    found = known.get(chain[-1]["function"])
    target = item["site"]
    if found is None or found[0] != target["file"] or not found[2] <= target["line"] <= found[3]:
        out.append("the site is not in the last function of the chain")
    return out


def problems(key, folder=HERE):
    """Each disagreement between the key's hand-written columns and the source text."""
    files = sources(folder)
    types, globals_ = structs(files, key["configs"])
    defined, known = macros(files), functions(files)
    out = []
    if sorted(globals_) != sorted(key["globals"]):
        out.append(f"globals: the headers declare {sorted(globals_)}")
    for row in key["rows"]:
        where = f"row {row['file']}:{row['line']} {row['path']}"
        found = resolution(row, key, files, types, globals_, defined, known)
        function = known.get(row["function"])
        if row["function"] is None:
            if row["guard"] is not None or indent(files[row["file"]][row["line"] - 1]):
                found.append("a file-scope row with a guard or indented")
        elif function is None or function[0] != row["file"] or not function[2] <= row["line"] < function[3]:
            found.append(f"the line is not in {row['function']}")
        else:
            found += guard_problems(row, files[row["file"]], function)
        out += [f"{where}: {problem}" for problem in found]
    for item in key.get("labels", []):
        out += [f"label {item['key']}: {p}" for p in label_problems(item, files, defined)]
    for item in key.get("call_paths", []):
        site = item["site"]
        out += [f"call path to {site['file']}:{site['line']}: {p}" for p in call_path_problems(item, files, known)]
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--key", type=Path, default=HERE / "expected.json")
    args = parser.parse_args(argv)
    found = problems(json.loads(args.key.read_text(encoding="utf-8")))
    for problem in found:
        print(problem)
    print(f"{len(found)} problems")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
