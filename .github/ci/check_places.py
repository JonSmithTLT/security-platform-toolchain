#!/usr/bin/env python3
"""Check that each fact in SPT has one place, and that nobody adds a second one without saying so.

It reads the programs and finds each table, each small file that keeps something, each command and each address that
answers. All of them are in places.toml, with the fact that they hold and who reads it. One that is missing there fails,
and so does one there that is gone. docs/ci.md says what to do then, and what this check can't see.

Exit status: 0 all are listed, 1 something is not, 2 the list can't be read or the check finds nothing.
"""

import ast
import re
import subprocess
import sys
import tomllib
from collections import defaultdict
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
LIST = ".github/ci/places.toml"
# What people get, and the sample site, which reads it. Tests and CI keep nothing for anybody.
FOLDERS = ("agents/", "catalog/", "commands/", "common/", "data-bundles/", "examples/results-site/", "images/", "mcp-servers/", "scripts/", "skills/")
KINDS = ("tables", "files", "commands", "addresses")
ENDINGS = "json|jsonl|ndjson|sqlite3?|db|toml|lock|pid|csv|tsv|txt|ya?ml|ini|duckdb|parquet|pickle|pkl|dat|spr|cursor|sarif|xml"
FILE = re.compile(rf"(?:^|/)([\w*.-]*[\w*]\.(?:{ENDINGS}))$")
IN_TEXT = re.compile(rf"(?<![\w*.-])[\w*.-]*[\w*]\.(?:{ENDINGS})\b(?![\w(*-]|\.\w)")
# The form of a file says nothing about where a fact is, and STORE.db in a help text stands for a name that somebody chooses.
FORM = re.compile(r"^(?:FINDING|RECORD|STORE)\.\w+$|\.schema\.json$|^spt\.[\w-]+\.\d+\.json$|^sarif-[\d.]+\.json$")
# Without the tables that end with the connection.
TABLE = re.compile(r"\bCREATE\s+(?:VIRTUAL\s+)?(?:TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?(?!temp\.)[\"'`\[]?([\w.*]+)[\"'`\]]?\s*(?:\(|AS\b|USING\b)", re.IGNORECASE)
ADDRESS = re.compile(r"/[a-z][\w.-]*(?:/[\w.{}*-]+)*/?")
SYSTEM = re.compile(r"/(?:artifacts|bin|data|dev|etc|exports|home|index|media|mnt|node_modules|nonexistent|opt|proc|projects|root|run|sbin|spt|srv|sys|tmp|usr|var|workspace)(?:/|$)")
SERVES = re.compile(r"\b(?:uvicorn|starlette|fastapi|flask|aiohttp\.web|http\.server|BaseHTTPRequestHandler|start_server|(?<!net\.)createServer|mcp_http)\b")
# A word that makes a program a second way to ask, as an option or as a command of a shell program.
WORDS = "changes|health|heartbeat|history|latest|list|progress|show|since|status"
ASKS = re.compile(rf"--(?:{WORDS})(?:-(?:file|json|only))?")
ASKS_IN_TEXT = re.compile(rf"""(?<=["'])--(?:{WORDS})(?=["'])|(?m:(?<=^)[ \t]*(?:--)?(?:{WORDS})(?=[)|]))""")
WRITTEN = re.compile(rf"""(?:>|\btee\b(?: -a)?)\s*["']?[^\s"';&|]*?([\w*.-]*[\w*]\.(?:{ENDINGS}))\b""")

def text_of(node):
    """A text as far as the code has it, with * for the rest, or None if it is none."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        return "".join(part.value if isinstance(part, ast.Constant) else "*" for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = text_of(node.left), text_of(node.right)
        return None if left is None and right is None else (left or "*") + (right or "*")
    return None


def called(node):
    return node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")


def constants(tree):
    """The texts that a module gives a name, such as TOOL = "server_status", and the first words of its tables and lists of names."""
    texts, keys = {}, {}
    for node in tree.body:
        for target in node.targets if isinstance(node, ast.Assign) else ():
            pairs = zip(target.elts, node.value.elts) if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple) else [(target, node.value)]
            for name, value in pairs:
                if isinstance(name, ast.Name) and text_of(value) is not None:
                    texts[name.id] = text_of(value)
                elif isinstance(name, ast.Name) and isinstance(value, ast.Dict):
                    keys[name.id] = value.keys
                elif isinstance(name, ast.Name) and isinstance(value, (ast.List, ast.Tuple)):
                    keys[name.id] = [row.elts[0] if isinstance(row, ast.Tuple) and row.elts else row for row in value.elts]
    return texts, keys


def in_python(path, source, modules):
    """What one Python program has, as pairs of a kind and a name. A name without letters stands for the program itself."""
    tree = ast.parse(source)
    own, keys = constants(tree)
    above = {part: node for node in ast.walk(tree) for part in ast.iter_child_nodes(node)}

    def rows(target, source):
        """What the first name of a loop goes through: for name, more in PROGRAMS.items()."""
        if isinstance(source, ast.Call) and isinstance(source.func, ast.Attribute) and source.func.attr in ("items", "keys"):
            source = source.func.value
        if isinstance(source, ast.Name):
            return keys.get(source.id, [])
        each = source.elts if isinstance(source, (ast.List, ast.Tuple)) else []
        return [row.elts[0] if isinstance(target, ast.Tuple) and isinstance(row, ast.Tuple) else row for row in each]

    def words(node):
        """What a name can stand for. An asterisk if the code does not say it."""
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            return [modules.get(node.value.id, {}).get(node.attr, "*")]
        if not isinstance(node, ast.Name):
            return [text_of(node) or "*"]
        here = node
        while here := above.get(here):
            for loop in [here] if isinstance(here, ast.For) else getattr(here, "generators", []):
                first = loop.target.elts[0] if isinstance(loop.target, ast.Tuple) else loop.target
                if isinstance(first, ast.Name) and first.id == node.id:
                    return [word for row in rows(loop.target, loop.iter) if row for word in words(row)] or ["*"]
            # A function that makes the command, such as command("list", "All bugs"): what its calls say.
            if isinstance(here, ast.FunctionDef) and node.id in (names := [one.arg for one in here.args.args if one.arg not in ("self", "cls")]):
                place = names.index(node.id)
                inside = set(ast.walk(here))
                calls = [call for call in above if isinstance(call, ast.Call) and called(call) == here.name and call not in inside]
                return [word for call in calls for word in (words(call.args[place]) if len(call.args) > place else ["*"])] or ["*"]
        return [own.get(node.id, "*")]

    if re.search(r"^if __name__ == ", source, re.MULTILINE):
        yield "commands", ""
    serves, skipped = SERVES.search(source), set()
    for node in ast.walk(tree):
        # A description is no name.
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            skipped.add(id(node.value))
        elif isinstance(node, (ast.BinOp, ast.JoinedStr)) and id(node) not in skipped and text_of(node) is not None:
            skipped.update(id(part) for part in ast.walk(node) if part is not node)
        said = None if id(node) in skipped else text_of(node)
        if said is not None:
            yield from (("tables", name) for name in TABLE.findall(said))
            name = None if "://" in said or " " in said else FILE.search(said)
            if name:
                yield "files", name[1]
            if serves and ADDRESS.fullmatch(said) and not SYSTEM.match(said) and not name:
                yield "addresses", said
        if isinstance(node, ast.Call):
            first = node.args[0] if node.args else None
            if called(node) == "add_parser" and first:
                yield from (("commands", word) for word in words(first))
            elif called(node) == "add_argument":
                yield from (("commands", text_of(one)) for one in node.args if ASKS.fullmatch(text_of(one) or ""))
            elif called(node) == "with_suffix" and FILE.search("*" + (text_of(first) or "")):
                yield "files", "*" + text_of(first)
            elif called(node) == "Tool":
                yield from (("addresses", word) for part in node.keywords if part.arg == "name" for word in words(part.value))
        elif isinstance(node, ast.Dict):
            # The tools of a server: {"find_type": Tool(...)}.
            yield from (("addresses", word) for key, value in zip(node.keys, node.values)
                        if key and isinstance(value, ast.Call) and called(value) in ("Tool", "Route", "route") for word in words(key))


def in_others(path, source):
    """The same for shell, SQL, Java and JavaScript, from the text alone."""
    name = PurePosixPath(path).name
    shell = name.endswith(".sh") or source.startswith("#!") and not name.endswith("js")
    remark = r"--[^\n]*" if name.endswith(".sql") else r"(?m:^\s*(?:#|//|\*|/\*).*$)" if shell or "Dockerfile" in name else r"(?m:^\s*(?:\*|/\*).*$)|(?<!:)//.*"
    source = re.sub(remark, "", source)
    yield from (("tables", table) for table in TABLE.findall(source))
    if name.endswith(".sql"):
        return
    source = re.sub(r"\$\{[^{}]*\}|\$\w+|%0?\d*[ds]|\bprocess\.pid\b", "*", re.sub(r"https?://[^\s\"'`]+", "", source))
    if "Dockerfile" in name:
        # What it copies is in the repository. What it writes is new.
        yield from (("files", file) for file in WRITTEN.findall(source))
        return
    yield from (("files", file) for file in IN_TEXT.findall(source))
    yield from (("commands", word.strip()) for word in ASKS_IN_TEXT.findall(source))
    if shell:
        yield "commands", ""
    elif SERVES.search(source):
        yield from (("addresses", address) for address in re.findall(r"""["'`](/[a-z][\w/*-]*)["'`]""", source) if not SYSTEM.match(address))


def found(root=ROOT):
    """Everything that the programs have: {(kind, name): {path}}.

    All but an address are named with their program, as in scripts/spt: init. So a status.json elsewhere is a new one.
    """
    listed = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *FOLDERS], cwd=root, check=True, capture_output=True, text=True).stdout
    sources, python = {}, {}
    for path in sorted({*listed.split("\0")} - {""}):
        name = PurePosixPath(path)
        if {"tests", "fixtures"} & set(name.parts) or re.search(r"(?:^test_|\.test\.)", name.name) or not (root / path).is_file():
            continue
        plain = not name.suffix and (root / path).read_bytes()[:2] == b"#!"
        if plain or name.suffix in (".py", ".sh", ".sql", ".java", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts") or "Dockerfile" in name.name:
            sources[path] = source = (root / path).read_text(encoding="utf-8")
            if name.suffix == ".py" or re.match(r"#!.*python", source):
                python[path] = source
    modules = {PurePosixPath(path).stem: constants(ast.parse(source))[0] for path, source in python.items()}
    places = defaultdict(set)
    for path, source in sources.items():
        for kind, name in in_python(path, source, modules) if path in python else in_others(path, source):
            if kind == "files" and FORM.search(name):
                continue
            if kind != "addresses" or "*" in name:
                name = f"{path}: {name}" if name else path
            places[kind, name].add(path)
    return places


NEEDS = {
    "truth": "the one place of a fact",
    "copy": "made from the place in `of`, and can be made `again`",
    "door": "another way to read the place in `of`, which keeps nothing",
    "work": "only for the time of a job or a setup, and nobody asks it later",
    "theirs": "belongs to another program or to your project. SPT reads it, or writes it for that program",
}
FIELDS = {"fact", "is", "of", "again", "read_by", "planned", *KINDS}


def named(places):
    """Every name in the list with the places that have it, and what is wrong in the list itself."""
    where, wrong, facts = defaultdict(list), [], {}
    for key, place in places.items():
        said, kind = [], place.get("is")
        if kind not in NEEDS:
            wrong.append(f"{key}: `is` must be one of {', '.join(NEEDS)}.")
        wrong += [f"{key}: nothing knows the field {field}." for field in sorted(place.keys() - FIELDS)]
        if not place.get("fact"):
            wrong.append(f"{key}: `fact` must say what somebody learns there.")
        elif kind == "truth" and facts.setdefault(place["fact"].casefold(), key) != key:
            wrong.append(f"{key}: {facts[place['fact'].casefold()]} is the truth for the same fact. One of them has to go, or is a copy of the other.")
        if kind in ("truth", "copy", "door") and not place.get("read_by"):
            wrong.append(f"{key}: `read_by` must say who reads it. What nobody reads goes.")
        of = place.get("of", [])
        if kind in ("copy", "door") and not of:
            wrong.append(f"{key}: `of` must name the place that it is a {kind} of.")
        if kind == "copy" and not place.get("again"):
            wrong.append(f"{key}: `again` must say how the copy is made again.")
        for one in [of] if isinstance(of, str) else of:
            if places.get(one, {}).get("is") not in ("truth", "theirs"):
                wrong.append(f"{key}: {one} is no place with the truth.")
        for kind in KINDS:
            for line in place.get(kind, []):
                path, colon, names = line.partition(": ")
                if kind == "commands" and not colon:
                    said.append((kind, path))
                else:
                    said += [(kind, f"{path}: {name.strip()}" if colon else name.strip()) for name in (names if colon else path).split(",")]
        if not said and place.get("is") != "theirs" and not place.get("planned"):
            wrong.append(f"{key}: it has no table, file, command or address.")
        for name in said:
            where[name].append(key)
    wrong += [f"{' and '.join(keys)}: {name} can have only one place." for (_, name), keys in where.items() if len(keys) > 1]
    return where, wrong


def check(places, programs):
    """All problems, as lines."""
    where, wrong = named(places)
    one = {"tables": "table", "files": "file", "commands": "command", "addresses": "address"}
    new = []
    for (kind, name), paths in sorted(programs.items()):
        if (kind, name) not in where:
            new.append(f"new {one[kind]}: {name}" + ("" if any(name.startswith(path) for path in paths) else f"  in {', '.join(sorted(paths))}"))
    gone = [f"{' '.join(where[what])}: no program has the {one[what[0]]} {what[1]} any more. Take it out of the list." for what in sorted(where) if what not in programs]
    return new, gone + wrong


def main():
    try:
        places = tomllib.loads((ROOT / LIST).read_text(encoding="utf-8"))
        programs = found()
    except (OSError, ValueError, SyntaxError, RecursionError, subprocess.CalledProcessError) as error:
        print(f"check_places: {error}", file=sys.stderr)
        return 2
    empty = [kind for kind in KINDS if not any(what == kind for what, _ in programs)]
    if empty:
        print(f"check_places: it found no {' and no '.join(empty)} in the programs, so it does not see what it should.", file=sys.stderr)
        return 2
    new, wrong = check(places, programs)
    if new:
        print(*new, sep="\n")
        print(f"""
Each fact in SPT has one place. {LIST} names all of them, and these are not in it.
1. Look there for the fact. If it has a place, read it from there, and add nothing new.
2. If this belongs to a place that is there, add its name to that place.
3. If it is a new fact, or takes over from an old place, add a place. The old one goes in the same release.
docs/ci.md#one-place-for-each-fact says more.
""")
    if wrong:
        print(*wrong, sep="\n")
    if not new and not wrong:
        print(f"{len(programs)} tables, files, commands and addresses have {len(places)} places.")
    return 1 if new or wrong else 0


if __name__ == "__main__":
    sys.exit(main())
