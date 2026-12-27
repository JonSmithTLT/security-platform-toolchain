"""Runs inside gdb: one run of a program, and whether it reaches the lines that a change touched.

changed_lines.py starts it with PLAN, the path of a JSON file with `files` ({name: [line, ...]}) and `answer`, where the
answer goes. Each address that the debug information gives for a changed line gets a breakpoint, and so does every other
address of the functions around these lines. Each one stops the program once.
"""

import json
import re
import traceback

import gdb

MAX_ADDRESSES = 30000
TABLE_LINE = re.compile(r"^\d+\s+(\d+)\s+(0x[0-9a-f]+)\s+0x[0-9a-f]+ ?(Y| )")

with open(PLAN, encoding="utf-8") as plan_file:  # noqa: F821 -- gdb sets it before this file runs
    PLAN_DATA = json.load(plan_file)
FILES = PLAN_DATA["files"]
ANSWER = {"files": {name: {} for name in FILES}, "ran": [], "near": [], "unoptimized": [], "begins": [], "other_process": False, "exit_code": None, "ended": False, "error": ""}

watched = {}  # address: its breakpoint, or None once it was reached
means = {}  # address: what it says when it is reached, as pairs of a list of ANSWER and a (path, line)
known_objects = set()
stopped_at = []


def tables():
    """The line tables of the changed files: (name in the diff, path in the build) and [(line, address, is a statement)]."""
    found = {}
    for name in FILES:
        pattern = re.sub(r"[^\w.-]", ".", name.rsplit("/", 1)[-1]) + "$"
        gdb.execute("maint expand-symtabs " + pattern, to_string=True)
        rows = None
        for text in gdb.execute("maint info line-table " + pattern, to_string=True).split("\n"):
            if text.startswith("symtab: "):
                path = text[len("symtab: "):].rsplit(" ((struct symtab", 1)[0]
                rows = found.setdefault((name, path), []) if path == name or path.endswith("/" + name) else None
            elif text.startswith(("objfile: ", "compunit_symtab: ")):
                rows = None
            elif rows is not None:
                row = TABLE_LINE.match(text)
                if row:
                    rows.append((int(row.group(1)), int(row.group(2), 16), row.group(3) == "Y"))
    return found


def functions(address):
    """The functions that an address is in, the innermost first: inlined ones, and last the one that was called."""
    found = []
    block = gdb.block_for_pc(address)
    while block is not None and not block.is_static and not block.is_global:
        if block.function is not None:
            found.append(block)
        block = block.superblock
    return found


def unoptimized(address):
    producer = getattr(gdb.find_pc_line(address).symtab, "producer", None) or ""
    levels = re.findall(r"(?:^| )-O(\S*)", producer)
    return producer.startswith("GNU") and (not levels or levels[-1] == "0")


def note(address, kind, path, line):
    means.setdefault(address, set()).add((kind, (path, line)))


def scan():
    """Find the addresses in what is loaded now."""
    for (name, path), rows in tables().items():
        lines = ANSWER["files"][name].setdefault(path, [])
        for line in FILES[name]:
            own = [row for row in rows if row[0] == line]
            if own and line not in lines:
                lines.append(line)
            around = []
            for _line, address, statement in own:
                # Without optimization, a second statement on the line is marked as no start of one, and is still the line.
                note(address, "ran" if statement or unoptimized(address) else "near", path, line)
                inside = functions(address)
                if any(line in (block.function.line, gdb.find_pc_line(block.start).line) for block in inside) and (path, line) not in ANSWER["begins"]:
                    ANSWER["begins"].append((path, line))
                here = [block for block in inside if block.function.symtab.fullname() == path and block.function.line <= line]
                if here:
                    ends = [row[0] for row in rows if here[0].start <= row[1] < here[0].end]
                    around.append((here[0].function.line, max(ends + [line])))
                else:
                    around.append((line, line))
            if own and all(unoptimized(row[1]) for row in own) and (path, line) not in ANSWER["unoptimized"]:
                ANSWER["unoptimized"].append((path, line))
            # The compiler can put a copy of the function into another one and leave out the changed line there.
            for first, last in set(around):
                for near, address, _statement in rows:
                    if first <= near <= last:
                        note(address, "near", path, line)
                        for block in functions(address)[-1:]:
                            note(block.start, "near", path, line)
    if len(means) > MAX_ADDRESSES:
        raise RuntimeError("the functions around the changed lines are too large to watch")
    for address in means:
        if address not in watched:
            watched[address] = gdb.Breakpoint("*%#x" % address, internal=True)
            watched[address].silent = True


def on_stop(event):
    stopped_at.extend(getattr(event, "breakpoints", []))


def on_exit(event):
    ANSWER["ended"] = True
    ANSWER["exit_code"] = getattr(event, "exit_code", None)


def look():
    """What the program stopped for."""
    here = list(stopped_at)
    del stopped_at[:]
    for address, one in list(watched.items()):
        if one is not None and any(one == hit for hit in here):
            for kind, place in sorted(means[address]):
                if place not in ANSWER[kind]:
                    ANSWER[kind].append(place)
            one.delete()
            watched[address] = None
    for one in here:
        if one.is_valid() and one.type == gdb.BP_CATCHPOINT:
            ANSWER["other_process"] = True
            one.delete()
    # A library that was closed and opened again can be at another address.
    objects = {(one.filename, id(one)) for one in gdb.objfiles()}
    if objects - known_objects:
        known_objects.update(objects)
        scan()


try:
    gdb.events.stop.connect(on_stop)
    gdb.events.exited.connect(on_exit)
    gdb.execute("set stop-on-solib-events 1")
    for what in ("fork", "vfork", "exec"):
        gdb.execute("catch " + what, to_string=True)
    gdb.execute("starti", to_string=True)
    while not ANSWER["ended"]:
        look()
        gdb.execute("continue", to_string=True)
except Exception as exc:  # the answer is "not known" then, with this as the reason
    ANSWER["error"] = str(exc) or type(exc).__name__
    print(traceback.format_exc())
with open(PLAN_DATA["answer"], "w", encoding="utf-8") as answer_file:
    json.dump(ANSWER, answer_file)
