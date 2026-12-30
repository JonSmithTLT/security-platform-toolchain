"""Say what a verbose export really contains: what is filled, what is missing and why, and which C can't be trusted.

It reads a finished or unfinished export and changes nothing. It needs only Python, so it also runs without Ghidra and on
exports that exist already. The manifest says what the exporter believes. This module counts again from the records, and
compares them with things that do not come from Ghidra's analysis: the table of functions that a compiler puts into the
program (.eh_frame), and the symbol table of the program itself if it is given.

The headline never says that everything is there. It says that nothing is missing as far as this check can see, and
`cannot_know` lists what it cannot see.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import struct
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from contextlib import suppress
from pathlib import Path

from . import eh_frame, elf_symbols, export_source, trust


FORMAT = "spt.ghidra-verbose-check/1-draft"
EXPORT = "spt.ghidra-verbose/1-draft"
KINDS = ("memory", "data_type", "string", "global", "global_fields", "function")
FAILED = ("timed_out", "error")
# The grades of trust, and the two states of a function without a record. The order is from good to bad.
GRADES = (*trust.GRADES, *FAILED)
# How many names each list in the report has. The counts are always of all.
NAMED = 50
MAX_LINE = 1 << 30
# A function that Ghidra ended this many bytes too early, or this share, is cut. Less is filling between blocks.
CUT_BYTES, CUT_SHARE = 16, 0.02
# The decompiler was in code that the record lacks if it met something at least this often there.
SEEN_EVERY = 256
# One place that it met says enough only about so many bytes.
CLEAR = 64
# A jump of x86 to an address, also one with a condition.
JUMP_TO = re.compile(r"J[A-Z]+\s+0x([0-9a-f]+)$", re.IGNORECASE)
# So much code can follow a call that the compiler wrongly takes for one that returns. More is code with another way in.
NEVER_RUNS = 128
# Code sections where a function table has entries that are no functions of the program.
STUBS = re.compile(r"\.plt|\.init$|\.fini$")
# What fills the space between functions (++ keeps no way back, which costs gigabytes in large filling): NOPs of x86 with any prefix, INT3, zeros, and the NOP of 64-bit ARM.
FILLING = re.compile(rb"(?:[\x66\x2e]{0,14}(?:\x90|\x0f\x1f(?:[\x00\x03]|[\x40\x43].|\x44..|\x80.{4}|\x84.{5}))|\xcc|\x00|\x1f\x20\x03\xd5)++",
                     re.DOTALL)
# JMP and the conditional jumps of x86 with a distance of 32 bits.
LONG_JUMP = re.compile(rb"\xe9|\x0f[\x80-\x8f]")
# A jump to a place that only the program knows, as a switch has.
COMPUTED_JUMP = re.compile(r"(?:NOTRACK )?(?:JMP|BR|JR|BX|BCTR)\b(?!\s+(?:0x)?[0-9a-fA-F]+$)|(?:LDR|ADD|MOV)\w*\s+PC\b|TB[BH]\b", re.IGNORECASE)
# What leaves open where the code goes on.
STOPS = frozenset({"lost_jump", "lost_switch", "bad_instructions", "unimplemented_instructions", "flow_cut", "overlapping_code", "no_c"})
# Functions of other libraries that never return, as the compiler knows too.
NO_WAY_BACK = re.compile(r"(?:std::|__cxxabiv1::)?(?:__stack_chk_fail(?:_local)?|__(?:fortify|chk)_fail|__cxa_(?:re)?throw|__cxa_bad_\w+|"
                         r"__cxa_call_unexpected|_Unwind_Resume|abort|_?_?exit|"
                         r"_Exit|quick_exit|pthread_exit|__assert(?:_perror)?(?:_fail)?|(?:_|__|sig|__sig)?longjmp(?:_chk)?|v?errx?|terminate|__throw_\w+)")
# Names that Ghidra makes up when it knows none.
MADE_UP = re.compile(r"(?:FUN|SUB|LAB|DAT|thunk_FUN|caseD)_[0-9a-fA-F]+")

EMPTY, FILLED, NOT_APPLICABLE, NOT_KNOWN, FAILED_FIELD, NOT_EXPORTED = STATES = (
    "empty", "filled", "does_not_apply", "null_without_reason", "failed", "not_exported")
CUT_BY = {"time": "time", "memory": "memory", "stop": "a person who stopped it"}
SPLIT = {"function": ("decompiled", "comments", "memory"), "global": ("comments",), "string": ("comments",)}
# Fields that only some records of a kind have, and which.
_COMPOSITE = ("structure", "union")
ONLY_SOME = {
    "data_type": {name: (lambda record, classes=classes: record["class"] in classes) for classes, names in {
        _COMPOSITE: ("members", "packed"), ("enum",): ("values",), ("typedef",): ("base_type",),
        ("function_definition",): ("prototype", "return_type", "arguments", "calling_convention", "has_varargs"),
    }.items() for name in names},
    # An address without a symbol in the program has no label, and most symbols have no length.
    "string": dict.fromkeys(("namespace", "label", "symbol_source"), lambda record: False),
    "global": {**dict.fromkeys(("label", "symbol_source", "symbol_length"), lambda record: False),
               "leaf_count": lambda record: record["typed"],
               # Tables of the file format have no fields and no checksum.
               "bytes_sha256": lambda record: record["fields_left_out"] is None},
    "global_fields": dict.fromkeys(("bytes_hex", "pointers"), lambda record: False),
    "function": {f"memory.{name}": lambda record: record["memory"]["status"] == "complete"
                 for name in ("open_arguments", "open_result", "tables", "unknown_bases")},
}
# Lists and texts where nothing is an answer of its own. All other nulls need a reason.
NOTHING = re.compile(r"comments?(\..*)?|description|tags|repeatable|namespace|inside|fields_left_out|thunk_.*|source_archive")


class CheckError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def plain_type(path: str) -> str:
    """The path of a type without the pointers and arrays around it."""
    while True:
        short = path.rstrip()
        digits = short.rstrip("0123456789")
        if short.endswith("]") and (inner := short[:-1].rstrip("0123456789")).endswith("["):
            path = inner[:-1]
        elif digits.endswith("*"):
            path = digits.rstrip("*")
        else:
            return short


def number(address) -> int | None:
    """The number of an address in the memory of the program, or None for one that is elsewhere, such as Stack[0x8]."""
    match = re.fullmatch(r"(?:ram:|0x)?([0-9a-fA-F]+)", address or "")
    return int(match[1], 16) if match else None


class Ranges:
    """Stretches of addresses, [start, end), merged when they are asked for."""

    def __init__(self, items=()):
        self.items, self.starts, self.clean = list(items), [], False

    def add(self, start: int, end: int) -> None:
        if end > start:
            self.items.append((start, end))
            self.clean = False

    def merge(self) -> list:
        if not self.clean:
            merged = []
            for start, end in sorted(map(tuple, self.items)):
                if merged and start <= merged[-1][1]:
                    merged[-1][1] = max(end, merged[-1][1])
                else:
                    merged.append([start, end])
            self.items, self.starts, self.clean = merged, [start for start, _ in merged], True
        return self.items

    def holds(self, address: int) -> bool:
        self.merge()
        at = bisect_right(self.starts, address) - 1
        return at >= 0 and address < self.items[at][1]

    def outside(self, start: int, end: int) -> list[tuple[int, int]]:
        """The parts of [start, end) that are in no stretch."""
        self.merge()
        left, at = [], max(0, bisect_right(self.starts, start) - 1)
        while at < len(self.items) and self.items[at][0] < end:
            low, high = self.items[at]
            at += 1
            if low > start:
                left.append((start, low))
            start = max(start, high)
        if start < end:
            left.append((start, end))
        return left


class Listed:
    """A count with the first names, so that the report stays small for any program."""

    def __init__(self, limit: int = NAMED):
        self.count, self.items, self.limit = 0, [], limit

    def add(self, item) -> None:
        self.count += 1
        if len(self.items) < self.limit:
            self.items.append(item)

    def report(self) -> dict:
        return {"count": self.count, "first": self.items}


def _strict(name: str):
    raise ValueError(f"{name} is no JSON")


def _readable(data: dict, finished: bool) -> bool:
    """Whether the lists have the form that the rest of this check relies on."""
    program = {} if data.get("program") is None else data["program"]
    if not all(isinstance(data.get(name, []), list) for name in ("parts", "derived")):
        return False
    parts = [*data.get("parts", ()), *data.get("derived", ())]
    counts, blocks = data.get("counts") if finished else {}, program.get("memory_blocks") or [] if isinstance(program, dict) else None
    return (isinstance(data.get("kinds"), list) and set(map(str, data["kinds"])) <= set(KINDS) and isinstance(blocks, list)
            and isinstance(program.get("language") or "", str)
            and all(isinstance(part, dict) and isinstance(part.get("path"), str) and type(part.get("bytes")) is int
                    and type(part.get("records")) is int and "sha256" in part and "kind" in part for part in parts)
            and all(isinstance(block, dict) and all(isinstance(block.get(name), str) for name in ("name", "start", "end"))
                    and (number(block["start"]) is None) == (number(block["end"]) is None)
                    and {"initialized", "execute", "write"} <= block.keys() for block in blocks)
            and isinstance(counts, dict) and all(isinstance(counts.get(kind), dict) and {"total", "complete", *FAILED} <= counts[kind].keys()
                                                 for kind in (counts or ())))


def read_state(folder: Path, source=None) -> tuple[dict, bool]:
    """The manifest, or the last checkpoint of an export that is not finished."""
    for name, finished in (("manifest.json", True), ("checkpoint.json", False)):
        if finished and source is None:
            continue
        try:
            data = json.loads(source.data if finished else (folder / name).read_bytes(), parse_constant=_strict)
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError):
            raise CheckError("EXPORT_INVALID", f"{name} cannot be read") from None
        if not isinstance(data, dict) or EXPORT not in (data.get("format"), data.get("export_format")):
            raise CheckError("EXPORT_INVALID", f"{name} is not of an export that this check knows ({EXPORT})")
        if not _readable(data, finished):
            raise CheckError("EXPORT_INVALID", f"{name} lacks what every export has")
        return data, finished
    raise CheckError("EXPORT_UNKNOWN", "there is no export in this folder: it has no manifest.json, no checkpoint.json and no "
                                       f"{export_source.SQLITE}")


def _trouble(exc) -> CheckError:
    if isinstance(exc, export_source.Stuck):
        return CheckError("EXPORT_UNREADABLE", str(exc))
    return CheckError("EXPORT_BUSY", f"{exc}. Try again")


def find_source(folder: Path, json_only: bool = False):
    """Where the finished export is, or None if there is only an unfinished one."""
    try:
        return export_source.Json(folder) if json_only else export_source.find(folder)
    except FileNotFoundError:
        return None
    except export_source.SourceError as exc:
        if (folder / "checkpoint.json").is_file():
            return None
        raise CheckError("EXPORT_INVALID", str(exc)) from None
    except export_source.Trouble as exc:
        raise _trouble(exc) from exc
    except OSError:
        raise CheckError("EXPORT_INVALID", "the export cannot be read") from None


class Check:
    """One pass over the records, then the comparisons that need all of them."""

    def __init__(self, folder: Path, program: Path | None = None, *, json_only: bool = False, progress=None):
        self.program, self.progress = program, progress
        self.source = find_source(folder, json_only)
        self.state, self.finished = read_state(folder, self.source)
        self.unproven = None
        if file := self.source and (self.source if self.source.form == "sqlite" else self.source.copy):
            with suppress(OSError, export_source.SourceError):
                self.unproven = file.unproven()
        # A SQLite file can lie anywhere. Then the folder around it says nothing about it.
        self.folder, self.alone = folder, folder.is_file()
        about = self.state.get("program") or {}
        self.blocks = about.get("memory_blocks") or []
        self.uninitialized = Ranges((number(block["start"]), number(block["end"]) + 1) for block in self.blocks
                                    if not block["initialized"] and number(block["start"]) is not None)
        self.language = about.get("language") or ""
        self.little = ":LE:" in (about.get("language") or "")
        self.wide = ":64:" in (about.get("language") or "")
        self.records = {kind: Counter() for kind in KINDS}
        self.fields: dict[str, dict[str, Counter]] = {kind: defaultdict(Counter) for kind in KINDS}
        self.damage, self.reported = Listed(), Counter()
        self.ids: dict[str, set] = {kind: set() for kind in KINDS}
        # Of functions: what the last part needs, and not the records, which can be gigabytes.
        self.functions: dict[int, dict] = {}
        self.outside_functions: list[dict] = []
        self.external = 0
        self.bodies, self.data = Ranges(), Ranges()
        # The stretches of code of all functions, and the places where the compiler moved a part of a function to.
        self.spans: list[tuple[int, int, int]] = []
        self.moved: set[int] = set()
        self.catching: set[int] = set()
        # Where an exception enters a function, with the start of that function, and the code from there on that is in none.
        self.pads: dict[int, int] = {}
        self.pad_places: list[int] = []
        self.caught = Ranges()
        # Where functions jump to outside of their own code, with the functions.
        self.jumps_out: dict[int, list[int]] = defaultdict(list)
        self.memory: dict[str, list] = defaultdict(list)
        self.calls, self.called = set(), set()
        self.uses: Counter = Counter()
        self.types: dict[str, dict] = {}
        self.wanted_types: Counter = Counter()
        self.chunks: set = set()
        self.chunk_globals: set = set()
        self.string_places: set = set()
        self.string_uses: set = set()
        # What stands right after each call: the name and the address of the called function.
        self.after_calls: dict[int, tuple] = {}
        self.call_targets: set | None = None
        # The names of what comes from other libraries, by the address of its record, and "" for what only jumps there.
        self.imported: dict[int | str, str] = {}
        self.untyped = Listed()
        self.pieces: list | None = None
        self.piece_starts: list[int] = []
        self.whole: dict[int, bool] = {}
        self.absent: list[dict] = []
        self.no_way_in: dict[int, int] = {}
        # Code that the program's own table gives to a function, but Ghidra does not.
        self.owed = Ranges()
        self.globals = 0

    # ---- One pass ------------------------------------------------------------------------------

    def read(self) -> None:
        listed = set()
        parts, done = self.state.get("parts", []), 0
        for part in parts:
            listed.add(part["path"])
            self.part(part, done, sum(part["records"] for part in parts) if self.progress else 0)
            done += part["records"]
        for part in self.state.get("derived", []):
            listed.add(part["path"])
            self.digest(part)
        if self.source is not None and self.source.form == "sqlite":
            for what in self.source.damage():
                self.damage.add({"what": what, "where": self.source.path.name})
            return
        for folder in ("records", "derived"):
            for path in sorted((self.folder / folder).glob("*")) if (self.folder / folder).is_dir() else ():
                if f"{folder}/{path.name}" not in listed and self.finished:
                    self.damage.add({"what": "file_not_in_manifest", "where": f"{folder}/{path.name}"})

    def lines(self, part: dict):
        """The lines of a part up to the size that the export says, whatever else is there."""
        checksum, size, count = hashlib.sha256(), 0, 0
        try:
            for line in (self.source or export_source.Files(self.folder)).lines(part, MAX_LINE):
                size += len(line)
                count += 1
                checksum.update(line)
                yield count, line
                if size >= part["bytes"] and not self.finished:
                    break
        except export_source.Trouble:
            raise
        except (OSError, export_source.SourceError):
            self.damage.add({"what": "part_unreadable", "where": part["path"]})
            return
        if size != part["bytes"] or checksum.hexdigest() != part["sha256"]:
            self.damage.add({"what": "part_changed", "where": part["path"]})
        if count != part["records"]:
            self.damage.add({"what": "part_has_other_count", "where": part["path"], "records": count,
                             "expected": part["records"]})

    def digest(self, part: dict) -> None:
        for _ in self.lines(part):
            pass

    def part(self, part: dict, done: int = 0, total: int = 0) -> None:
        for count, line in self.lines(part):
            if self.progress and count % 1000 == 0:
                self.progress(done + count, total)
            where = f"{part['path']}:{count}"
            try:
                record = json.loads(line, parse_constant=_strict)
                kind, key, status = record["kind"], record["id"], record["status"]
                if kind != part["kind"] or status not in ("complete", *FAILED) or record["format"] != EXPORT \
                        or not isinstance(key, str) or ":" not in key or not isinstance(record["name"], str | None):
                    raise ValueError
            except (ValueError, KeyError, TypeError, RecursionError):
                self.damage.add({"what": "record_unreadable", "where": where})
                continue
            if key in self.ids[kind]:
                self.damage.add({"what": "record_twice", "where": where, "id": key})
                continue
            self.ids[kind].add(key)
            self.records[kind][status] += 1
            try:
                if status == "complete":
                    self.count_fields(kind, record)
                    getattr(self, "see_" + kind)(record)
                else:
                    self.see_failed(kind, record)
            except (KeyError, TypeError, ValueError, AttributeError, IndexError):
                self.damage.add({"what": "record_incomplete", "where": where, "id": key})

    def count_fields(self, kind: str, record: dict) -> None:
        counts = self.fields[kind]
        for name, value in record.items():
            if name in ("format", "kind", "id", "status"):
                continue
            if name in SPLIT.get(kind, ()) and isinstance(value, dict) and value:
                if name == "comments":
                    counts[name][FILLED] += 1
                for inner, content in value.items():
                    self.count_field(counts[f"{name}.{inner}"], kind, record, f"{name}.{inner}", content)
            else:
                self.count_field(counts[name], kind, record, name, value)
        for name, needed in ONLY_SOME.get(kind, {}).items():
            first, _, inner = name.partition(".")
            if (inner not in record[first] if inner else name not in record) and not needed(record):
                counts[name][NOT_APPLICABLE] += 1

    def count_field(self, count: Counter, kind: str, record: dict, name: str, value) -> None:
        if value is not None and value != "" and value != [] and value != {}:
            state = FILLED
        elif self.has_no_use(kind, record, name):
            state = NOT_APPLICABLE
        elif name == "decompiled.c" or name == "decompiled.signature":
            state = FAILED_FIELD
        elif value is not None or NOTHING.fullmatch(name):
            state = EMPTY
        else:
            state = NOT_KNOWN
        count[state] += 1

    def has_no_use(self, kind: str, record: dict, name: str) -> bool:
        """Whether an empty field is right for this record, because of something else that the record says."""
        if (needed := ONLY_SOME.get(kind, {}).get(name)) is not None and not needed(record):
            return True
        if kind == "function":
            if name == "external":
                return True  # Only a function of another library has it.
            if name == "decompiled.error":
                return record["decompiled"]["c"] is not None
            return record["is_external"]
        if kind in ("global", "string") and name in ("value", "bytes_sha256"):
            at = number(record["address"])
            return at is not None and self.uninitialized.holds(at)
        if kind == "global":
            # A symbol that the program does not have, or a struct in something that is none.
            return name in ("structs", "long_arrays")
        return False

    def see_failed(self, kind: str, record: dict) -> None:
        if kind == "function":
            at = number(record["id"].split(":", 1)[1])
            entry = {"id": record["id"], "name": record["name"], "grade": record["status"], "bytes": 0, "reasons": [],
                     "stage": record["stage"]}
            if record["status"] == "timed_out":
                entry["limit_seconds"] = float(record["limit_seconds"])
                if not math.isfinite(entry["limit_seconds"]):
                    raise ValueError
            else:
                entry["error"] = record["error"]["type"]
            if at is None:
                self.outside_functions.append(entry)
            else:
                self.functions[at] = entry
        elif kind == "global" and (at := number(record["id"].split(":", 1)[1])) is not None:
            self.globals += 1
            self.data.add(at, at + 1)

    def see_memory(self, record: dict) -> None:
        if record["block"].startswith((".eh_frame", ".gcc_except_table")) or any(
                block["name"] == record["block"] and block["execute"] for block in self.blocks):
            self.memory[record["block"]].append((number(record["address"]), bytes.fromhex(record["bytes_hex"])))

    def see_data_type(self, record: dict) -> None:
        self.types[record["path"]] = {"class": record["class"], "size": record["size"],
                                      "empty": record["class"] in ("structure", "union") and not record.get("members")}
        for member in record.get("members", ()):
            self.want(member["type"])
        self.want(record.get("base_type"))

    def see_string(self, record: dict) -> None:
        self.string_places.add(record["address"])
        if (at := number(record["address"])) is not None:
            self.data.add(at, at + max(1, record["length"]))

    def see_global(self, record: dict) -> None:
        self.globals += 1
        self.want(record["data_type"])
        self.chunk_globals.update(record.get("chunk_ids", ()))
        at = number(record["address"])
        if at is not None:
            self.data.add(at, at + max(1, record.get("symbol_length") or 0, record["length"]))
            if record.get("typed") is False and record["references"]:
                self.untyped.add({"id": record["id"], "name": record["name"], "uses": len(record["references"])})

    def see_global_fields(self, record: dict) -> None:
        self.chunks.add(record["id"])
        if record["global"] not in self.ids["global"]:
            self.reported["fields_without_global"] += 1

    def see_function(self, record: dict) -> None:
        judged = trust.check(record)
        at = number(record["entry"])
        for call in record["callees"]:
            self.calls.add((call["call_site"], call["target"], call["name"]))
        for call in record["callers"]:
            self.called.add((call["call_site"], record["entry"], call["function"]))
        for variable in (*record["parameters"], *record["locals"]):
            self.want(variable["type"])
        self.want(record["return_type"])
        if judged is not None and at is None:
            # In a space of its own, such as an overlay. The tables of the program don't tell such places apart.
            self.outside_functions.append({"id": record["id"], "name": record["name"], "grade": judged.grade,
                                           "bytes": record.get("body_size") or 0, "reasons": list(judged.reasons),
                                           "elsewhere": True, **({"lost": judged.lost} if judged.lost else {})})
            return
        if outside := record["external"]:
            # A function of the program that only jumps to one of a library has a name of its own, which says nothing.
            library, name = f"{outside['library']}::", record["qualified_name"]
            self.imported[record["entry"] if at is None else at] = name.removeprefix(library) if name.startswith(library) else ""
        if judged is None:
            self.external += 1
            if at is not None:
                self.functions[at] = {"grade": None, "name": record["name"], "id": record["id"], "bytes": 0}
            return
        size = 0
        for span in record["body"]:
            start, end = number(span["start"]), number(span["end"])
            if start is not None and end is not None:
                self.bodies.add(start, end + 1)
                self.spans.append((start, end, at))
                size += end + 1 - start
        sites = {call["call_site"]: (call["name"], call["target"] if (to := number(call["target"])) is None else to) for call in record["callees"]}
        for line in record["disassembly"]:
            if line["address"] in sites:
                self.after_calls[number(line["address"]) + len(line["bytes"]) // 2] = sites[line["address"]]
        body = Ranges((number(span["start"]), number(span["end"]) + 1) for span in record["body"])
        # The decompiler follows the code by itself. It can have found more than the body that Ghidra keeps.
        followed = {number(item["instruction"]) for item in (*record["memory"]["accesses"], *record["memory"]["addresses"])}
        beyond = {place for place in followed if place is not None and not body.holds(place)}
        entry = {"id": record["id"], "name": record["name"], "grade": judged.grade, "bytes": size,
                 "reasons": list(judged.reasons), "beyond": sorted(beyond),
                 "computed_jump": any(COMPUTED_JUMP.match(line["text"]) for line in record["disassembly"]),
                 "never_returns": record["no_return"], "returns": trust.returns(record),
                 "made_up": bool(MADE_UP.fullmatch(record["name"]))}
        if judged.lost:
            entry["lost"] = judged.lost
        if "lost_jump" in judged.reasons:
            entry["own"], entry["table_jump"] = body, trust.has_table_jump(record)
        for line in record["disassembly"]:
            if self.language.startswith("x86:") and (jump := JUMP_TO.match(line["text"])) and not body.holds(to := int(jump[1], 16)):
                self.jumps_out[to].append(at)
        self.functions[at] = entry
        for use in record["data_references"]:
            if (to := number(use["to"])) is not None:
                self.uses[to] += 1
        self.string_uses.update(use["address"] for use in record["strings"])

    def want(self, reference) -> None:
        if reference:
            self.wanted_types[plain_type(reference["path"])] += 1

    # ---- What all records say together ---------------------------------------------------------

    def bytes_at(self, start: int, end: int) -> bytes:
        """The bytes from start on, as far as the export has them without a hole."""
        if self.pieces is None:
            self.pieces = sorted((piece for pieces in self.memory.values() for piece in pieces), key=lambda piece: piece[0])
            self.piece_starts = [at for at, _ in self.pieces]
        found, at = [], bisect_right(self.piece_starts, start) - 1
        while 0 <= at < len(self.pieces) and start < end:
            begin, data = self.pieces[at]
            if not begin <= start < begin + len(data):
                break
            found.append(data[start - begin:end - begin])
            start, at = start + len(found[-1]), at + 1
        return b"".join(found)

    def only_filling(self, start: int, end: int) -> bool:
        # A look at the first bytes is enough for almost all code.
        if end - start > 64 and not FILLING.match(self.bytes_at(start, start + 64)):
            return False
        data = self.bytes_at(start, end)
        return len(data) == end - start and FILLING.fullmatch(data) is not None

    def stub(self, address: int) -> bool:
        block = self.block(address)
        return block is None or bool(STUBS.match(block["name"])) or not block["execute"]

    def block(self, address: int) -> dict | None:
        for block in self.blocks:
            start, end = number(block["start"]), number(block["end"])
            if start is not None and start <= address <= end:
                return block
        return None

    def extents(self) -> tuple[dict[int, tuple[int, str]], list[str]]:
        """Where functions start and how long they are, from what the compiler and the linker wrote."""
        found, sources = {}, []
        pieces = sorted(self.memory.get(".eh_frame", ()))
        if pieces:
            data = self.bytes_at(pieces[0][0], pieces[-1][0] + len(pieces[-1][1]))
            tables: dict[int, int] = {}
            table, unread = eh_frame.functions(data, pieces[0][0], little=self.little, wide=self.wide, catching=self.catching,
                                               tables=tables)
            self.read_pads(tables)
            if table:
                sources.append("eh_frame")
                found.update({start: (length, "eh_frame") for start, length, _ in table if not self.stub(start)})
                self.moved = {start for start, _, framed in table if framed}
            hole = len(data) < sum(len(piece) for _, piece in pieces)
            self.reported["eh_frame_unread"] = unread + hole
        if self.symbols is not None and self.symbols.functions:
            sources.append("symbol_table")
            for symbol in self.symbols.functions:
                if not self.stub(symbol.address):
                    found.setdefault(symbol.address, (symbol.size, "symbol_table"))
        return found, sources

    def read_pads(self, tables: dict[int, int]) -> None:
        for begins, at in tables.items():
            # Nearly all of them are short.
            for size in (1024, 1 << 20):
                with suppress(ValueError, IndexError):
                    self.pads.update(dict.fromkeys(eh_frame.landing_pads(self.bytes_at(at, at + size), begins, little=self.little,
                                                                         wide=self.wide), begins))
                    break
        self.pad_places = sorted(self.pads)

    def compare_code(self) -> dict:
        self.listed, sources = self.extents()
        extents = self.listed
        absent, parts, unclear, swallowed, short, inside, cut = Listed(), Listed(), Listed(), Listed(), Listed(), 0, []
        self.spans.sort()
        lost_bytes = unfound = 0
        failed = [start for start, entry in self.functions.items() if entry["grade"] in FAILED]
        for start in failed:
            # Nobody knows its body, so take what the table says. Its code is not loose code.
            self.bodies.add(start, start + max(1, extents.get(start, (1, ""))[0]))
        failed = bool(failed)
        self.find_caught()
        for start, (length, source) in sorted(extents.items()):
            entry = self.functions.get(start)
            gaps = self.gaps(start, length)
            missing = sum(end - begin for begin, end in gaps)
            if entry is not None and entry["grade"] in FAILED:
                entry["bytes"], entry["bytes_from"] = length, source
                continue
            if entry is not None and entry["grade"] is None:
                continue
            if entry is None and not self.finished:
                # It can be one of those that are not written yet.
                continue
            if entry is None and not length and not self.bodies.holds(start):
                item = {"address": f"{start:08x}", "bytes": 0, "from": source, "name": self.symbols.name(start)}
                absent.add(item)
                self.absent.append(item)
            elif entry is None and not missing and self.caught.outside(start, start + length) != [(start, start + length)]:
                inside += 1  # Only what runs after an exception, which the function that it belongs to is told of.
            elif entry is None and not missing:
                # The compiler lists a part that it moved away like a function. Then Ghidra is right to have it as part of one.
                if source == "symbol_table" and not self.part_name(start) or self.begins_here(start, length):
                    owner = self.owner(start)
                    swallowed.add({"address": f"{start:08x}", "bytes": length, "inside": owner and owner["name"],
                                   **({"name": self.symbols.name(start)} if self.symbols and self.symbols.name(start) else {})})
                    if owner:
                        owner.setdefault("holds", []).append(f"{start:08x}")
                        if "holds_another" not in owner["reasons"]:
                            owner["reasons"].append("holds_another")
                else:
                    inside += 1
            elif entry is None and self.bodies.holds(start) and (missing < trust.MOST * length or start in self.moved or self.part_name(start)):
                lost_bytes += missing
                if owner := self.owner(start):
                    little = missing <= max(CUT_BYTES, CUT_SHARE * length)
                    self.note(owner, "slightly_short" if little else "part_cut", gaps, missing)
                    if owner["grade"] == trust.GOOD and not little:
                        owner["grade"] = trust.PARTIAL
                parts.add({"address": f"{start:08x}", "bytes": length, "missing_bytes": missing, "missing_from": f"{gaps[0][0]:08x}"})
            elif entry is None and failed and not self.wanted(start):
                # It can be a part of a function that failed, whose record would say so.
                unclear.add({"address": f"{start:08x}", "bytes": length})
            elif entry is None:
                lost_bytes += missing
                unfound += missing
                self.owe(gaps)
                item = {"address": f"{start:08x}", "bytes": length, "missing_bytes": missing, "from": source,
                        **({"name": self.symbols.name(start)} if self.symbols and self.symbols.name(start) else {})}
                absent.add(item)
                self.absent.append(item)
            elif missing > max(CUT_BYTES, CUT_SHARE * length):
                lost_bytes += missing
                self.cut(entry, start, length, gaps, missing, source)
                self.owe(gaps)
                cut.append(entry["id"])
            elif missing:
                self.note(entry, "slightly_short", gaps, missing)
                short.add({"address": f"{start:08x}", "name": entry["name"], "missing_bytes": missing, "missing_from": f"{gaps[0][0]:08x}"})
            elif length and "lost_jump" in entry["reasons"] and "lost_switch" not in entry["reasons"] and self.is_all(entry, start, length):
                # Exactly the code that the table gives this function is there, so the jump leads out of it, to another function.
                entry["reasons"].remove("lost_jump")
        for start, entry in self.functions.items():
            if self.stub(start) and "lost_jump" in entry.get("reasons", ()):
                entry["reasons"].remove("lost_jump")  # The way to a function of another library.
        for item in self.absent:
            for start in self.jumps_out.get(int(item["address"], 16), ()):
                entry = self.functions[start]
                if "goes_on_elsewhere" not in entry.get("reasons", ("goes_on_elsewhere",)):
                    entry["reasons"].append("goes_on_elsewhere")
                    entry["goes_to"] = item["address"]
        thrown = Listed()
        for start, entry in self.functions.items():
            if "caught_bytes" in entry:
                thrown.add({"address": f"{start:08x}", "name": entry["name"], "bytes": entry["caught_bytes"], "from": entry["caught_from"]})
        behind = Listed()
        for start, size in sorted(self.no_way_in.items()):
            behind.add({"address": f"{start:08x}", "bytes": size})
        return {"sources": sources, "functions_listed": len(extents), "no_record": absent.report(), "no_record_bytes": unfound, "no_record_parts": sum(int(item["address"], 16) in self.moved for item in self.absent),
                "swallowed": swallowed.report(), "part_of_another": inside, "parts_cut": parts.report(), "unclear": unclear.report(), "cut_short": len(cut),
                # So few bytes that the function is not called cut.
                "slightly_short": short.report(),
                "after_exceptions": {**thrown.report(), "bytes": sum(end - begin for begin, end in self.caught.merge())},
                "after_calls_that_never_return": {**behind.report(), "bytes": sum(self.no_way_in.values())}, "entries_unread": self.reported["eh_frame_unread"], "missing_bytes": lost_bytes}

    def owe(self, gaps: list) -> None:
        for gap in gaps:
            self.owed.add(*gap)

    def gaps(self, start: int, length: int) -> list[tuple[int, int]]:
        """The code of this function that Ghidra has in no function. Code that seems never to run is counted apart."""
        gaps = [gap for part in self.bodies.outside(start, start + length) for gap in self.caught.outside(*part) if not self.only_filling(*gap)]
        idle = [gap for gap in gaps if self.never_runs(*gap)]
        # A part that was moved away belongs to the function that has its start. Other code without a record has no such call.
        entry = self.functions.get(start) or self.owner(start) or {}
        # Where a jump leads nowhere, an exception can be caught, or other code is missing too, that can be the way into this
        # code.
        if len(idle) < len(gaps) or "reasons" not in entry or "lost_jump" in entry["reasons"] or not {start, number(entry["id"].split(":", 1)[1])}.isdisjoint(self.catching):
            return gaps
        self.no_way_in.update({begin: end - begin for begin, end in idle})
        if idle:
            entry.setdefault("behind_from", f"{idle[0][0]:08x}")
            entry["behind_calls"] = entry.get("behind_calls", 0) + sum(end - begin for begin, end in idle)
        return []

    def find_caught(self) -> None:
        """Find the code that only runs after an exception. Ghidra reads none of that, so it is not where Ghidra went wrong.

        Code that Ghidra lost must never be taken for it. So a function counts only if all of its unread code begins where an
        exception enters, or where no code can lead to it but what runs after an exception."""
        found = []
        for start in sorted({self.pads[pad] for pad in self.pads}):
            # The compiler can list the part of a function that throws like a function of its own.
            entry, length = self.functions.get(start) or self.owner(start), self.listed.get(start, (0, ""))[0]
            if entry is None or entry["grade"] not in (trust.GOOD, trust.PARTIAL, trust.UNUSABLE) or not STOPS.isdisjoint(entry["reasons"]):
                continue
            gaps = [gap for gap in self.bodies.outside(start, start + length) if not self.only_filling(*gap)]
            entered = [self.enters(*gap) for gap in gaps]
            if any(entered) and all(pad or not entry["computed_jump"] and self.ends_before(begin) for (begin, _), pad in zip(gaps, entered)) \
                    and all(len(self.bytes_at(*gap)) == gap[1] - gap[0] for gap in gaps):
                found += [(begin, end, entry) for begin, end in gaps]
        # A part that the compiler moved away belongs to it too, if only this code jumps there.
        parts = {start for start in self.moved if start not in self.functions and not self.wanted(start) and start not in self.jumps_out
                 and not self.bodies.holds(start)} if self.language.startswith("x86:") else set()
        while found:
            begin, end, entry = found.pop()
            self.caught.add(begin, end)
            entry["caught_bytes"] = entry.get("caught_bytes", 0) + end - begin
            entry["caught_from"] = min(entry.get("caught_from", f"{begin:08x}"), f"{begin:08x}")
            data = self.bytes_at(begin, end) if parts else b""
            for jump in LONG_JUMP.finditer(data):
                target = begin + jump.end() + 4 + int.from_bytes(data[jump.end():jump.end() + 4], "little", signed=True)
                if target in parts:
                    parts.remove(target)
                    stop = target + self.listed.get(target, (0, ""))[0]
                    if len(self.bytes_at(target, stop)) == stop - target:
                        found += [(*gap, entry) for gap in self.bodies.outside(target, stop) if not self.only_filling(*gap)]

    def enters(self, begin: int, end: int) -> bool:
        """Whether this code begins where an exception enters."""
        at = bisect_left(self.pad_places, begin)
        return at < len(self.pad_places) and self.pad_places[at] < end and (
            self.pad_places[at] == begin or self.only_filling(begin, self.pad_places[at]))

    def ends_before(self, begin: int) -> bool:
        """Whether nothing leads from the code before this place to it: no call, or one that surely never returns."""
        return begin not in self.after_calls or self.surely_ends(self.after_calls[begin][1])

    def surely_ends(self, target: int | str | None) -> bool:
        """Whether this is a function of another library that never returns. For others, Ghidra can have gone by the name alone, as
        for a panic() that does return. A function of the program that calls such a one looks as if it never returns either. A library
        also calls its own functions as if they were of another one, but their records don't say so, and its own abort() can return."""
        return bool(NO_WAY_BACK.fullmatch(self.imported.get(target, "")))

    def is_all(self, entry: dict, start: int, length: int) -> bool:
        """Whether the function itself has all the code that the table gives it, and no other."""
        own = entry["own"]
        return self.language.startswith("x86:") and not entry["table_jump"] and all(self.only_filling(*gap) for gap in own.outside(start, start + length)) and all(
            start <= low and high <= start + length for low, high in own.merge())

    @staticmethod
    def note(entry: dict, reason: str, gaps: list, missing: int) -> None:
        if reason not in entry["reasons"]:
            entry["reasons"].insert(0, reason)
        entry["missing_bytes"] = entry.get("missing_bytes", 0) + missing
        entry.setdefault("missing_from", f"{gaps[0][0]:08x}")

    def part_name(self, address: int) -> bool:
        return bool(re.search(r"\.(?:cold|part)\b", (self.symbols and self.symbols.name(address)) or ""))

    def begins_here(self, address: int, length: int) -> bool:
        """Whether a function begins here, and not a part of one that the compiler moved away."""
        if self.part_name(address) or address in self.moved:
            return False
        return self.wanted(address) or address % 16 == 0 and length >= 16

    def owner(self, address: int) -> dict | None:
        """The function that has this address in its body."""
        at = bisect_right(self.spans, (address, 1 << 65, 0)) - 1
        return self.functions[self.spans[at][2]] if at >= 0 and self.spans[at][1] >= address else None

    def wanted(self, address: int) -> bool:
        """Whether something calls this address, so that it is a function and not a part of one."""
        if self.call_targets is None:
            self.call_targets = {number(target) for _, target, _ in self.calls}
        return address in self.call_targets

    def never_runs(self, start: int, end: int) -> bool:
        """Whether this code seems to stand only after a call of a function that never returns, because the compiler did
        not know that. If it knew, what follows is other code, which begins at a round address or is longer."""
        if end - start > NEVER_RUNS or FILLING.match(self.bytes_at(start, min(end, start + 64))):
            return False
        target = self.after_calls.get(start, (None, None))[1]
        called = self.functions.get(target)
        if called and (target in self.imported or self.stub(target)) and not self.surely_ends(target):
            return False
        # C that is cut has no way back either. So this counts only where nothing of the called function is missing.
        return bool(called and called.get("never_returns") and called.get("returns") is False
                    and (called["grade"] == trust.GOOD or called["grade"] == trust.PARTIAL and set(called["reasons"]) - trust.NOTES <= trust.ALL_CODE)
                    and self.is_whole(target))

    def is_whole(self, start: int) -> bool:
        """Whether Ghidra has all code of this function, as far as the tables of the program show it."""
        if start not in self.whole:
            self.whole[start] = True  # For functions that call each other.
            length = self.listed.get(start, (0, ""))[0]
            self.whole[start] = all(self.only_filling(*gap) or self.never_runs(*gap)
                                    for gap in self.bodies.outside(start, start + length))
        return self.whole[start]

    def cut(self, entry: dict, start: int, length: int, gaps: list, missing: int, source: str) -> None:
        """This function goes on after the place where Ghidra ended it."""
        entry["full_bytes"], entry["missing_bytes"], entry["bytes_from"] = length, missing, source
        entry["missing_from"] = f"{gaps[0][0]:08x}"
        unseen = 0
        for begin, end in gaps:
            met = [begin, *entry["beyond"][bisect_right(entry["beyond"], begin - 1):bisect_right(entry["beyond"], end - 1)], end]
            unseen += end - begin if len(met) == 2 or len(met) == 3 and end - begin > CLEAR else sum(
                later - before for before, later in zip(met, met[1:]) if later - before > SEEN_EVERY)
        name, target = self.after_calls.get(gaps[0][0], (None, None))
        reason = "cut_short"
        if unseen <= max(CUT_BYTES, CUT_SHARE * length):
            # The C has this code. The instructions, calls, texts and constants of the record don't.
            reason = "listing_cut"
        elif target in self.functions and self.functions[target].get("never_returns"):
            reason, entry["after_call_of"] = "cut_after_call", name
        entry["reasons"].insert(0, reason)
        if entry["grade"] != trust.NONE and reason != "listing_cut":
            share = max(unseen / length, entry.get("lost", 0))
            entry["grade"] = trust.UNUSABLE if share >= trust.MOST or entry["grade"] == trust.UNUSABLE else trust.PARTIAL

    def only_constants(self, name: str, start: int, end: int) -> bool:
        """Whether an ELF section is meant for constants, and nothing in the export or in the program's own tables says that it has code."""
        # Only for x86 does see_function collect the jumps that lead out of a function.
        if not self.language.startswith("x86:") or "ELF" not in self.state["program"].get("format", "") or not elf_symbols.CONSTANTS.fullmatch(name):
            return False
        ways_in = (*self.listed, *self.jumps_out, *(number(target) for _, target, _ in self.calls), *(self.symbols.names if self.symbols else ()))
        return not any(at is not None and start <= at < end for at in ways_in) and all(
            known.outside(start, end) == [(start, end)] for known in (self.bodies, self.owed, self.caught))

    def loose_code(self) -> dict:
        """Bytes of code sections that no function, string or global has, and that are not counted as missing from one.

        Sections for constants count on their own. They can hold code, but hardly ever do."""
        total, loose, places, unread, constants, largest = 0, 0, [], 0, 0, (0, 0, "")
        idle = Ranges((begin, begin + size) for begin, size in self.no_way_in.items())  # cannot_know has these.
        for block in self.blocks:
            if not (block["execute"] and block["initialized"] and block.get("loaded")) or STUBS.match(block["name"]):
                continue
            start, end = number(block["start"]), number(block["end"])
            if start is None:
                continue
            aside = block["name"] in self.memory and self.only_constants(block["name"], start, end + 1)
            if not aside:
                total += end + 1 - start
            if block["name"] not in self.memory:
                unread += end + 1 - start
                continue
            for low, high in self.bodies.outside(start, end + 1):
                for begin, stop in (last for part in self.data.outside(low, high) for rest in self.owed.outside(*part)
                                    for read in self.caught.outside(*rest) for last in idle.outside(*read)):
                    if not self.only_filling(begin, stop):
                        # Long filling at the end of the code in between is not code either.
                        size = stop - begin - sum(len(run[0]) for run in FILLING.finditer(self.bytes_at(begin, stop)) if len(run[0]) >= 16)
                        if size and aside:
                            constants += size
                            largest = max(largest, (size, begin, block["name"]))
                        elif size:
                            loose += size
                            places.append((size, begin))
        places.sort(reverse=True)
        self.largest_constants = largest
        return {"code_bytes": total, "without_their_bytes": unread, "in_no_function": loose, "in_constants": constants, "places": len(places),
                "largest": [{"address": f"{at:08x}", "bytes": size} for size, at in places[:NAMED]]}

    def compare_data(self) -> dict:
        kinds = self.state["kinds"]
        unknown, constants = Counter(), 0
        if "global" in kinds and "function" in kinds:
            for address, uses in self.uses.items():
                block = self.block(address)
                if block is None or block["execute"] or not block.get("loaded") or block["name"] == "EXTERNAL":
                    continue
                if self.data.holds(address):
                    continue
                if block["write"]:
                    unknown[address] = uses
                else:
                    # Short texts and numbers of the code. No program has a name for them.
                    constants += 1
        report = {
            "globals": self.globals,
            "used_without_record": {"count": len(unknown), "first": [
                {"address": f"{at:08x}", "uses": uses} for at, uses in unknown.most_common(NAMED)]},
            "constants_without_record": constants,
            "used_without_type": self.untyped.report(),
        }
        if self.symbols is not None and "global" in kinds:
            absent = Listed()
            for symbol in self.symbols.objects:
                block = self.block(symbol.address)
                if block is not None and not self.data.holds(symbol.address):
                    absent.add({"address": f"{symbol.address:08x}", "name": symbol.name, "bytes": symbol.size})
            report["symbols_without_record"] = absent.report()
        return report

    def compare_types(self) -> dict:
        empty, absent = Counter(), Counter()
        for path, uses in self.wanted_types.items():
            if path in self.types:
                if self.types[path]["empty"]:
                    empty[path] = uses
            elif path.count("/") > 1:
                # Ghidra's own simple types are at the top and have no record.
                absent[path] = uses
        named = lambda found: {"count": len(found), "first": [  # noqa: E731
            {"path": path, "uses": uses} for path, uses in found.most_common(NAMED)]}
        debug = sorted({block["name"] for block in self.blocks if block["name"].startswith((".debug_info", ".zdebug_info"))})
        from_debug = sum(path.startswith("/DWARF/") for path in self.types)
        return {"structs": sum(item["class"] in ("structure", "union") for item in self.types.values()),
                "used_but_empty": named(empty),
                "used_without_record": named(absent) if "data_type" in self.state["kinds"] else None,
                "debug_data_in_program": bool(debug), "from_debug_data": from_debug}

    def compare_references(self) -> dict:
        kinds = self.state["kinds"]
        broken = {}
        if not self.finished:
            return broken  # The other end of a reference can be one that is not written yet.

        def count(name, items):
            listed = Listed()
            for item in items:
                listed.add(item)
            if listed.count:
                broken[name] = listed.report()

        if "function" in kinds:
            ids = self.ids["function"]
            failed = {entry["id"] for entry in self.all_functions() if entry["grade"] in FAILED}
            count("call_to_no_function", sorted(
                {f"{site} -> {target}" for site, target, name in self.calls if f"function:{target}" not in ids}))
            count("caller_without_record", sorted(
                {function for _, _, function in self.called if function and f"function:{function}" not in ids}))
            if not failed:
                forward = {(site, target) for site, target, _ in self.calls if f"function:{target}" in ids}
                backward = {(site, target) for site, target, function in self.called if function}
                count("call_seen_from_one_side", sorted(f"{site} -> {target}" for site, target in forward ^ backward))
        if "string" in kinds and "function" in kinds and not self.records["string"]["timed_out"] + self.records["string"]["error"]:
            count("string_without_record", sorted(
                self.string_uses - self.string_places - {key.split(":", 1)[1] for key in self.ids["global"]}))
        if "global_fields" in kinds and "global" in kinds:
            broken_fields = self.records["global_fields"]["timed_out"] + self.records["global_fields"]["error"]
            known = self.chunks if not broken_fields else self.ids["global_fields"]
            count("global_fields_without_record", sorted(self.chunk_globals - known))
        if self.reported["fields_without_global"]:
            broken["global_fields_without_global"] = {"count": self.reported["fields_without_global"], "first": []}
        return broken

    def compare_counts(self) -> None:
        """What the manifest says, against what is there."""
        if self.finished:
            for kind, said in self.state["counts"].items():
                found = self.records[kind]
                for status in ("complete", *FAILED):
                    if said[status] != found[status]:
                        self.damage.add({"what": "count_differs", "kind": kind, "status": status,
                                         "manifest": said[status], "records": found[status]})
                if said["total"] != sum(found.values()):
                    self.damage.add({"what": "count_differs", "kind": kind, "status": "total",
                                     "manifest": said["total"], "records": sum(found.values())})
        for kind, total in (self.state.get("totals") or {}).items() if not self.finished else ():
            if sum(self.records[kind].values()) < total:
                self.reported["not_written"] += total - sum(self.records[kind].values())

    def all_functions(self):
        return [*(entry for entry in self.functions.values() if entry["grade"] is not None), *self.outside_functions]

    def copy(self) -> dict | None:
        """What is wrong with the SQLite file beside the JSON of the same export, if anything."""
        if (made := self.source.copy) is None:
            return None
        try:
            bad = made.damage() or [export_source.verify(made, self.state)]
        except OSError as exc:      # The JSON is whole, so its report must not be lost for this.
            return {"state": "not_read", "form": made.form, "message": str(exc), "again": type(exc) is export_source.Trouble}
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            return {"state": "damaged", "form": made.form, "message": type(exc).__name__}
        return {"state": "damaged", "form": made.form, "message": bad[0]} if bad[0] else None

    # ---- The report ----------------------------------------------------------------------------

    def report(self) -> dict:
        self.symbols = None
        if self.program is not None:
            try:
                self.symbols = elf_symbols.read(self.program, self.state)
            except elf_symbols.NotThisProgram as exc:
                raise CheckError("PROGRAM_DIFFERS", str(exc)) from None
            except (OSError, ValueError, IndexError, OverflowError, KeyError, TypeError, struct.error):
                raise CheckError("PROGRAM_UNREADABLE", "the file given with --program cannot be read as a program") from None
        self.read()
        self.compare_counts()
        kinds = self.state["kinds"]
        has_code = "function" in kinds
        listed = self.compare_code() if has_code else None
        self.loose = self.loose_code() if has_code and self.finished else None
        functions = self.all_functions()
        count, size = Counter(), Counter()
        for entry in functions:
            count[entry["grade"]] += 1
            size[entry["grade"]] += entry.get("full_bytes", entry["bytes"])
        absent = listed["no_record"]["count"] if listed else 0
        unfound = listed["no_record_bytes"] if listed else 0
        unsized = sum(entry["grade"] in FAILED and not entry["bytes"] for entry in functions)
        # Without the size of all of them, a share would look better than it is.
        # Nor without the code that belongs to none.
        stray = self.loose["in_no_function"] if self.loose else 0
        thrown = listed["after_exceptions"]["bytes"] if listed else 0
        whole = 0 if unsized or self.loose and self.loose["without_their_bytes"] else sum(size.values()) + unfound + thrown + stray
        if listed:
            listed["after_exceptions"]["percent_of_code"] = percent(thrown, whole)
        bad = sorted((entry for entry in functions if self.doubtful(entry)), key=lambda entry: (-unknown(entry), entry["id"]))
        largest = sorted(functions, key=lambda entry: (-entry.get("full_bytes", entry["bytes"]), entry["id"]))[:20]
        code = {
            "functions": len(functions), "of_unknown_size": unsized, "of_other_libraries": self.external,
            "by_grade": {grade: {"functions": count[grade], "bytes": size[grade],
                                 "percent_of_code": percent(size[grade], whole)} for grade in GRADES},
            "not_found": {"functions": absent, "bytes": unfound, "percent_of_code": percent(unfound, whole)},
            "reasons": dict(sorted(Counter(reason for entry in bad for reason in entry["reasons"]).items())),
            "with_problems": len(bad),
            "largest_with_problems": [self.shown(entry) for entry in bad[:NAMED]],
            "largest_functions": [self.shown(entry) for entry in largest],
            "found_by_table": listed, "loose": {**self.loose, "percent_of_code": percent(stray, whole)} if self.loose else None,
            "without_a_name": sum(bool(entry.get("made_up")) for entry in functions),
        } if has_code else None
        report = {
            "format": FORMAT,
            "folder": str(self.folder),
            # Which export this is about, and what else the folder has.
            "source": {"form": self.source.form, "snapshot": self.source.snapshot, "created": self.state.get("created"),
                       "other": self.source.other or self.copy(), "history": self.unproven} if self.source else None,
            "program": {key: (self.state.get("program") or {}).get(key) for key in ("file_name", "sha256", "language", "format")},
            "finished": self.finished,
            "not_written": self.reported["not_written"],
            "records": {kind: {status: self.records[kind][status] for status in ("complete", *FAILED)} for kind in kinds},
            "not_exported_kinds": [kind for kind in KINDS if kind not in kinds],
            "code": code,
            "data": self.compare_data(), "types": self.compare_types() if "data_type" in kinds else None,
            "references": self.compare_references(),
            "damage": self.damage.report(),
            "fields": self.field_report(),
            "analysis": self.analysis(),
        }
        report["_listing"] = functions
        report["findings"] = findings(report, absent)
        report.pop("_listing", None)
        report["cannot_know"] = self.cannot_know(listed)
        worst = min((LEVELS.index(item["level"]) for item in report["findings"]), default=len(LEVELS) - 1)
        report["verdict"] = LEVELS[worst]
        report["headline"] = headline(report)
        report["next"] = self.next_steps(report)
        return report

    def next_steps(self, report: dict) -> list[dict]:
        """What to do now: a sentence, and the words to give the reader where a command does it."""
        if report["verdict"] == "damaged":
            return [{"code": "export_again", "text": "Export the program again, or get the files again from where they came.",
                     "arguments": None}]
        if self.source is not None and (self.source.other or {}).get("state") == "unfinished":
            return [{"code": "end_run", "text": "Give the last command for this folder again. It ends the run that was stopped.", "arguments": None}]
        if not self.finished:
            return [{"code": "resume", "text": "Give the command that started the export again, with --resume.", "arguments": None}]
        steps, words = [], None
        with suppress(ImportError, KeyError, TypeError, ValueError, OSError):
            from . import gaps  # Not at the top: this check also runs where only Python itself is there.

            words = gaps.arguments(self.folder, self.state)
        if words and self.source.form == "sqlite" and not self.source.checkpoint:
            steps.append({"code": "export_again", "text": f"Export the program again to fill its gaps. {export_source.SQLITE} lacks the checkpoint "
                          "that filling them needs, because an older version of SPT or a copy without checkpoint.json made it.", "arguments": None})
        elif words and (self.source.other or {}).get("state") in ("older", "unclear") and self.source.form == "sqlite":
            steps.append({"code": "move_json", "text": "Before you fill the gaps, move manifest.json, checkpoint.json, records and derived to another "
                          "folder. They are not of the export that this is about.", "arguments": None})
        elif words:
            steps.append({"code": "fill_gaps", "text": "Export only what is missing again, from the kept analysis.",
                          "arguments": words})
        elif self.source.form == "sqlite" and any(self.state.get(name) for name in ("timeouts", "errors", "decompile_errors")) and (
                self.alone or not (self.folder / "project").is_dir()):
            steps.append({"code": "project_missing", "text": "Filling the gaps needs the saved analysis, which is not in this file. Copy the "
                          "file, as export.sqlite, into a folder with the project/ folder of this export. Without that, export the program again.",
                          "arguments": None})
        if report["analysis"]["cut_by"] or report["analysis"]["analyzed"] is False:
            steps.append({"code": "analyze_longer", "text": "Export the program again with a longer --analysis-timeout or a higher "
                          "--heap-mb, because its analysis was not finished.", "arguments": None})
        if (self.folder / "project").is_dir() and report["code"] and report["code"]["largest_with_problems"]:
            steps.append({"code": "open_in_ghidra", "text": "Look at these functions in Ghidra: the analyzed program is in project/.",
                          "arguments": None})
        return steps

    @staticmethod
    def doubtful(entry: dict) -> bool:
        return entry["grade"] != trust.GOOD or bool(entry["reasons"])

    def shown(self, entry: dict) -> dict:
        size = entry.get("full_bytes", entry["bytes"])
        found = {"id": entry["id"], "name": entry["name"], "grade": entry["grade"], "bytes": size or None,
                 "reasons": entry["reasons"]}
        for key in ("missing_bytes", "missing_from", "after_call_of", "holds", "goes_to", "behind_calls", "behind_from", "caught_bytes", "caught_from", "lost", "stage", "limit_seconds", "error"):
            if key in entry:
                found[key] = entry[key]
        return found

    def field_report(self) -> dict:
        """For each field of each kind, how many records have it filled, and of the others why not."""
        report = {}
        for kind in self.state["kinds"]:
            good = self.records[kind]["complete"]
            failed = self.records[kind]["timed_out"] + self.records[kind]["error"]
            report[kind] = {}
            for name, count in sorted(self.fields[kind].items()):
                states = {state: count[state] for state in STATES}
                states[FAILED_FIELD] += failed
                # A record has a comment of a kind only if the program has one there.
                states[NOT_APPLICABLE if name.startswith("comments.") else NOT_EXPORTED] += good - sum(count.values())
                report[kind][name] = states
        return report

    def analysis(self) -> dict:
        analysis = self.state.get("analysis") or {}
        program = self.state.get("program") or {}
        options = self.state.get("options") or (self.state.get("runs") or [{}])[-1].get("options") or {}
        log = self.folder / "logs" / "analyzeHeadless.log"
        repair = analysis.get("repair") or {"state": "done"}
        said = self.source.said() if self.source is not None and self.source.form == "sqlite" else {}
        return {"mode": options.get("analysis"), "cut_by": analysis.get("cut_by") or ("time" if analysis.get("timed_out") else None),
                "analyzed": program.get("analyzed"),
                "failed_parts": [item["kind"] for item in self.state.get("derived_errors", ())],
                "repair": repair,
                # The file has no log, but what the first check found in it.
                "complaints": said.get("analysis", {}).get("complaints", []) if said else complaints(log)}

    def cannot_know(self, listed) -> list[str]:
        """What this check has no way to see. It is part of every report."""
        unknown = []
        if listed is not None and not listed["sources"]:
            unknown.append("Whether Ghidra missed functions: this export has no table of functions to compare with (.eh_frame), "
                           "and no program was given.")
        elif listed is not None and not (self.symbols and self.symbols.whole):
            unknown.append("Whether Ghidra missed functions that the program's own table (.eh_frame) leaves out, such as hand-written "
                           "assembly.")
        if self.symbols is None and "global" in self.state["kinds"]:
            unknown.append("Whether globals are missing that no code uses. If the program still has its symbols, --program compares them too.")
        if listed is not None and listed["entries_unread"]:
            unknown.append(f"The whole table of functions (.eh_frame): {listed['entries_unread']:,} of its entries, or all after a damaged "
                           "one, could not be read. Functions there were not compared.")
        if elsewhere := sum("elsewhere" in entry for entry in self.outside_functions):
            unknown.append(f"Whether {elsewhere:,} functions in address spaces of their own, such as overlays, are whole.")
        if switch := sum(entry["caught_bytes"] for entry in self.functions.values() if "caught_bytes" in entry and entry["computed_jump"]):
            unknown.append(f"Whether {switch:,} bytes that seem to run only after an exception hold cases of a switch too. Ghidra did not read "
                           "them, and their functions have a switch or another jump to a place that only the program knows.")
        if listed is not None and (idle := listed["after_calls_that_never_return"])["count"]:
            unknown.append(f"Whether {idle['bytes']:,} bytes after {idle['count']:,} calls that seem never to return really never run. "
                           "Ghidra did not read them.")
        if self.finished and "function" in self.state["kinds"] and 0 < (loose := self.loose["in_no_function"]) <= self.loose["code_bytes"] / 100:
            unknown.append(f"What {loose:,} bytes in the code sections are that belong to no function.")
        if self.finished and "function" in self.state["kinds"] and self.loose["in_constants"]:
            size, at, name = self.largest_constants
            unknown.append(f"Whether {self.loose['in_constants']:,} bytes of sections for constants, such as .rodata, hold code. They can be "
                           f"executed, and Ghidra has neither a function nor data there. The longest piece: {size:,} bytes at {at:08x} in {name}.")
        if self.symbols is not None and not self.symbols.functions and not self.symbols.objects:
            unknown.append("The names and sizes that the source had: the program has no symbol table that this check can use.")
        if "data_type" in self.state["kinds"] and not any(path.startswith("/DWARF/") for path in self.types):
            unknown.append("The structs of the source: the program has no debug data that Ghidra read, so types are Ghidra's guesses.")
        elif "function" in self.state["kinds"]:
            unknown.append("Whether the parameters in the C have the right names and types. In a program with debug data, Ghidra can shift them all by "
                           "one, mostly in C++ functions that return an object: what the C calls this can then be the place for the result or another "
                           "parameter. No grade says so. If it matters, compare the registers in the instructions.")
        if self.source is not None and self.source.form == "sqlite" and export_source.noted(self.source.path) is None:
            unknown.append(f"Whether the tables of {self.source.path.name} are as SPT made them: the file with its checksum is not there or can't be read. "
                           "This checked its records and its history.")
        unknown.append("Whether C without a warning is right. Decompiled C is Ghidra's reading of the instructions.")
        return unknown


def unknown(entry: dict) -> float:
    """How many bytes of this function its C says nothing about, to put the worst first."""
    size = entry.get("full_bytes", entry["bytes"])
    if entry["grade"] == trust.GOOD:
        return 0
    if entry["grade"] != trust.PARTIAL:
        return size
    return max(entry.get("missing_bytes", 0) if "listing_cut" not in entry["reasons"] else 0, entry.get("lost", 0) * size)


def percent(part: int, whole: int) -> float | None:
    """Rounded down, so that 99.99 never becomes 100 while something is missing."""
    return None if not whole else 100.0 if part == whole else int(1000 * part / whole) / 10


COMPLAINT = re.compile(r"\((\w+)\)$")


def complaints(log: Path) -> list[dict]:
    """The errors in Ghidra's log, by the part of Ghidra that wrote them."""
    count = Counter()
    try:
        with log.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                line = line[:2000].strip()
                if line.startswith("ERROR ") and "DWARF" not in line:
                    found = COMPLAINT.search(line[-200:])
                    count[found[1] if found else "Ghidra"] += 1
    except OSError:
        return []
    return [{"part": part, "errors": errors} for part, errors in count.most_common(10)]


# The worst first.
LEVELS = ("damaged", "unfinished", "gaps", "doubts", "nothing_found")


# What each kind of broken reference is, for one and for more of them.
BROKEN = {
    "call_to_no_function": ("call to a function without a record", "calls to functions without a record"),
    "caller_without_record": ("caller without a record", "callers without a record"),
    "call_seen_from_one_side": ("call that only one of its two functions has", "calls that only one of their two functions has"),
    "string_without_record": ("string that the code uses, without a record", "strings that the code uses, without a record"),
    "global_fields_without_record": ("part of a large global without a record", "parts of large globals without a record"),
    "global_fields_without_global": ("record of fields without its global", "records of fields without their global"),
}


def findings(report: dict, absent: int) -> list[dict]:
    """What a person must know, the worst first. Each has a level, a code, a count and one sentence."""
    found = []

    def add(level, code, count, text):
        if count:
            found.append({"level": level, "code": code, "count": count, "text": text})

    def many(count, one, more=None):
        return f"{count:,} {one if count == 1 else more or one + 's'}"

    damage = report["damage"]["count"]
    add("damaged", "damage", damage, f"{many(damage, 'place')} where the files differ from what the export wrote.")
    if not report["finished"]:
        add("unfinished", "unfinished", 1, "The export is not finished"
            + (f": {many(report['not_written'], 'item')} {'is' if report['not_written'] == 1 else 'are'} not written yet" if report["not_written"] else "")
            + ". Run it again with --resume.")
    source = report["source"] or {}
    other = source.get("other") or {}
    names = {"json": "the JSON files", "sqlite": export_source.SQLITE}
    if other.get("state") == "older":
        add("doubts", "two_exports", 1, f"This folder has two exports. This is about the newer one of {source['created']}, from {names[source['form']]}. "
            f"{names[other['form']].capitalize() if other['form'] == 'json' else names[other['form']]} still "
            f"{'have' if other['form'] == 'json' else 'has'} the one of {other['created']}, so an answer from there is about that one.")
    elif other.get("state") == "unfinished":
        add("doubts", "run_not_ended", 1, f"Another run in this folder did not end. This is about the export of {source['created']}, from {export_source.SQLITE}.")
    elif other.get("state") == "unclear":
        add("doubts", "json_unclear", 1, f"manifest.json is cut or damaged, so nobody can say which export the JSON files are of. They can be newer. This is about the export of {source['created']}, from {export_source.SQLITE}.")
    elif other.get("state") == "not_read":
        add("doubts", "file_not_read", 1, f"{export_source.SQLITE} could not be read ({other['message']}), so nobody can say what it has. This is about the JSON files.")
    elif other.get("state") in ("unreadable", "damaged"):
        add("doubts", "file_unusable", 1, f"{export_source.SQLITE} can't be relied on ({other['message']}). The JSON files are whole, and this is about them.")
    elif other.get("state") == "incomplete":
        add("doubts", "json_incomplete", 1, f"Some of the JSON files are gone or cut. {export_source.SQLITE} has all of the export, and this is about it.")
    if source.get("history"):
        add("doubts", "history_unproven", 1, source["history"])
    code = report["code"]
    if code:
        grades = code["by_grade"]
        for grade, text in (("timed_out", "without content, because the time ran out"),
                            ("error", "without content, because the export of them failed"), ("none", "without any C"),
                            ("unusable", "with C that is blank or leaves out most of the code")):
            count = grades[grade]["functions"]
            add("gaps", "functions_" + grade, count, f"{many(count, 'function')} {text}.")
        moved = code["found_by_table"]["no_record_parts"]
        add("gaps", "functions_without_record", absent,
            f"{many(absent, 'function')} in the program's own table that Ghidra did not find."
            + (f" Parts of another function, which the compiler moved away: {moved:,}." if moved else ""))
        count = code["found_by_table"]["swallowed"]["count"]
        add("gaps", "functions_swallowed", count, f"{many(count, 'function')} that Ghidra has only as a part of another one, so "
            f"{'it has' if count == 1 else 'they have'} no record of {'its' if count == 1 else 'their'} own.")
        count = grades["partial"]["functions"]
        add("doubts", "functions_partial", count, f"{many(count, 'function')} with C that leaves something out or can be wrong in a place.")
        functions = report.pop("_listing")
        count = sum("listing_cut" in entry["reasons"] for entry in functions)
        add("doubts", "listings_cut", count, f"{many(count, 'function')} whose C seems whole, but whose instructions, calls and strings stop early.")
        count = code["found_by_table"]["slightly_short"]["count"]
        add("doubts", "functions_slightly_short", count, f"{many(count, 'function')} that Ghidra ends a few bytes too early, too few to call their C cut.")
        thrown = code["found_by_table"]["after_exceptions"]
        add("doubts", "after_exceptions", thrown["count"], f"{many(thrown['count'], 'function')} whose C leaves out what runs after an exception, "
            f"such as a catch. Ghidra does not read that code, {thrown['bytes']:,} bytes in all.")
        count = sum(entry["grade"] == trust.GOOD and not trust.NOTES.isdisjoint(entry["reasons"]) for entry in functions)
        add("doubts", "functions_with_a_note", count, f"{many(count, 'function')} with C that seems whole, but Ghidra had a doubt: "
            "a jump that it could not follow, instructions that overlap, a stack that it lost, a system call "
            "that it shows without its result, or a little code that it left out.")
        count = code["found_by_table"]["unclear"]["count"]
        add("doubts", "functions_unclear", count, f"{many(count, 'entry', 'entries')} of the program's own table without a record. They can be "
            "functions that Ghidra did not find, or parts of the functions that failed.")
        count = code["found_by_table"]["entries_unread"]
        add("doubts", "table_unread", count, f"{many(count, 'entry', 'entries')} of the program's own table of functions could not be read, so "
            "functions can be missing without a word here.")
        count = code["found_by_table"]["parts_cut"]["count"]
        add("doubts", "parts_cut", count, f"{many(count, 'part')} of functions, moved away by the compiler, that end too early.")
        loose = code["loose"]["in_no_function"] if code["loose"] else 0
        if code["loose"]:
            if not code["functions"] and (code["loose"]["code_bytes"] or code["loose"]["in_constants"]):
                add("gaps", "no_functions", 1, "There is no function with code, but the program has code.")
            count = code["loose"]["without_their_bytes"] if "memory" in report["records"] else 0
            add("doubts", "code_without_bytes", count, f"{count:,} bytes of code sections are not in the export, so nobody can say what "
                "of them Ghidra read.")
        if loose and loose > 0.01 * code["loose"]["code_bytes"]:
            add("doubts", "loose_code", loose, f"{loose:,} bytes in the code sections belong to no function.")
    for kind, count in report["records"].items():
        lost = count["timed_out"] + count["error"]
        if kind != "function":
            add("gaps", f"{kind}_failed", lost, f"{many(lost, 'record')} of the kind {kind} ran out of time or failed.")
    left = report["not_exported_kinds"]
    add("gaps", "kinds_left_out", len(left), f"Not exported, because --kinds left it out: {', '.join(left)}.")
    data = report["data"]
    count = (data.get("symbols_without_record") or {"count": 0})["count"]
    add("gaps", "globals_without_record", count, f"{many(count, 'global')} in the program's symbol table without a record.")
    count = data["used_without_record"]["count"]
    add("doubts", "addresses_without_record", count, f"{many(count, 'address', 'addresses')} of variables that functions use, without a record.")
    types = report["types"]
    if types:
        if types["debug_data_in_program"] and not types["from_debug_data"]:
            add("gaps", "debug_data_unused", 1, "The program has debug data, but no type of it is in the export.")
        count = types["used_but_empty"]["count"]
        add("doubts", "types_empty", count, f"{many(count, 'struct')} that the code uses, without any member.")
        count = (types["used_without_record"] or {"count": 0})["count"]
        add("doubts", "types_without_record", count, f"{many(count, 'type')} that the code uses, without a record.")
    for name, item in report["references"].items():
        add("doubts", name, item["count"], f"{many(item['count'], *BROKEN[name])}.")
    analysis = report["analysis"]
    if analysis["cut_by"]:
        add("gaps", "analysis_cut", 1, f"Ghidra's analysis was cut short by {CUT_BY[analysis['cut_by']]}, so anything can be missing.")
    if analysis["mode"] == "disabled" or analysis["analyzed"] is False:
        add("gaps", "not_analyzed", 1, "Ghidra did not analyze this program, so most of it is missing.")
    repair = analysis["repair"]
    add("gaps", "not_repaired", int(repair["state"] != "done"), "The step after Ghidra's analysis "
        + ("ran out of time" if repair["state"] == "timed_out" else "failed") + ", so functions can end at a switch, and strings and calls "
        "can be missing in functions that the export added.")
    add("doubts", "changes_not_analyzed", int(repair.get("changes", "analyzed") != "analyzed"), "What was added after Ghidra's analysis was "
        "not analyzed to the end, so strings and calls can be missing there.")
    count = repair.get("not_looked_at", 0)
    add("doubts", "switches_not_looked_at", count, f"{many(count, 'function')} with a jump that Ghidra could not follow got no answer, or none in time, "
        "when the export asked where it goes. So code can be missing there. Only a new export asks again, best with more --function-timeout, "
        "and more or no --analysis-timeout and --timeout.")
    add("gaps", "parts_failed", len(analysis["failed_parts"]), f"Not made, because of an error: {', '.join(analysis['failed_parts'])}.")
    return sorted(found, key=lambda item: LEVELS.index(item["level"]))


def headline(report: dict) -> str:
    code = report["code"]
    usable = ""
    if code and code["functions"]:
        good = code["by_grade"]["good"]
        # Never "100%" here. Whoever reads only this line would take the whole export for right.
        share = good["percent_of_code"]
        written = "" if report["finished"] else " written so far"
        usable = (f"{good['functions']:,} of {code['functions']:,} functions{written} have C that seems whole"
                  + (f", which is {share:g}% of the code" if share is not None and share < 100 else "") + ".")
    start = {
        "damaged": "This export is damaged. Don't rely on it.",
        "unfinished": "This export is not finished.",
        "gaps": "This export has gaps.",
        "doubts": "Nothing is plainly missing, but some of it can't be trusted in full.",
        "nothing_found": "No gap found in what this check can see.",
    }[report["verdict"]]
    # Whoever reads only this line must see what the share leaves out.
    aside = code["loose"]["in_constants"] if code and code["loose"] else 0
    left_out = f"Not counted: {aside:,} bytes in sections for constants, such as .rodata. If they hold code, Ghidra missed it." if aside else ""
    return " ".join(filter(None, (start, usable, left_out)))


def check(folder: Path, program: Path | None = None, *, json_only: bool = False) -> dict:
    try:
        return Check(folder, program, json_only=json_only).report()
    except export_source.Trouble as exc:
        raise _trouble(exc) from exc
    except (AttributeError, IndexError, KeyError, OverflowError, RecursionError, TypeError, ValueError) as exc:
        # Whatever a damaged or foreign export has where this check expects something else.
        raise CheckError("EXPORT_INVALID", f"the export has something that this check does not understand ({type(exc).__name__})") from exc


def for_search(folder: Path, progress=None) -> tuple[dict, dict[str, dict], list[dict]]:
    """What a search needs: the summary of the check, each function that can't be trusted in full by its id, and the
    functions that Ghidra did not find. `progress` is called with the records that were read and all that there are."""
    checked = Check(folder, progress=progress)
    if checked.source is not None:
        # The index keeps this answer, and what else the folder has can change a minute later.
        checked.source.other = checked.source.copy = checked.unproven = None
    report = checked.report()
    summary = {key: report[key] for key in ("verdict", "headline")}
    summary["findings"] = [item["text"] for item in report["findings"]]
    return summary, {entry["id"]: {key: entry[key] for key in ("grade", "reasons", "lost", "missing_bytes", "missing_from", "after_call_of", "holds", "goes_to", "behind_calls", "behind_from", "caught_bytes", "caught_from")
                                  if key in entry} | ({} if entry["reasons"] else {"reasons": ["after_exception" if "caught_bytes" in entry else "after_no_return"]})
                     for entry in checked.all_functions() if (checked.doubtful(entry) or "behind_calls" in entry or "caught_bytes" in entry) and entry["grade"] not in FAILED}, checked.absent
