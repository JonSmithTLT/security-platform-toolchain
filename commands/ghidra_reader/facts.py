"""What a program file says about itself, read before Ghidra starts: its kind, language, debug info, names, compiler and build ID.

Only headers and small tables are read, so a file of a gigabyte takes less than a second. What the file doesn't say is "not known",
and a guess is kept apart from what is certain. A damaged file never stops an export. Only the standard library is used.
"""

import json
import re
import struct
import time
import zlib
from collections import Counter
from contextlib import suppress

MACHINES = {2: "SPARC", 3: "x86", 4: "m68k", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "s390", 40: "ARM", 42: "SuperH", 43: "SPARC64",
            62: "x86-64", 183: "AArch64", 243: "RISC-V", 258: "LoongArch"}
KINDS = {1: "object file", 2: "program", 3: "shared library", 4: "core dump"}
LANGUAGES = {"C": (0x01, 0x02, 0x0c, 0x1d, 0x2c, 0x3e), "C++": (0x04, 0x19, 0x1a, 0x21, 0x2a, 0x2b, 0x3a), "Rust": (0x1c,), "Go": (0x16,),
             "assembly": (0x8001, 0x31), "Fortran": (0x07, 0x08, 0x0e, 0x22, 0x23, 0x2d, 0x3f), "Ada": (0x03, 0x0d, 0x2e, 0x2f), "D": (0x13,), "Zig": (0x27,),
             "Swift": (0x1e,), "Objective-C": (0x10,), "Objective-C++": (0x11,), "Pascal": (0x09,), "OpenCL": (0x15,), "Haskell": (0x18,), "OCaml": (0x1b,)}
BY_CODE = {code: name for name, codes in LANGUAGES.items() for code in codes}
# When to end with what is known by then. A program of a gigabyte can have more debug info than can be read in this time.
SECONDS = 0.7
# The most that is unpacked of all packed sections together, and read of one table. The small tables of a program are far smaller.
UNPACKED, TABLE, SMALL = 128 << 20, 64 << 20, 4 << 20
# The longest name of a section, and the most compilers that are told.
NAME, MOST = 256, 20
WINDOW = 1 << 16
NOTHING_THERE = 8       # The kind of a section that has no bytes in the file.


class Damaged(Exception):
    """This part of the file is not as the format says, or not of a kind that can be read here."""


class Late(Exception):
    """The time is over."""


# What a file can cause that is not as it should be. Deep brackets in its text count too.
FAULTS = (Damaged, ValueError, IndexError, KeyError, OverflowError, MemoryError, RecursionError, struct.error, zlib.error)


def nothing(size: int | None) -> dict:
    """The facts of a file that says nothing."""
    return {"size": size, "format": None, "kind": None, "machine": None, "bits": None, "byte_order": None, "linked": None, "damaged": None,
            "languages": {"names": [], "source_files": None, "likely": []},
            # `elsewhere`: other files hold most of it. `separate`: the file that the program names for it.
            "debug_info": {"in_file": None, "versions": [], "elsewhere": False, "separate": None},
            "stripped": None, "named_functions": None, "compilers": [], "build_id": None, "version": None}


def read(path) -> dict:
    """The facts of this file. It never raises an error."""
    told = nothing(None)
    try:
        with open(path, "rb") as stream:
            stream.seek(0, 2)
            told["size"] = stream.tell()
            Reader(stream, told).run()
    except OSError:
        told["damaged"] = "it can't be read"
    except Late:
        pass    # The rest is not known. That doesn't make it damaged.
    except FAULTS:
        told["damaged"] = told["damaged"] or "a header in it is wrong"
    return told


class Section:
    """The bytes of a section, at any place. A packed one is unpacked first."""

    def __init__(self, reader, row):
        self.reader, self.start, self.size, self.moved = reader, row["offset"], row["size"], row.get("moved", {})
        self.base, self.window, self.whole, self.cut = 0, b"", None, False
        if row["flags"] & 0x800:
            head = 24 if reader.wide else 12
            if reader.number(reader.at(self.start, 4)) != 1:
                raise Damaged("packed in a way that can't be read here")
            unpack, whole, at, ends = zlib.decompressobj(), bytearray(), self.start + head, min(self.start + self.size, reader.size)
            while at < ends and reader.room > 0 and not unpack.eof:
                reader.in_time()
                part = unpack.decompress(reader.at(at, min(1 << 20, ends - at)), reader.room)
                at += 1 << 20
                reader.room -= len(part)
                whole += part
            self.whole, self.size, self.cut = whole, len(whole), not unpack.eof

    def get(self, at: int, count: int) -> bytes:
        if self.whole is not None:
            return bytes(self.whole[at:at + count])
        if not self.base <= at or at + count > self.base + len(self.window):
            count = max(count, 1024)
            self.base, self.window = at, self.reader.at(self.start + at, max(0, min(count, self.size - at)))
        return self.window[at - self.base:at - self.base + count]

    def number(self, at: int, size: int) -> int:
        """A number. In an object file the linker would put it in, and the table for that has it."""
        data = self.get(at, size)
        if len(data) < size:
            raise Damaged("it ends early")
        return self.moved[at] if at in self.moved else self.reader.number(data[:size])

    def text(self, at: int) -> str:
        return self.get(at, 512).partition(b"\0")[0].decode("utf-8", "replace")


class Reader:
    def __init__(self, stream, told: dict):
        self.stream, self.told, self.size, self.ends = stream, told, told["size"], time.monotonic() + SECONDS
        self.rows, self.segments, self.order, self.wide = [], [], "<", True
        self.room = UNPACKED

    def at(self, place: int, count: int) -> bytes:
        if place < 0 or place >= self.size or count <= 0:
            return b""
        self.stream.seek(place)
        return self.stream.read(min(count, self.size - place))

    def number(self, data: bytes) -> int:
        return int.from_bytes(data, "little" if self.order == "<" else "big")

    def in_time(self) -> None:
        if time.monotonic() > self.ends:
            raise Late

    def run(self) -> None:
        told, head = self.told, self.at(0, 64)
        if head[:4] != b"\x7fELF":
            # cafebabe is a Mach-O file for several processors, and a Java class too.
            told["format"] = "PE" if head[:2] == b"MZ" else "Mach-O" if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else None
            return
        told["format"] = "ELF"
        self.wide, self.order = head[4:5] == b"\x02", ">" if head[5:6] == b"\x02" else "<"
        if len(head) < (64 if self.wide else 52):
            raise Damaged("it ends early")
        if head[4] not in (1, 2) or head[5] not in (1, 2):
            raise Damaged("no such ELF file")
        kind, machine = struct.unpack_from(self.order + "HH", head, 16)
        told |= {"bits": 64 if self.wide else 32, "byte_order": "little" if self.order == "<" else "big",
                 "machine": MACHINES.get(machine, f"processor {machine}"), "kind": KINDS.get(kind)}
        self.tables(head)
        named = {row["name"]: row for row in reversed(self.rows)}
        parts = [partial for partial in (lambda: self.linking(kind), lambda: self.names(), lambda: self.notes(named),
                                         lambda: self.debug_info(named, kind))]
        needed: list[str] = []
        for part in parts:
            # One that is damaged says nothing about the others.
            try:
                needed += part() or ()
            except (Late, *FAULTS):
                continue
        self.languages(named, needed)

    def tables(self, head: bytes) -> None:
        """The segments, which a program needs to run, and the sections, which it can lack."""
        order, wide = self.order, self.wide
        segments_at, sections_at = struct.unpack_from(order + ("QQ" if wide else "II"), head, 32 if wide else 28)
        segment_size, segments, section_size, sections, names_at = struct.unpack_from(order + "HHHHH", head, 54 if wide else 42)
        need = 0
        if max(segment_size, section_size) > 1024:
            raise Damaged("no such header")
        if segments_at and segment_size >= (56 if wide else 32):
            data = self.at(segments_at, segment_size * segments)
            need = segments_at + segment_size * segments
            for at in range(0, len(data) - segment_size + 1, segment_size):
                row = struct.unpack_from(order + ("IIQQQQQQ" if wide else "IIIIIIII"), data, at)
                kind, offset, address, size, align = (row[0], row[2], row[3], row[5], row[7]) if wide else (row[0], row[1], row[2], row[4], row[7])
                self.segments.append({"type": kind, "offset": offset, "address": address, "size": size, "align": align})
                need = max(need, offset + size)
        if sections_at and section_size >= (64 if wide else 40):
            form = order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII")
            first = self.at(sections_at, section_size)
            if len(first) == section_size:
                row = struct.unpack_from(form, first)
                sections, names_at = sections or row[5], row[6] if names_at == 0xFFFF else names_at
            need = max(need, sections_at + section_size * max(sections, 1))
            if need <= self.size and section_size * sections <= TABLE:
                data, rows = self.at(sections_at, section_size * sections), []
                for at in range(0, len(data) - section_size + 1, section_size):
                    if not at & 0xFFF:
                        self.in_time()
                    row = struct.unpack_from(form, data, at)
                    rows.append({"name": row[0], "type": row[1], "flags": row[2], "offset": row[4], "size": row[5], "link": row[6], "info": row[7]})
                    if row[1] not in (0, NOTHING_THERE):
                        need = max(need, row[4] + row[5])
                texts = self.at(rows[names_at]["offset"], min(rows[names_at]["size"], TABLE)) if names_at < len(rows) else b""
                for row in rows:
                    row["name"] = texts[row["name"]:row["name"] + NAME].partition(b"\0")[0].decode("latin-1")
                self.in_time()
                self.rows = rows if need <= self.size else []
        if need > self.size:
            self.told["damaged"] = f"its end is missing: it has {self.size:,} of at least {need:,} bytes"

    def linking(self, kind: int) -> list[str]:
        """Whether it needs shared libraries, and their names."""
        told, kinds = self.told, {row["type"] for row in self.segments}
        dynamic = next((row for row in self.segments if row["type"] == 2 and row["size"]), None)
        needed, position, flags, texts = [], [], 0, None
        if dynamic and dynamic["offset"] + dynamic["size"] <= self.size:
            form = self.order + ("QQ" if self.wide else "II")
            data = self.at(dynamic["offset"], min(dynamic["size"], SMALL))
            for key, value in struct.iter_unpack(form, data[:len(data) // struct.calcsize(form) * struct.calcsize(form)]):
                if key == 0:
                    break
                if key == 1:
                    position.append(value)
                flags, texts = value if key == 0x6FFFFFFB else flags, value if key == 5 else texts
            for row in self.segments:
                if row["type"] == 1 and texts is not None and row["address"] <= texts < row["address"] + row["size"]:
                    start = row["offset"] + texts - row["address"]
                    needed = [self.at(start + value, 256).partition(b"\0")[0].decode("utf-8", "replace") for value in position[:1000]]
                    break
        if kind == 3 and (3 in kinds or flags & 0x08000000):
            told["kind"] = "program"
        if kind in (2, 3) and self.segments and not (dynamic is None and told["damaged"]):
            told["linked"] = bool(position) or 3 in kinds
        return needed

    def names(self) -> None:
        """Whether the names of its functions are there. Only the sections tell."""
        if not self.rows:
            return
        table = next((row for row in self.rows if row["type"] == 2), None)
        self.told["stripped"] = table is None
        if table is None:
            return
        entry, info, index = (24, 4, 6) if self.wide else (16, 12, 14)
        count, at, ends = 0, table["offset"], table["offset"] + table["size"]
        low, high = (index, index + 1) if self.order == "<" else (index + 1, index)
        while at < ends:
            self.in_time()
            data = self.at(at, min(ends - at, entry << 16))
            # Functions, with a place in this file: 0 is none, and from ff00 on the index means something else.
            count += sum(1 for kind, one, two in zip(data[info::entry], data[low::entry], data[high::entry]) if kind & 15 in (2, 10) and 0 < one | two << 8 < 0xFF00)
            at += entry << 16
        self.told["named_functions"] = count

    def notes(self, named: dict) -> None:
        told = self.told
        if ".modinfo" in named:
            told["kind"] = "kernel module"
            for text in self.at(named[".modinfo"]["offset"], min(named[".modinfo"]["size"], WINDOW)).split(b"\0"):
                if text.startswith(b"version="):
                    told["version"] = text[8:].decode("utf-8", "replace") or None
        if ".gnu_debuglink" in named:
            told["debug_info"]["separate"] = self.at(named[".gnu_debuglink"]["offset"], 256).partition(b"\0")[0].decode("utf-8", "replace") or None
        if ".comment" in named:
            row = named[".comment"]
            texts = self.at(row["offset"], min(row["size"], WINDOW)).split(b"\0")
            self.compilers(text.decode("utf-8", "replace") for text in texts if text)
        for row in [row for row in self.segments if row["type"] == 4] + [row for row in self.rows if row["type"] == 7]:
            self.in_time()
            data, at, align = self.at(row["offset"], min(row["size"], WINDOW)), 0, 8 if row.get("align") == 8 else 4
            while at + 12 <= len(data):
                name_size, size, kind = struct.unpack_from(self.order + "III", data, at)
                begin = at + 12 + -(-name_size // align) * align if align == 4 else -(-(at + 12 + name_size) // align) * align
                name, text = data[at + 12:at + 12 + name_size], data[begin:begin + size]
                if (name, kind) == (b"GNU\0", 3) and len(text) == size and size:
                    told["build_id"] = text.hex()
                if (name, kind) == (b"FDO\0", 0xCAFE1A7E):
                    package = None
                    with suppress(ValueError, RecursionError):
                        package = json.loads(text.rstrip(b"\0"))
                    if isinstance(package, dict) and package.get("version"):
                        told["version"] = f"{package.get('name', '')} {package['version']}".strip()
                at = -(-(begin + size) // align) * align

    def compilers(self, texts) -> None:
        """The compilers that made a part of it. The assembler and the linker are none."""
        for text in texts:
            for name, form in (("GCC", r"GCC: \(.*?\) (\d[\w.]*)"), ("GCC", r"GNU (?!AS)\S+ (\d[\w.]*)"), ("Clang", r"(?:.* )?clang version (\d[\w.]*)"),
                               ("rustc", r"(?:.*\()?rustc version (\d[\w.]*)"), ("Go", r"Go cmd/compile go(\d[\w.]*)")):
                if found := re.match(form, text):
                    if (one := f"{name} {found[1]}") not in self.told["compilers"] and len(self.told["compilers"]) < MOST:
                        self.told["compilers"].append(one)
                    break

    def debug_info(self, named: dict, kind: int) -> None:
        told = self.told["debug_info"]
        if not self.rows:
            return
        row = named.get(".debug_info") or named.get(".zdebug_info")
        told["in_file"] = bool(row and row["type"] != NOTHING_THERE and row["size"])
        if not told["in_file"]:
            return
        if kind == 1:
            self.movings(named)
        languages: Counter = Counter()
        makers: Counter = Counter()
        versions: set[int] = set()
        whole = False
        try:
            parts = {name: Section(self, named[name]) for name in (".debug_info", ".debug_abbrev", ".debug_str", ".debug_line_str") if name in named}
            for version, language, maker, elsewhere in Units(self, parts):
                versions.add(version)
                told["elsewhere"] |= elsewhere
                makers[maker] += bool(maker)
                # Code that was put together at the end, from source files that have units of their own.
                if language is not None and "GIMPLE" not in (maker or ""):
                    languages[BY_CODE.get(language, "another language")] += 1
            whole = not parts[".debug_info"].cut
        except (Late, *FAULTS):
            pass
        finally:
            told["versions"] = sorted(versions)
            found = self.told["languages"]
            found["names"] = [name for name, _ in languages.most_common()]
            found["source_files"] = dict(languages.most_common()) if whole and languages else None
            kept, self.told["compilers"] = self.told["compilers"], []
            self.compilers(maker for maker, _ in makers.most_common() if maker)
            self.told["compilers"] += [one for one in kept if one not in self.told["compilers"]]

    def movings(self, named: dict) -> None:
        """In an object file, the numbers in the debug info that a linker would put in."""
        form = self.order + ("QQq" if self.wide else "IIi")
        for row in self.rows:
            if row["type"] == 4 and row["info"] < len(self.rows) and self.rows[row["info"]]["name"] == ".debug_info" and row["size"] <= TABLE:
                self.in_time()
                size, moved = struct.calcsize(form), {}
                for at in range(0, row["size"] // size * size, size << 14):
                    self.in_time()
                    data = self.at(row["offset"] + at, min(size << 14, row["size"] // size * size - at))
                    moved.update((place, more) for place, _, more in struct.iter_unpack(form, data[:len(data) // size * size]))
                named[".debug_info"]["moved"] = moved

    def languages(self, named: dict, needed: list[str]) -> None:
        """Signs of a language. They are guesses, and only for what the debug info doesn't say."""
        found, likely = self.told["languages"], []
        if any(re.match(r"lib(std)?c\+\+(abi)?\.so", name) for name in needed):
            likely.append("C++")
        if ".go.buildinfo" in named or ".gopclntab" in named:
            likely.append("Go")
        if any(name.startswith("rustc ") for name in self.told["compilers"]):
            likely.append("Rust")
        found["likely"] = [name for name in likely if name not in found["names"]]


# How many bytes a value has, by its form in DWARF.
FIXED = {0x0b: 1, 0x05: 2, 0x06: 4, 0x07: 8, 0x1e: 16, 0x0c: 1, 0x19: 0, 0x11: 1, 0x12: 2, 0x13: 4, 0x14: 8, 0x20: 8, 0x25: 1, 0x26: 2, 0x27: 3, 0x28: 4,
         0x29: 1, 0x2a: 2, 0x2b: 3, 0x2c: 4, 0x1c: 4, 0x24: 8}
OFFSETS = (0x0e, 0x17, 0x1f, 0x1d, 0x1f20, 0x1f21)
LEBS = (0x0d, 0x0f, 0x15, 0x1a, 0x1b, 0x22, 0x23, 0x1f01, 0x1f02)
LANGUAGE, MAKER, OTHER_FILE = 0x13, 0x25, (0x76, 0x2130)


class Units:
    """The first entry of each unit of the debug info: one for each source file, as a rule."""

    def __init__(self, reader: Reader, parts: dict):
        self.reader, self.parts, self.info, self.tables = reader, parts, parts[".debug_info"], {}

    def __iter__(self):
        info, at = self.info, 0
        while at + 11 <= info.size:
            self.reader.in_time()
            wide, length = 4, info.number(at, 4)
            at += 4
            if length == 0xFFFFFFFF:
                wide, length = 8, info.number(at, 8)
                at += 8
            end = at + length
            if not length or end > info.size:
                raise Damaged("a unit without an end")
            version, kind = info.number(at, 2), 1
            at += 2
            if version == 5:
                kind, address = info.number(at, 1), info.number(at + 1, 1)
                table = info.number(at + 2, wide)
                at += 2 + wide + {4: 8, 5: 8, 2: 8 + wide, 6: 8 + wide}.get(kind, 0)
            elif 2 <= version <= 4:
                table, address = info.number(at, wide), info.number(at + wide, 1)
                at += wide + 1
            else:
                raise Damaged(f"version {version}")
            if kind in (1, 4):
                tag, values = self.entry(at, end, table, wide, address, version)
                if tag in (0x11, 0x4a):
                    yield version, values.get(LANGUAGE), values.get(MAKER), kind == 4 or any(key in values for key in OTHER_FILE)
            at = end

    def entry(self, at: int, end: int, table: int, wide: int, address: int, version: int) -> tuple[int, dict]:
        info = self.info
        code, at = self.leb(info, at)
        if (table, code) not in self.tables:
            self.tables[table, code] = self.shape(table, code)
        tag, forms = self.tables[table, code]
        values = {}
        for name, form, constant in forms:
            value = None
            if form == 0x21:
                value = constant
            elif form == 0x08:
                text = info.text(at)
                value, at = text, at + len(text.encode("utf-8", "replace")) + 1
                if len(text) >= 500:
                    raise Damaged("a text that is too long")
            elif form in LEBS:
                value, at = self.leb(info, at)
            elif form in (0x09, 0x18):
                size, at = self.leb(info, at)
                at += size
            elif form == 0x0a:
                at += 1 + info.number(at, 1)
            else:
                size = wide if form in OFFSETS or form == 0x10 and version > 2 else address if form in (0x01, 0x10) else FIXED.get(form)
                if size is None:
                    raise Damaged(f"form {form}")
                if name in (LANGUAGE, MAKER, *OTHER_FILE):
                    value = info.number(at, size) if size else 0
                    strings = self.parts.get({0x0e: ".debug_str", 0x1f: ".debug_line_str"}.get(form, ""))
                    if name == MAKER:
                        value = strings.text(value) if strings else None
                at += size
            if at > end:
                raise Damaged("a value behind the end")
            values[name] = value
        return tag, values

    def shape(self, table: int, wanted: int) -> tuple[int, list]:
        """Which values an entry of this kind has."""
        section, at = self.parts[".debug_abbrev"], table
        while True:
            self.reader.in_time()
            code, at = self.leb(section, at)
            if not code:
                raise Damaged("no such entry")
            tag, at = self.leb(section, at)
            at, forms = at + 1, []
            while True:
                self.reader.in_time()
                name, at = self.leb(section, at)
                form, at = self.leb(section, at)
                constant = None
                if form == 0x21:
                    constant, at = self.leb(section, at)
                if not name and not form:
                    break
                forms.append((name, form, constant))
            if code == wanted:
                return tag, forms

    @staticmethod
    def leb(section: Section, at: int) -> tuple[int, int]:
        value = shift = 0
        for byte in section.get(at, 10)[:10]:
            value, at = value | (byte & 127) << shift, at + 1
            shift += 7
            if not byte & 128:
                return value, at
        raise Damaged("a number without an end")


def listed(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def about(told: dict) -> str:
    """The kind of the file in a few words."""
    return " ".join(filter(None, (told["machine"], told["kind"] or (f"{told['format']} file" if told["format"] else "a kind of file that SPT doesn't know"))))


SIGNS = {"C++": "it uses the shared C++ library", "Go": "it has Go's tables", "Rust": "it names the Rust compiler"}


def lines(told: dict) -> list[tuple[str, str, str, bool]]:
    """The facts for a person: a name, the fact, what else to know about it, and whether to warn."""
    debug, found, names = told["debug_info"], told["languages"], told["languages"]["names"]
    out = []
    if told["damaged"]:
        out.append(("Damaged", told["damaged"], "", True))
    if told["format"] != "ELF":
        return [*out, ("Facts", "not known", "SPT reads them only from ELF files", False)]
    likely = found["likely"]
    if names:
        counts = found["source_files"]
        text = listed(names) + (f", probably {listed(likely)} too" if likely else "")
        only_c = counts and set(counts) <= {"C", "C++", "assembly"}
        why = listed([f"{count:,} {name}" for name, count in counts.items()]) + f" source file{'' if sum(counts.values()) == 1 else 's'} with debug info" if only_c else ""
        out.append(("Language", text, why, False))
    elif likely:
        out.append(("Language", "probably " + listed(likely), listed([SIGNS[name] for name in likely]), False))
    else:
        why = "its debug info is in other files" if debug["elsewhere"] else "its debug info can't be read in full" if debug["in_file"] else \
            "nothing in the file points to C++, Rust or Go" if told["stripped"] is not None else ""
        out.append(("Language", "not known", why, False))
    beside = f"{debug['separate']} has it, and Ghidra doesn't get that file" if debug["separate"] else ""
    if debug["in_file"]:
        versions = "DWARF" + (f" {listed([str(version) for version in debug['versions']])}" if debug["versions"] else "")
        out.append(("Debug info", versions, "most of it is in other files, which Ghidra doesn't get" if debug["elsewhere"] else "in the file", debug["elsewhere"]))
    else:
        out.append(("Debug info", "not known" if debug["in_file"] is None else "none in the file",
                    beside or ("so types are Ghidra's guesses" if debug["in_file"] is False else ""), debug["in_file"] is False))
    if told["stripped"] is None:
        out.append(("Names", "not known whether it is stripped", "", False))
    elif told["stripped"]:
        out.append(("Names", "stripped", "so most functions get a made-up name", True))
    else:
        count = told["named_functions"]
        out.append(("Names", "not stripped", "" if count is None else f"{count:,} function{' has' if count == 1 else 's have'} one", False))
    if told["version"]:
        out.append(("Version", told["version"], "", False))
    out.append(("Compiler", ", ".join(told["compilers"]) or "not known", "each made a part of it" if len(told["compilers"]) > 1 else "", False))
    out.append(("Build ID", told["build_id"] or ("none" if told["stripped"] is not None else "not known"), "", False))
    return out
