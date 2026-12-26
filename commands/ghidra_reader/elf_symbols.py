"""Read the functions and variables that the symbol table of an ELF program names, to compare an export with."""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from typing import NamedTuple

# Sections of an ELF file that are not meant for code. The linker of Rocky 8 puts them into the segment of the code, so they can be executed.
CONSTANTS = re.compile(r"\.(?:rodata1?(?:\..+)?|eh_frame(?:_hdr)?|gcc_except_table(?:\..+)?|note(?:\..+)?|interp|dynsym|dynstr|(?:gnu\.)?hash"
                       r"|gnu\.version(?:_[dr])?|rela?\..+)")

MAX_BYTES = 4 << 30
OBJECT, FUNCTION, INDIRECT = 1, 2, 10
RELOCATABLE = 1


class Symbol(NamedTuple):
    address: int
    size: int
    name: str


class Symbols:
    def __init__(self, functions: list[Symbol], objects: list[Symbol], whole: bool):
        # A stripped program has only the symbols for other programs. Then most functions are not in it.
        self.functions, self.objects, self.whole = functions, objects, whole
        self.names = {symbol.address: symbol.name for symbol in functions}

    def name(self, address: int) -> str | None:
        return self.names.get(address)


class NotThisProgram(ValueError):
    pass


def read(path: Path, state: dict) -> Symbols:
    """The symbols at the addresses that Ghidra gave them. Refuse another program than the exported one."""
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("the program is too large")
    data = path.read_bytes()
    program = state["program"]
    if program.get("sha256") and hashlib.sha256(data).hexdigest() != program["sha256"]:
        raise NotThisProgram("this is not the program of the export: its SHA-256 differs")
    if data[:4] != b"\x7fELF":
        return Symbols([], [], False)
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    header = struct.unpack_from(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), data, 16)
    if header[0] == RELOCATABLE:
        # Its symbols count from their sections, and only Ghidra knows where it put those.
        return Symbols([], [], False)
    program_at, section_at = header[4], header[5]
    program_size, program_count, section_size, section_count = header[8:12]
    load = []
    for index in range(program_count):
        at = program_at + index * program_size
        kind = struct.unpack_from(order + "I", data, at)[0]
        if kind == 1:
            load.append(struct.unpack_from(order + ("Q" if wide else "I"), data, at + (16 if wide else 8))[0])
    # Ghidra puts a program that can be anywhere at an address of its own.
    move = int(program["image_base"].rsplit(":", 1)[-1], 16) - (min(load, default=0) & ~0xFFF)
    sections = [struct.unpack_from(order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII"), data, section_at + index * section_size)
                for index in range(section_count)]
    functions, objects = {}, {}
    arm = header[1] == 40
    for section in sections:
        # The full table, and the one for dynamic linking, which a stripped program still has.
        if section[1] not in (2, 11):
            continue
        texts = sections[section[6]]
        names = data[texts[4]:texts[4] + texts[5]]
        for at in range(section[4], section[4] + section[5], 24 if wide else 16):
            if wide:
                name, info, _, home, value, size = struct.unpack_from(order + "IBBHQQ", data, at)
            else:
                name, value, size, info, _, home = struct.unpack_from(order + "IIIBBH", data, at)
            if home == 0 or home >= 0xFF00:
                continue
            kind = info & 0xF
            # Assembly often has functions without a size. Their start still says that they are there.
            if not size and kind != FUNCTION:
                continue
            to = functions if kind in (FUNCTION, INDIRECT) else objects if kind == OBJECT else None
            if to is None:
                continue
            if arm and kind == FUNCTION:
                value &= ~1
            text = names[name:names.find(b"\0", name)].decode("utf-8", "replace")
            # Several names can stand for one place, and not each has the size.
            if value + move not in to or size > to[value + move].size:
                to[value + move] = Symbol(value + move, size, text)
    return Symbols(list(functions.values()), list(objects.values()), any(section[1] == 2 for section in sections))
