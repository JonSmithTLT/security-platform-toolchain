"""Read where functions start and how long they are from .eh_frame, the table that compilers add for exceptions.

It stays in a stripped program and does not come from Ghidra's analysis. It needs the bytes of the section and its address.
"""

from __future__ import annotations

SIZES = {0x00: None, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}


def _leb(data: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    while shift < 70:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, at
    raise ValueError("too long for a number")


def functions(data: bytes, address: int, *, little: bool = True, wide: bool = True,
              catching: set[int] | None = None) -> tuple[list[tuple[int, int, bool]], int]:
    """Each start and length, and how many entries could not be read.

    The third value says whether the stack already has a frame at the start. A function begins without one, so such an
    entry is a part of a function that the compiler moved away. catching gets the starts of those that an exception can
    enter in the middle.
    """
    order = "little" if little else "big"
    pointer = 8 if wide else 4
    found, unread, encodings, with_data, with_catch, at = [], 0, {}, {}, set(), 0

    def number(place, size, signed=False):
        if place + size > len(data):
            raise IndexError
        return int.from_bytes(data[place:place + size], order, signed=signed)

    while at + 4 <= len(data):
        length, start, wide_entry = number(at, 4), at + 4, False
        if length == 0:
            # The end of the table of one object file. Another can follow.
            at += 4
            continue
        try:
            if length == 0xFFFFFFFF:
                length, start, wide_entry = number(at + 4, 8), at + 12, True
            end = start + length
            if end > len(data):
                return found, unread + 1
            size = 8 if wide_entry else 4
            parent = number(start, size)
            if parent == 0:
                encodings[at] = _encoding(data[start:min(end, start + 4096)], size, pointer)
                letters = data[start + size + 1:start + size + 9].split(b"\0")[0]
                if letters.startswith(b"z") and b"L" in letters:
                    with_catch.add(at)
                with_data[at] = data[start + size + 1:start + size + 2] == b"z"
            else:
                encoding = encodings.get(start - parent, -1)
                place = start + size
                width = SIZES.get(encoding & 0x0F, 0) if encoding >= 0 else 0
                width = pointer if width is None else width
                # 0x00: an address. 0x10: counted from this place. Others need sections that this reader does not have.
                if not width or encoding & 0x70 not in (0x00, 0x10) or encoding & 0x80:
                    unread += 1
                else:
                    first = number(place, width, signed=bool(encoding & 0x08))
                    if encoding & 0x70 == 0x10:
                        first += address + place
                    count = number(place + width, width)
                    rules = place + 2 * width
                    if with_data.get(start - parent):
                        size, rules = _leb(data, rules)
                        # The place of the table of what is caught. It is 0 if there is none.
                        if catching is not None and start - parent in with_catch and any(data[rules:min(end, rules + size)]):
                            catching.add(first & (2 ** (8 * pointer) - 1))
                        rules += size
                    # Anything but "go on" (0x40 to 0x7f, 2, 3 and 4) and filling (0) holds from the first instruction on.
                    framed = rules < end and not (data[rules] & 0xC0 == 0x40 or data[rules] in (0, 1, 2, 3, 4))
                    if count:
                        found.append((first & (2 ** (8 * pointer) - 1), count, framed))
        except (IndexError, ValueError):
            unread += 1
        at = end
    return found, unread


def _encoding(data: bytes, at: int, pointer: int) -> int:
    """How the entries of this group write an address, or -1."""
    version = data[at]
    end = data.index(b"\0", at + 1)
    letters = data[at + 1:end]
    at = end + 1
    if version >= 4:
        at += 2
    _, at = _leb(data, at)
    _, at = _leb(data, at)
    if version == 1:
        at += 1
    else:
        _, at = _leb(data, at)
    if not letters.startswith(b"z"):
        return 0x00 if not letters else -1
    _, at = _leb(data, at)
    for letter in letters[1:]:
        if letter == ord("R"):
            return data[at]
        if letter == ord("L"):
            at += 1
        elif letter == ord("P"):
            size = SIZES.get(data[at] & 0x0F, 0)
            if size == 0 or data[at] & 0x70 == 0x50:
                return -1
            at += 1 + (pointer if size is None else size)
        elif letter not in b"SBG":
            return -1
    return 0x00
