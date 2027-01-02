"""What the characters of a string in Python mean to a person. The reader of Python finds the strings.

A part of a text is what `meaning` gives for the characters between two quotes. None is a value, such as {name} in an f-string.
"""

import re
import unicodedata

ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|([0-7]{1,3})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|N\{([^{}\\]*)\}|([\s\S]))")
SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"', "\n": ""}


def meaning(text, is_bytes=False, formatted=False):
    """(what the characters mean, the escapes of its bytes as they are written). Each such byte is half a character, U+DC80 to
    U+DCFF, until `joined` knows what stands beside it."""
    written = []

    def meant(escape):
        hexa, octal, small, large, name, other = escape.groups()
        number = int(hexa or small or large or octal, 16 if not octal else 8) if name is other is None else 0
        if other:
            return SIMPLE.get(other, escape[0])
        if is_bytes and (small or large or name is not None):
            return escape[0]
        if name is not None:
            try:
                return unicodedata.lookup(name)
            except KeyError:
                return escape[0]
        if is_bytes and number & 0x80:
            written.append(escape[0])
            return chr(0xDC00 + (number & 0xFF))
        if 0xD800 <= number < 0xE000 or number > 0x10FFFF:
            return escape[0]
        return chr(number & 0x7F if is_bytes else number)

    if formatted:
        pieces = re.split(r"(\\N\{[^{}\\]*\}|\\[^{}]|\{\{|\}\})", text)
        pieces[1::2] = [piece[0] if piece in ("{{", "}}") else piece for piece in pieces[1::2]]
        text = "".join(pieces)
    return ESCAPE.sub(meant, text) if "\\" in text else text, written


def joined(parts):
    """The text of some parts, with {} for each None, and whether there is nothing to read in it."""
    written = iter([escape for part in parts if part for escape in part[1]])

    def characters(run):
        data, done = bytes(ord(half) - 0xDC00 for half in run[0]), []
        for character in data.decode("utf-8", "surrogateescape"):
            own = [next(written) for _ in character.encode("utf-8", "surrogateescape")]
            done.append(own[0] if "\udc80" <= character <= "\udcff" else character)
        return "".join(done)

    text = re.sub("[\udc80-\udcff]+", characters, "".join("{}" if part is None else part[0] for part in parts))
    return text, not any(part and part[0].strip() for part in parts)
