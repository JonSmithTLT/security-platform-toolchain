"""What the characters of a string or a comment in C and C++ mean to a person. The reader of C and C++ finds them.

A part of a text is (prefix, characters, raw): what stands before the quote, such as L, what stands between the quotes, and
whether an escape has no meaning in it, as in R"(a)". None is a value, such as a macro between two strings.
"""

import re

ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]+)|([0-7]{1,3})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|(.))", re.DOTALL)
SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "E": "\x1b"}


def comment(text):
    """A comment without its signs, and without the star at the beginning of each line."""
    if text.startswith("//"):
        return text.lstrip("/").removeprefix("!").strip()
    lines = [line.strip() for line in text.removeprefix("/*").removesuffix("*/").split("\n")]
    return "\n".join(line.strip("*").strip() for line in lines).strip()


def meaning(parts):
    """What the parts mean together, with {} for each None, and whether there is nothing to read in them."""
    wide = next((prefix for prefix, _, _ in filter(None, parts) if prefix in ("L", "u", "U")), "")
    ends = [number for number, part in enumerate(parts) if part is None]
    between = zip([0, *(end + 1 for end in ends)], [*ends, len(parts)], strict=True)
    texts = [(_wide if wide else _bytes)(parts[start:end]) for start, end in between]
    return "{}".join(texts), not "".join(texts).strip()


def _escapes(parts):
    """(text, None) for what is text, and (escape, number) for each \\x and \\0 as it is written."""
    for _, text, raw in parts:
        last = 0
        for escape in () if raw else ESCAPE.finditer(text):
            yield text[last:escape.start()], None
            last = escape.end()
            hexa, octal, small, large, other = escape.groups()
            if other:
                yield SIMPLE.get(other, other), None
            elif small or large:  # A character in every kind of string
                number = int(small or large, 16)
                valid = number < 0xD800 or 0xDFFF < number < 0x110000
                yield (chr(number) if valid else escape[0]), None
            else:
                yield escape[0], int(hexa, 16) if hexa else int(octal, 8)
        yield text[last:], None


def _bytes(parts):
    """An escape such as \\xc3 is a byte. Two of them can be one character, and one that is none stays as it is written."""
    data, written = bytearray(), {}
    for text, number in _escapes(parts):
        if number is not None and number <= 0xFF:
            written[len(data)], text = text, None
        data += bytes([number]) if text is None else text.encode("utf-8", "replace")
    text, place, done, last = data.decode("utf-8", "surrogateescape"), 0, [], 0
    for lone in re.finditer("[\udc80-\udcff]", text) if written else ():
        between = text[last:lone.start()]
        place += len(between.encode("utf-8"))
        done += [between, written[place]]
        place, last = place + 1, lone.end()
    return "".join([*done, text[last:]])


def _wide(parts):
    """In L"", u"" and U"" an escape such as \\xe9 is a character, or half of a pair."""
    done, half = [], None
    for text, number in _escapes(parts):
        if number is None or number > 0x10FFFF:
            done.append(text)
            half = None if text else half
        elif half and 0xDC00 <= number < 0xE000:
            done[half[0]:] = [chr(0x10000 + (half[1] - 0xD800 << 10) + number - 0xDC00)]
            half = None
        else:
            half = (len(done), number) if 0xD800 <= number < 0xDC00 else None
            done.append(text if 0xD800 <= number < 0xE000 else chr(number))
    return "".join(done)

