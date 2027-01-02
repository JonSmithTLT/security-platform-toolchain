"""Prints what Python made of each string. A value prints as {} in every format."""

import os


class Value(str):
    def __repr__(self):
        return self

    def __format__(self, _):
        return "{}"


value = Value("{}")


def say(text):
    for part in [*text, *text.values()] if isinstance(text, dict) else [text]:
        data = part if isinstance(part, bytes) else part.encode("utf-8", "backslashreplace")
        os.write(1, data + b"\x1e")
