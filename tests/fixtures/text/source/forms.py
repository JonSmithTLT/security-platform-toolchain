#!/usr/bin/env python3
"""Every form of a string in Python.

    This line keeps its indentation.
"""
from say import say, value

say(__doc__)


class Parcel:
    "The docstring of a class."

    def weigh(self, unit="grams"):
        '''The docstring of a function,
        over two lines.'''
        say(self.weigh.__doc__)
        return unit


async def send():
    r"""A raw docstring: \n stays."""

say(Parcel.__doc__)
say(Parcel().weigh())
say(send.__doc__)
say("plain")
say('a "quoted" word, a\ttab and a back\\slash')
say("""first line
second line, "quoted"

fourth line
""")
say("goes on \
after a backslash")
say("joined " 'on one line')
say("joined "
    "over "  # a "comment" between
    "three lines")
say("plus " + "on one line")
say("Cannot open " + value + " for "
    + "reading")
say(r"raw \n " "and\tnot raw")
say(f"Hello {value}, {{not a value}}")
say(f"{value!r:>10} and {value:{value}}")
say(f"{value=}")
say(f"from {say("the depot") or value}.")
say(f"""over
{value}
three lines""")
say("joined " f"with {value}")
say("%s and {} and {name}")
say(b"bytes, caf\xc3\xa9")
say(b"one byte \xff alone")
say("caf\u00e9, caf\xe9, \N{LATIN SMALL LETTER E WITH ACUTE}, café")
say("half a character \ud800")
say("two halves \ud83d\ude00")
say("with a\0zero")
say("{}")
say("")
say("  \n")
say(f"{value}")
say({"a key": "a value"})
say(u"with a prefix")
