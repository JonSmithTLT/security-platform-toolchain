"""What a reader of one language hands to the text check: every text in one source file.

A reader is a module with `read(source: bytes, name: str)`, which gives a Reading. `name` is the name of the file, for a reader of
several languages. `source` is UTF-8 with \\n at the end of each line: whoever calls it has turned \\r\\n into \\n, and has read a byte that
is no UTF-8 as Windows-1252. A reader opens no file, and raises for no source.

    line, end_line   the first and last line in the source, with the quotes, from 1. For joined parts from the first to the last
    language         one of LANGUAGES, where the text itself stands. A script in a page is javascript
    kind             one of KINDS
    used_in          the innermost that uses the text, or None: the function or exception that it is given to, as said
                     below; the name of its argument, if it has one; the attribute; the element of a page
    text             what a person would read

The text is what the language makes of it. An escape is what it means, and {{ in an f-string is {. An escape that is no
character, such as \\xff alone or half a pair as \\ud800, stays as it is written. Parts that stand one after another are one text,
such as "a" "b" in C and the pieces of one word in a shell. So are parts with + between them in Python, JavaScript
and TypeScript, if at least one is a string.
Each value inside is {}, such as ${name}, a macro beside a part, or a name after +. Two values are {}{}. A string inside a value
is a text of its own too. The %d of printf stays. In C and C++ a line that begins with # ends a text, so parts on two sides of
an #else are not one.

For used_in a call counts only for what stands in its brackets. A key, an index, an assignment, a comparison and a default have
no name, so the next one around them counts: `log({"a": "b"})` and `log(table["a"])` give log, `x = "a"` gives None. The body of
a function in a call is not given to the call. The name of a call is made of names only: `load().then().catch`, `handlers[]`, and
`make` for `make<Parcel>("a")`. In a shell it is the command.

A reader leaves nothing out and judges nothing. Empty strings, comments and names of files come too, each with its kind, and the
text check counts what it doesn't write. Strings in a #define and on both sides of an #if come, and the text between <<EOF and
EOF. Texts are in the order in which they begin.
"""

from typing import NamedTuple

LANGUAGES = ("c", "cpp", "python", "javascript", "typescript", "tsx", "html", "shell")
WRITTEN = ("string", "docstring", "page text", "attribute", "comment")  # comment only if spt.toml asks for it
# import: the name of a file or module, as in #include, import and `export from`. syntax: only the language reads it, as in
# extern "C" and "use strict". empty: nothing to read in it, only white space or values. A string that is written as "{}" is text.
COUNTED = ("import", "syntax", "empty")
KINDS = WRITTEN + COUNTED


class Text(NamedTuple):
    line: int
    end_line: int
    language: str
    kind: str
    used_in: str | None
    text: str


class Reading(NamedTuple):
    texts: list[Text]
    clean: bool  # False if the parser did not understand every line. The texts are there all the same.
