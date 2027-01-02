"""The right answer for each planted file, written by hand, in the order in which the texts begin.

Each row has the first line, the last line and the text. Then follow what uses it, if that is not `say`, and its kind, if that is
not `string`. ANY is where the form in commands/text_form.py leaves open what uses a text.
"""

ANY = object()
PAGE, ATTRIBUTE, DOCSTRING = "page text", "attribute", "docstring"

TEXTS = {
    "forms.c": [
        (5, 5, "from a macro", None),
        (6, 6, "in a macro, joined"),
        (9, 9, "on the third line of a macro"),
        (13, 13, "this needs a larger int", ANY),
        (16, 16, "red", None),
        (17, 17, "dark green", None),
        (23, 23, "plain"),
        (24, 24, 'a "quoted" word, a\ttab and a back\\slash'),
        (25, 25, "first line\nsecond line\n"),
        (26, 26, "joined on one line"),
        (27, 29, "joined over three lines"),
        (30, 31, "goes on after a backslash"),
        (32, 32, "weight %{} grams"),
        (33, 33, "café, café, café, café"),
        (34, 34, "one byte \\xff alone"),
        (35, 35, "no /* comment */ and no // comment"),
        (38, 38, "wide", "say_wide"),
        (39, 39, "with a prefix"),
        (40, 40, "sixteen bits", "say_16"),
        (41, 41, "thirty-two bits", "say_32"),
        (42, 42, "with a\0zero", "say_all"),
        (43, 43, "ABC"),
        (44, 44, "{} stands first"),
        (45, 45, "last stands {}"),
        (46, 46, "{}"),
        (47, 47, "begins "),  # A line with # ends a text: only one of the next two is ever in it
        (49, 49, "in the depot"),
        (51, 51, "elsewhere"),
        (53, 53, " and ends"),
        (54, 54, "for the compiler", ANY),
        (56, 56, "one side"),
        (58, 58, "the other side"),
        (61, 61, "never built"),
    ],
    "forms.cpp": [
        (9, 9, "raw \\n in a macro", None),
        (15, 15, "of a member", None),
        (16, 16, "a box holds something", ANY),
        (23, 23, "after a digit separator"),
        (24, 24, 'C:\\depot\\new "box"'),
        (25, 25, 'has )" inside'),
        (26, 29, 'first line\n  second line, "quoted"\n\nfourth line'),
        (30, 30, "plain and raw\\t\tjoined"),
        (31, 31, "with a suffix", ANY),
        (32, 32, "left ", "std::string"),  # A call joins them, not the language
        (32, 32, "right", None),
        (34, 34, "wide\\raw", "say_wide"),
        (35, 35, "of a default", None),
    ],
    "forms.py": [
        (2, 5, "Every form of a string in Python.\n\n    This line keeps its indentation.\n", None, DOCSTRING),
        (12, 12, "The docstring of a class.", None, DOCSTRING),
        (14, 14, "grams", ANY),
        (15, 16, "The docstring of a function,\n        over two lines.", None, DOCSTRING),
        (22, 22, "A raw docstring: \\n stays.", None, DOCSTRING),
        (27, 27, "plain"),
        (28, 28, 'a "quoted" word, a\ttab and a back\\slash'),
        (29, 33, 'first line\nsecond line, "quoted"\n\nfourth line\n'),
        (34, 35, "goes on after a backslash"),
        (36, 36, "joined on one line"),
        (37, 39, "joined over three lines"),
        (40, 40, "plus on one line"),
        (41, 42, "Cannot open {} for reading"),
        (43, 43, "raw \\n and\tnot raw"),
        (44, 44, "Hello {}, {not a value}"),
        (45, 45, "{} and {}"),
        (46, 46, "value={}"),
        (47, 47, "from {}."),
        (47, 47, "the depot"),
        (48, 50, "over\n{}\nthree lines"),
        (51, 51, "joined with {}"),
        (52, 52, "%s and {} and {name}"),
        (53, 53, "bytes, café"),
        (54, 54, "one byte \\xff alone"),
        (55, 55, "café, café, é, café"),
        (56, 56, "half a character \\ud800"),
        (57, 57, "two halves \\ud83d\\ude00"),  # Python does not join them, and JavaScript does
        (58, 58, "with a\0zero"),
        (59, 59, "{}"),
        (63, 63, "a key", ANY),
        (63, 63, "a value", ANY),
        (64, 64, "with a prefix"),
    ],
    "forms.js": [
        (7, 7, "plain"),
        (8, 8, 'a "quoted" word, a\ttab and a back\\slash'),
        (9, 9, "first line\nsecond line\n"),
        (10, 11, "goes on after a backslash"),
        (12, 13, 'over\n  two lines, "quoted"'),
        (14, 14, "Hello {}, ${not a value}, `tick`"),
        (15, 15, "from {}."),
        (15, 15, "the depot of {}"),
        (16, 16, "raw \\n {}", ANY),
        (17, 17, "plus on one line"),
        (18, 19, "Cannot open {} for reading"),
        (20, 20, "{}{} parcels"),
        (21, 21, "café, café, café, café"),
        (22, 22, "half a character \\ud800"),
        (23, 23, "one character 😀"),
        (24, 24, "with a\0zero"),
        (25, 25, "{}"),
        (26, 26, "in brackets {}."),
        (30, 30, "a key", ANY),
        (30, 30, "a value", ANY),
        (31, 31, "-", ANY),
        (32, 32, "node:os", "import"),
        (32, 32, "a unix"),
        (32, 32, "no unix"),
    ],
    "forms.ts": [
        (5, 5, "on the way", None),
        (5, 5, "delivered", None),
        (6, 6, "to {}", None),
        (7, 7, "the state", None),
        (9, 9, "the state", None),
        (9, 9, "delivered", ANY),
        (10, 10, "typed", ANY),
        (11, 11, "the state", ANY),
        (13, 13, "asserted"),
        (14, 14, "default type", None),
        (14, 14, "Parcel {}", None),
        (15, 15, "delivered", ANY),
        (15, 15, "delivered", ANY),
        (15, 15, "delivered", ANY),
        (16, 16, "a declared type", None),
    ],
    "Page.tsx": [
        (9, 9, "alert", "role", ATTRIBUTE),
        (10, 10, "Parcel Portal is down", "h1", PAGE),
        (12, 13, "This text goes on over two lines.", "p", PAGE),
        (15, 15, "Hello {}!", "p", PAGE),
        (16, 16, "Open the depot", "p", PAGE),
        (18, 18, "Click", "p", PAGE),
        (18, 18, "here", "b", PAGE),
        (18, 18, "now", "p", PAGE),
        (19, 19, "Salt & pepper, café <b>", "p", PAGE),
        (20, 20, "A parcel & a van", "alt", ATTRIBUTE),
        (20, 20, "In braces", "title"),
        (20, 20, "Parcel {}", "aria-label"),
        (21, 21, "late", ANY),
        (21, 21, "on time", ANY),
        (23, 23, "Row {}", "li", PAGE),
        (24, 24, 'In a fragment, it\'s "quoted" // no comment', ANY, PAGE),
        (25, 25, 'Write "here"', "placeholder", ATTRIBUTE),
        (30, 30, "outside the page"),
    ],
    "page.html": [
        (2, 2, "en", "lang", ATTRIBUTE),
        (4, 4, "utf-8", "charset", ATTRIBUTE),
        (5, 5, "Parcel Portal", "title", PAGE),
        (9, 9, "from a script", None),
        (10, 10, "Hello {}"),
        (12, 12, "application/json", "type", ATTRIBUTE),
        (13, 13, "text/template", "type", ATTRIBUTE),
        (17, 17, "Parcels & café", "h1", PAGE),
        (19, 20, "This text goes on over two lines.", "p", PAGE),
        (22, 22, "Click", "p", PAGE),
        (22, 22, "here", "b", PAGE),
        (22, 22, "now", "p", PAGE),
        (22, 22, "and wait", ANY, PAGE),
        (23, 23, "1 < 2", ANY, PAGE),
        (24, 24, "van.png", "src", ATTRIBUTE),
        (24, 24, "A parcel & a van", "alt", ATTRIBUTE),
        (25, 26, "first line\n  second line", "pre", PAGE),
        (27, 27, 'Write "here"', "placeholder", ATTRIBUTE),
        (27, 28, "kept\n  lines", "textarea", PAGE),
        (30, 30, "after a line break", "pre", PAGE),  # A browser drops the first one
        (31, 31, "a comment ends no text", "p", PAGE),
        (32, 32, "unquoted", "value", ATTRIBUTE),
    ],
    "forms.sh": [
        (4, 4, "{}/say.sh", "source"),
        (5, 5, "an assignment", None),
        (7, 7, "plain"),
        (8, 8, "single, $no value"),
        (9, 9, 'a "quoted" word, a back\\slash, \\n stays'),
        (10, 10, "first line\nsecond line, a\ttab, it's"),
        (11, 11, "translated"),
        (12, 13, "over\ntwo lines"),
        (14, 14, "Hello {}, {} and {}"),
        (14, 14, "%s", "printf"),
        (15, 15, "from {}."),
        (15, 15, "the depot", "say_to_file"),
        (16, 16, "abc"),
        (17, 17, "{}/file"),
        (18, 18, "--depot=north side"),
        (19, 19, "a default", ANY),
        (20, 20, " assignment", ANY),
        (21, 21, "x1", ANY),
        (21, 21, "^x[0-9]$", ANY),
        (21, 21, "matched"),
        (25, 26, "goes on after a backslash"),
        (28, 30, 'usage: {} [--depot NAME]\n  "quotes" stay, $this too\n\n', "say_input"),
        (33, 33, "no $value here\n", "say_input"),
        (36, 36, "tabs go\n", "say_input"),
        (38, 38, "an assignment", ANY),
        (38, 38, "in a case"),
        (39, 39, "first item", None),
        (39, 39, "second item", None),
        (41, 41, "a here string", "cat"),
        (42, 42, "from {}."),
        (42, 42, "backticks", "say_to_file"),
        (43, 43, "number {}", ":"),
        (44, 44, "in a function", ANY),
    ],
    "by-first-line": [
        (3, 3, "%s\\x1e", "printf"),
        (4, 4, "known by its first line"),
    ],
}

# What is in no list of texts and only counted. A number that the form leaves open is not here.
COUNTED = {
    "forms.c": {"comment": 3, "import": 2, "syntax": 0, "empty": 2},
    "forms.cpp": {"comment": 1, "import": 2, "syntax": 1},
    "forms.py": {"comment": 2, "syntax": 0, "empty": 3},
    "forms.js": {"import": 3, "syntax": 1, "empty": 4},
    "forms.ts": {"comment": 1, "import": 2, "syntax": 0, "empty": 0},
    "Page.tsx": {"comment": 2, "import": 1, "syntax": 0},
}

# What no run of the file prints: what only a compiler or nobody reads, the side of an `if` that is not taken, and "{}",
# which looks like a value there. Everything else in TEXTS is proved.
NOT_PRINTED = {
    "forms.c": {"this needs a larger int", "{}", "begins ", "in the depot", "elsewhere", " and ends", "for the compiler", "never built"},
    "forms.cpp": {"a box holds something", "left ", "right"},
    "forms.py": {"{}"},
    "forms.js": {"{}", "node:os", "no unix"},
    "forms.ts": {"on the way", "to {}", "the state", "default type", "a declared type"},
    "Page.tsx": {"on time"},
    "page.html": {"from a script", "Hello {}"},
    "forms.sh": {"{}/say.sh", "%s", " assignment", "x1", "^x[0-9]$", "first item", "number {}"},
    "by-first-line": {"%s\\x1e"},
}
# What a run prints for the parts on both sides of an #ifdef
PRINTED_JOINED = {"forms.c": {"begins elsewhere and ends"}}


def rows(name):
    """(first line, last line, language, kind, what uses it, text) for each text of a planted file."""
    for line, end, text, *more in TEXTS[name]:
        used_in, kind = [*more, *("say", "string")[len(more):]]
        yield line, end, language(name, line), kind, used_in, text


def language(name, line):
    """The language that the text on this line stands in."""
    if name == "page.html" and line in (9, 10):
        return "javascript"
    return {"c": "c", "cpp": "cpp", "py": "python", "js": "javascript", "ts": "typescript", "tsx": "tsx", "html": "html"}.get(name.rpartition(".")[2], "shell")


def same(found, wanted):
    """Whether two rows are the same where the form says what is right."""
    return all(right is ANY or value == right for value, right in zip(found, wanted, strict=True))
