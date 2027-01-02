"""Second readers for the text of a project, each made by somebody else: Clang for C and C++, Python, TypeScript, Python's
HTML parser, and the shell parser of shfmt. None of them shares code with SPT or with tree-sitter.

Each gives whole texts, put together as the rules of the text check say: parts that stand one after another or with + between
them are one, and each value is {}. So `compare` asks for the same text on the same lines, and for nothing else. A file that a
second reader does not understand from its first to its last line is named, and its texts are not compared.
"""

import ast
import codecs
from collections import Counter
from dataclasses import dataclass, replace
import html
import html.parser
import json
from pathlib import Path
import re
import subprocess


LANGUAGES = {
    "c": {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"},
    "python": {".py", ".pyi"},
    "web": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"},
    "html": {".html", ".htm"},
    "shell": {".sh", ".bash"},
}
C_ESCAPE = re.compile(r"\\(?:\r?\n|x([0-9a-fA-F]+)|([0-7]{1,3})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|(.))", re.DOTALL)
SHELL_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|([0-7]{1,3})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|(.))", re.DOTALL)
SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "E": "\x1b"}
TABS_GO = 62  # How shfmt calls <<-
VALUE = None  # A part of a text that only a run knows
# Words of C and C++ that can stand before a string and are no macro
NO_MACRO = {"return", "case", "else", "throw", "co_return", "co_yield", "and", "or", "not", "volatile", "operator", "extern", "__asm__", "asm", "goto", "const"}


@dataclass(frozen=True)
class Found:
    file: str
    line: int
    end_line: int
    text: str
    page: bool = False  # White space counts as a browser shows it
    around: bool = False  # The lines are those of the tag around it


codecs.register_error("windows-1252", lambda wrong: (wrong.object[wrong.start:wrong.start + 1].decode("cp1252", "replace"), wrong.start + 1))


def as_text(data):
    """A byte that is not UTF-8 is read as Windows-1252, as the rules of the text check say."""
    return data.decode("utf-8", "windows-1252")


def joined(parts):
    """The text of some parts, or None if nothing but values and white space is in it. {} that the source has is text."""
    return "".join("{}" if part is VALUE else part for part in parts) if any(part is not VALUE and part.strip() for part in parts) else None


def unescape(text, pattern, wide=False):
    """What the escapes mean. A number is a byte, or a character in a wide string. What makes no character stays as \\xNN."""
    def meant(found):
        hexa, octal, small, large, other = found.groups()
        if hexa or octal:
            number = int(hexa, 16) if hexa else int(octal, 8)
            return (chr(number) if wide or number < 0x80 else chr(0xdc00 + (number & 0xff))) if number < 0x110000 else found[0]
        if small or large:
            return chr(int(small or large, 16))
        return "" if other is None else SIMPLE.get(other, other)
    return pattern.sub(meant, text)


def whole_bytes(text):
    """Bytes that were written one by one and are a character together, such as \\xc3\\xa9."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace") if re.search("[\udc80-\udcff]", text) else text


def read_c(root, files, unread):
    # Clang says a token first without the line ends that a backslash takes away, and then as it stands.
    token = re.compile(rb"^(\w+) '(.*?)'\t((?: \[\w+\])*)(?: \[UnClean='(.*?)'\])?\tLoc=<[^>\n]*?:(\d+):(\d+)>$", re.DOTALL | re.MULTILINE)
    for file in files:
        language = "c" if file.endswith(".c") else "c++"
        done = subprocess.run(["clang", "-x", language, *(["-std=c++20"] if language == "c++" else []), "-fsyntax-only", "-w",
                               "-Xclang", "-dump-raw-tokens", root / file], capture_output=True, timeout=120)
        tokens = []
        for kind, said, flags, unclean, line, _ in token.findall(done.stderr):
            if kind == b"comment" or kind == b"unknown" and not said.strip():
                continue
            last = int(line) + (unclean or said).count(b"\n")
            tokens.append((kind.decode(), said.decode("utf-8", "replace"), b"StartOfLine" in flags, int(line), last))
        if any(kind == "unknown" and '"' in said for kind, said, *_ in tokens):
            unread.append(file)
        else:
            yield from c_texts(file, tokens)


def c_texts(file, tokens):
    parts, first, last, name, at = [], 0, 0, "", 0

    def told():
        text = joined([part if part is VALUE else whole_bytes(part) for part in parts])
        return [Found(file, first, last, text)] if text else []

    while at < len(tokens):
        kind, said, starts, line, end = tokens[at]
        at += 1
        if kind == "hash" and starts:
            yield from told()
            parts, name = [], tokens[at][1] if at < len(tokens) and not tokens[at][2] else ""
            at += bool(name)
            if name in ("include", "include_next", "import", "error", "warning"):
                while at < len(tokens) and not tokens[at][2]:
                    at += 1
            elif name == "define":  # The name, and what stands in brackets right after it
                at += 1
                if at < len(tokens) and tokens[at][0] == "l_paren" and tokens[at - 1][3] == tokens[at][3]:
                    close = next((i for i in range(at, len(tokens)) if tokens[i][0] == "r_paren" or tokens[i][2]), at)
                    if all(kind in ("l_paren", "r_paren", "comma", "raw_identifier", "ellipsis") for kind, *_ in tokens[at:close + 1]) and close + 1 < len(tokens) and not tokens[close + 1][2]:
                        at = close + 1
            continue
        if starts and name:  # The line of a directive ends
            yield from told()
            parts, name = [], ""
        value = kind == "raw_identifier" and said not in NO_MACRO or kind == "hash"
        if kind.endswith("string_literal"):
            before = [said for _, said, *_ in tokens[max(0, at - 3):at - 1]]
            if before[-1:] in (["extern"], ["operator"]) or before in (["__has_include", "("], ["__has_include_next", "("]):  # No text, or the name of a file
                continue
            prefix, raw, rest = re.match(r'(u8|[LuU])?(R?)"(.*)', said, re.DOTALL).groups()
            if raw:
                mark = rest.split("(", 1)[0]
                text = rest[len(mark) + 1:rest.rindex(")" + mark + '"')]
            else:
                text = unescape(rest[:rest.rindex('"')], C_ESCAPE, prefix in ("L", "u", "U"))
            if not parts:
                first = line
            parts.append(text)
            last = end
        elif value:
            if kind == "hash" and at < len(tokens):  # #name in a macro
                at += 1
            if not parts:
                first = line
            elif all(part is VALUE for part in parts):  # Of two words before a string, only the second is beside it
                parts, first = [], line
            parts.append(VALUE)
            last = end
            # A macro with brackets between two strings. A string in the brackets is a text of its own
            if at < len(tokens) and tokens[at][0] == "l_paren" and any(part is not VALUE for part in parts):
                depth, close = 0, at
                while close < len(tokens):
                    depth += (tokens[close][0] == "l_paren") - (tokens[close][0] == "r_paren")
                    close += 1
                    if not depth:
                        break
                yield from c_texts(file, [(kind, said, False, line, end) for kind, said, _, line, end in tokens[at + 1:close - 1]])
                last, at = tokens[close - 1][4], close
        else:
            yield from told()
            parts = []
    yield from told()


def read_python(root, files, unread):
    for file in files:
        try:
            # From the text, so that a line such as "coding: latin-1" is not followed a second time
            yield from python_texts(file, ast.parse((root / file).read_text(encoding="utf-8").removeprefix("\ufeff")))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            unread.append(file)


def python_texts(file, tree):
    waiting = [tree]
    while waiting:
        node = waiting.pop()
        if not isinstance(node, (ast.Constant, ast.JoinedStr)) and not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)):
            waiting += ast.iter_child_nodes(node)
            continue
        parts, chain = [], [node]
        while chain:
            part = chain.pop()
            if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
                chain += [part.right, part.left]
            elif isinstance(part, ast.Constant) and isinstance(part.value, (str, bytes)):
                parts.append(part.value if isinstance(part.value, str) else part.value.decode("utf-8", "backslashreplace"))
            elif isinstance(part, ast.JoinedStr):
                for piece in part.values:
                    if isinstance(piece, ast.FormattedValue):
                        parts.append(VALUE)
                        waiting.append(piece.value)
                        waiting += [inner.value for inner in ast.walk(piece.format_spec) if isinstance(inner, ast.FormattedValue)] if piece.format_spec else []
                    else:
                        parts.append(piece.value)
            else:
                parts.append(VALUE)
                if not isinstance(part, ast.Constant):
                    waiting.append(part)
        if text := joined(parts):
            yield Found(file, node.lineno, node.end_lineno, text)


def read_web(root, files, typescript, unread):
    script = Path(__file__).with_suffix(".cjs")
    done = subprocess.run(["node", "--stack-size=4000", script, typescript, root], input=json.dumps(files), text=True,
                          capture_output=True, check=True, timeout=600)
    for row in done.stdout.split("\n"):
        if row:
            file, line, end, parts, page = json.loads(row)
            if parts is None:
                unread.append(file)
            elif text := joined([html.unescape(part) if page and part is not VALUE else part for part in parts]):
                yield Found(file, line, end, text, page is True)


class Page(html.parser.HTMLParser):
    KEPT = ("pre", "textarea")
    SCRIPTS = ("", "module", "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript")

    def __init__(self, file):
        super().__init__()
        self.file, self.tag, self.kept, self.found, self.scripts, self.parts, self.fresh = file, "", 0, [], [], [], False

    def flush(self):
        text = "".join(text for _, text in self.parts)
        if text.strip():
            lines = [line + part[:at].count("\n") for line, part in self.parts for at in (len(part) - len(part.lstrip()), len(part.rstrip())) if part.strip()]
            self.found.append(Found(self.file, lines[0], lines[-1], text, not self.kept))
        self.parts = []

    def handle_starttag(self, tag, attrs):
        self.flush()
        self.tag, self.fresh = tag, tag in self.KEPT
        self.kept += tag in self.KEPT
        if tag == "script" and (dict(attrs).get("type") or "").strip().lower() not in self.SCRIPTS:
            self.tag = "style"
        line = self.getpos()[0]
        end = line + self.get_starttag_text().count("\n")
        self.found += [Found(self.file, line, end, value, False, True) for _, value in attrs if value and value.strip()]

    def handle_endtag(self, tag):
        self.flush()
        self.tag, self.fresh = "", False
        self.kept -= bool(self.kept and tag in self.KEPT)

    def handle_data(self, data):
        line = self.getpos()[0]
        if self.tag == "script":
            self.scripts.append("\n" * (line - 1) + data)
        elif self.tag != "style":
            if self.fresh and data.startswith("\n"):  # A browser drops the line break right after the tag
                line, data = line + 1, data[1:]
            self.parts.append((line, data))
        self.fresh = False


def read_html(root, files, typescript, unread):
    for file in files:
        page = Page(file)
        page.feed((root / file).read_text(encoding="utf-8"))
        if re.match(r"<[a-zA-Z/!?]", page.rawdata):  # A tag without an end
            unread.append(file)
            continue
        page.close()
        page.flush()
        yield from page.found
        for number, script in enumerate(page.scripts):  # At the lines that it has in the page
            name, wrong = f"{file}.{number}.js", []
            (root / name).write_text(script, encoding="utf-8")
            yield from (replace(one, file=file) for one in read_web(root, [name], typescript, wrong))
            unread += [file] * bool(wrong)


def is_quoted(part):
    return part.get("Type") in ("SglQuoted", "DblQuoted")


def shell_parts(parts, around, inner):
    """What the shell makes of the parts of a word. `around` is the quote around them, or << for the text of a document."""
    for part in parts:
        value = part.get("Value", "")
        if part["Type"] == "Lit":
            pattern = {'"': r'\\([$`"\\])', "<<": r"\\([$`\\])", "": r"\\(.)"}.get(around)
            yield re.sub(pattern, r"\1", value.replace("\\\n", "")) if pattern else value
        elif part["Type"] == "SglQuoted":
            yield whole_bytes(unescape(value, SHELL_ESCAPE)) if part.get("Dollar") else value
        elif part["Type"] == "DblQuoted":
            yield from shell_parts(part.get("Parts") or [], '"', inner)
        else:
            inner.append(part)
            yield VALUE


def shell_texts(file, tree):
    waiting = [tree]
    while waiting:
        node = waiting.pop()
        if isinstance(node, list):
            waiting += node
            continue
        if not isinstance(node, dict):
            continue
        parts = node.get("Parts")
        if parts and node.get("Type", "Word") == "Word":
            inner = []
            made = list(shell_parts(parts, "", inner))
            text = joined(made) if any(is_quoted(part) for part in parts) else None
            if text:
                yield Found(file, node["Pos"]["Line"], node["End"]["Line"], text)
            waiting += inner
            continue
        if node.get("Hdoc"):
            inner, parts = [], node["Hdoc"].get("Parts") or []
            plain = any(part["Type"] != "Lit" or "\\" in part["Value"] for part in node["Word"]["Parts"])
            made = list(shell_parts(parts, "'" if plain else "<<", inner))
            if node["Op"] == TABS_GO:
                made = [part if part is VALUE else re.sub(r"(?m)^\t+" if number == 0 or made[number - 1] is not VALUE else r"(?<=\n)\t+", "", part) for number, part in enumerate(made)]
            if text := joined(made):
                yield Found(file, node["Hdoc"]["Pos"]["Line"], node["Hdoc"]["End"]["Line"] - 1, text)
            waiting += inner
        waiting += [value for key, value in node.items() if key != "Hdoc" and not (key == "Word" and "Hdoc" in node)]


def read_shell(root, files, shfmt, unread):
    for file in files:
        done = subprocess.run([shfmt, "--to-json", "--language-dialect", "bash"], input=(root / file).read_bytes(),
                              capture_output=True, timeout=60)
        if done.returncode:
            unread.append(file)
        else:
            yield from shell_texts(file, json.loads(done.stdout))


def convert(root, files, work):
    """The files as UTF-8 and with plain line ends, for readers that want that. Lines stay where they are."""
    for file in files:
        target = work / file
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(as_text((root / file).read_bytes()).replace("\r\n", "\n").encode("utf-8"))


def language_of(root, file):
    ending = Path(file).suffix.lower()
    if not ending and re.match(rb"#!.*\b(ba|da|k|)sh\b", (root / file).read_bytes()[:100]):
        return "shell"
    return next((name for name, endings in LANGUAGES.items() if ending in endings), None)


def read(root, files, work, *, typescript, shfmt):
    """(texts, files that a second reader does not understand). `work` is an empty folder, `typescript` the folder of that npm
    package, and `shfmt` the program."""
    by_language, unread = {name: [] for name in LANGUAGES}, []
    for file in files:
        if language := language_of(root, file):
            by_language[language].append(file)
    convert(root, [file for some in by_language.values() for file in some], work)
    found = [*read_c(work, by_language["c"], unread), *read_python(work, by_language["python"], unread),
             *(read_web(work, by_language["web"], typescript, unread) if by_language["web"] else []),
             *read_html(work, by_language["html"], typescript, unread), *read_shell(work, by_language["shell"], shfmt, unread)]
    return [one for one in found if one.file not in unread], sorted(set(unread))


def steady(text, page):
    """One way to write what is no character, and for a page one blank for all white space and none beside a value."""
    text = re.sub(r"\\(?:x([0-9a-fA-F]+)|([0-7]{1,3})|u\{?([dD][89a-fA-F][0-9a-fA-F]{2})\}?)",
                  lambda found: f"\\u{found[3].lower()}" if found[3] else f"\\x{int(found[1] or found[2], 16 if found[1] else 8):x}",
                  text.encode("utf-8", "backslashreplace").decode("utf-8"))
    return re.sub(r" ?\{\} ?", "{}", re.sub(r"[ \t\n\r\f]+", " ", text)).strip() if page else text


def compare(found, items):
    """(what is in no text of `items`, the items that no second reader knows). Each item has file, line, end_line and text."""
    wanted, tags = Counter(), {}
    for one in found:
        if one.around:
            tags.setdefault((one.file, steady(one.text, False)), []).append(one)
        else:
            wanted[one] += 1
    places = {}
    for one in wanted:
        places.setdefault((one.file, one.line, one.end_line, steady(one.text, one.page)), []).append(one)
    unknown = []
    for item in items:
        for page in (False, True):
            there = places.get((item["file"], item["line"], item["end_line"], steady(item["text"], page)), ())
            if one := next((one for one in there if one.page is page and wanted[one]), None):
                wanted[one] -= 1
                break
        else:
            there = tags.get((item["file"], steady(item["text"], False)), [])
            if one := next((one for one in there if one.line <= item["line"] and item["end_line"] <= one.end_line), None):
                there.remove(one)
            else:
                unknown.append(item)
    return [*wanted.elements(), *(one for some in tags.values() for one in some)], unknown
