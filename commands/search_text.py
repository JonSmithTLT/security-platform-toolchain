"""Cut source files and text documents into the records of the search index.

Nothing is built and no header is needed. C and C++ files give one record for
each function, type, macro and global variable, and the lines between them.
Other files are cut at their headings or into pieces of some lines.
"""

import bisect
import codecs
import re
from html.parser import HTMLParser
from pathlib import PurePosixPath


FORMAT = "spt.search-text/1"
SOURCE = ("source_function", "source_type", "source_variable", "source_macro", "source_text")
DOCUMENT = "document"
C = {".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".inc", ".ipp", ".tcc"}
DOCUMENTS = {".md", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm", ".xhtml"}
CODE = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".go", ".rs", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".pl",
        ".pm", ".rb", ".lua", ".cs", ".kt", ".swift", ".s", ".asm", ".cmake", ".mk", ".am", ".ac", ".m4", ".tcl", ".y", ".l",
        ".css", ".scss", ".vue", ".sql", ".proto", ".idl", ".asn", ".asn1", ".ld", ".lds"}
DATA = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".csv", ".tsv", ".properties"}
NAMES = {"makefile": "code", "gnumakefile": "code", "dockerfile": "code", "cmakelists.txt": "code", "readme": "document",
         "changelog": "document", "changes": "document", "news": "document", "install": "document", "todo": "document",
         "hacking": "document", "contributing": "document"}
PIECE = 60
SECTION = 120
MAX_STRINGS = 2_000
KEYWORDS = set("if for while switch return sizeof do else case goto break continue typeof __typeof__ alignof _Alignof "
               "defined catch throw new delete static_assert _Static_assert decltype noexcept alignas _Alignas operator "
               "__attribute__ __declspec __asm__ asm __asm _Pragma _Generic and or not".split())
# Comments and literals. A comment without an end reaches to the end of the file.
TOKEN = re.compile(r'''//(?:[^\\\n]|\\\n|\\.)*|/\*.*?(?:\*/|\Z)|(?:\b(?:u8|[uUL])?R"([^()\\\s]{0,16})\(.*?\)\1")'''
                   r'''|(?:\b(?:u8|[uUL]))?"(?:\\.|\\\n|[^"\\\n])*"|(?<![0-9a-fA-F])'(?:\\.|[^'\\\n])*\'''', re.DOTALL)
DIRECTIVE = re.compile(r"^[ \t]*#(?:[^\\\n]|\\\n|\\.)*", re.MULTILINE)
DEFINE = re.compile(r"[ \t]*#[ \t]*define[ \t]+(\w+)")
NUMBER = re.compile(r"(?<![\w.])(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*(?![\w.])")
# In old C the types of the parameters stand between the parameters and the body: int f(a) int a; { }
OLD_STYLE = re.compile(r"\s*[A-Za-z_][\w\s*]*\([\w\s,]*\)\s*[A-Za-z_][^()]*")
CALLED = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def kind_of(path):
    """What a file is, by its name: c, code, data, document, or None for a file that is not text we know."""
    path = PurePosixPath(path)
    name, suffix = path.name.lower(), path.suffix.lower()
    if name in NAMES:
        return NAMES[name]
    for kind, suffixes in (("c", C), ("document", DOCUMENTS), ("code", CODE), ("data", DATA)):
        if suffix in suffixes:
            return kind
    return None


def decode(raw):
    """The text of a file, or None if it is binary. Old files are often Latin-1, where every byte is a letter."""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = raw.decode("utf-16", "replace")
    elif b"\0" in raw:
        return None
    else:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def records(path, raw, documents=False):
    """Yield the records of one file. The same bytes always give the same records.

    In a folder of documents, data files such as JSON are documents too.
    """
    text, kind = decode(raw), kind_of(path)
    if text is None or kind is None or not text.strip():
        return
    seen = {}
    if kind == "c":
        found = _c(text)
    elif kind == "document":
        found = _document(text, PurePosixPath(path).suffix.lower())
    else:
        found = _pieces(text.split("\n"), 1, DOCUMENT if documents and kind == "data" else "source_text", "")
    for record in found:
        name = record["name"] or PurePosixPath(path).name
        # Two versions of a function can stand in one file, under #if.
        key = f"{path}#{record['kind']}:{name}"
        seen[key] = seen.get(key, 0) + 1
        yield {"format": FORMAT, "status": "complete", **record, "name": name, "path": path,
               "id": key if seen[key] == 1 else f"{key}~{seen[key]}"}


def _pieces(lines, first, kind, name, size=PIECE):
    """Cut lines into pieces, at an empty line where there is one near the end. `first` is the number of the first line."""
    start = 0
    while start < len(lines):
        end = min(start + size, len(lines))
        if end < len(lines):
            end = next((at for at in range(end, start + size // 2, -1) if not lines[at - 1].strip()), end)
        piece = lines[start:end]
        while piece and not piece[-1].strip():
            piece.pop()
        skip = next((at for at, line in enumerate(piece) if line.strip()), None)
        if skip is not None:
            yield {"kind": kind, "name": name, "first": first + start + skip, "line": first + start + skip,
                   "last": first + start + len(piece) - 1, "text": piece[skip:]}
        start = end


# --- C and C++ ---

def _blank(match):
    return re.sub(r"[^\n]", " ", match[0])


def _unescape(text):
    simple = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\n": ""}

    def one(match):
        value = match[1]
        if value[0] == "x":
            return chr(int(value[1:], 16) & 0xff)
        if value[0] in "01234567":
            return chr(int(value, 8) & 0xff)
        return simple.get(value, value)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", one, text, flags=re.DOTALL)


def _literals(text):
    """The string literals with their places. Neighbours are one string, as the compiler joins them."""
    found, end = [], None
    for match in TOKEN.finditer(text):
        token = match[0]
        if token[0] in "/'" or token.endswith("'"):
            continue
        if match[1] is not None:
            value = token[token.index("(") + 1:-2 - len(match[1])]
        else:
            value = _unescape(token[token.index('"') + 1:-1])
        if found and not text[end:match.start()].strip():
            found[-1][1] += value
        else:
            found.append([match.start(), value])
        end = match.end()
    return [(start, value) for start, value in found]


def _function_name(header):
    """The name in front of the parameters, or None. Attributes and macros in capitals can stand before it."""
    depth, names = 0, []
    for match in re.finditer(r"([A-Za-z_~][\w~]*(?:\s*::\s*[A-Za-z_~][\w~]*)*|operator\s*[^\s\w(]{1,3}|operator\s*\(\s*\))?\s*\(|\)", header):
        if match[0] == ")":
            depth -= 1
            continue
        if depth == 0 and match[1] and match[1] not in KEYWORDS:
            names.append(re.sub(r"\s+", "", match[1]))
        depth += 1
    return next((name for name in names if not name.isupper()), names[0] if names else None)


def _declared(header):
    """What a statement or block between functions declares, as (kind, name), or None."""
    words = header.split()
    if not words or words[0] in ("using", "template", "return", "friend"):
        return None
    left = re.split(r"(?<![=!<>])=(?!=)", header, maxsplit=1)
    if words[0] not in ("typedef", "extern") and (len(left) == 2 or "(" not in header) and len(words) > 1:
        match = re.search(r"([A-Za-z_][\w:]*)\s*(?:\[[^\]]*\]\s*)*$", left[0].split(",")[0].rstrip())
        if match and not re.fullmatch(r"(?:struct|union|enum|class)\s+\w+", left[0].strip()):
            return "source_variable", match[1]
    return None


def _c(text):
    code = TOKEN.sub(_blank, text)
    macros = [(match.start(), match.end(), name[1]) for match in DIRECTIVE.finditer(code)
              if (name := DEFINE.match(match[0])) and not re.search(r"_H_*$|_INCLUDED$", name[1])]
    plain = DIRECTIVE.sub(_blank, code)
    literals = _literals(text)
    places = [start for start, _ in literals]
    starts = [0, *(match.end() for match in re.finditer("\n", text))]
    lines = text.split("\n")

    def line(at):
        return bisect.bisect_right(starts, at)

    found = [("source_macro", name, start, end, "") for start, end, name in macros]
    # Blocks that are open: None for one whose content counts as the outside, such as a namespace.
    start, blocks, old = 0, [], None
    for match in re.finditer(r"[{};]", plain):
        at, sign = match.start(), match[0]
        if sign == "}" and plain[at - 1:at] in ("\n", "") and any(blocks):
            # #if and #else can each open a block that only one of them closes. This brace ends the definition.
            del blocks[next(number for number, block in enumerate(blocks) if block) + 1:]
        if sign == "{":
            if not any(blocks):
                if old is not None and not plain[start:at].strip():
                    start = old
                old = None
                header = plain[start:at]
                if re.match(r"\s*(?:inline\s+)?namespace\b", header) or re.fullmatch(r"\s*extern\s*", header):
                    blocks.append(None)
                    start = at + 1
                    continue
                blocks.append((start, at))
            else:
                blocks.append(True)
        elif sign == "}":
            block = blocks.pop() if blocks else None
            if not isinstance(block, tuple):
                if not any(blocks):
                    start = at + 1
                continue
            begin, brace = block
            header = plain[begin:brace]
            tag = re.search(r"\b(struct|union|enum|class)\b(?:\s+class\b)?((?:\s+\w+|\s*:\s*[\w:<>, ]+)*)\s*$", header)
            name = None if tag or re.search(r"(?<![=!<>])=\s*$|\]\s*$", header) else _function_name(header)
            if name:
                found.append(("source_function", name, begin, at + 1, " ".join(header.split())))
                start = at + 1
            elif tag:
                end = plain.find(";", at)
                end = len(plain) if end < 0 else end
                after = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*$", plain[at + 1:end].split(",")[0])
                names = [word for word in re.findall(r"\w+", tag[2].split(":")[0]) if not word.isupper() or len(tag[2].split()) == 1]
                name = names[-1] if names else after[1] if after else None
                if name:
                    found.append(("source_type", name, begin, end, f"{tag[1]} {name}"))
                    start = min(end + 1, len(plain))
            # Anything else is a variable with its values. The semicolon ends it.
        elif not any(blocks):
            if at >= start:
                declared = _declared(plain[start:at])
                if OLD_STYLE.match(plain, start, at):
                    old = start
                elif old is not None and "(" in plain[start:at]:
                    old = None
                if declared:
                    found.append((*declared, start, at + 1, " ".join(plain[start:at].split())[:300]))
                start = at + 1
    covered = [False] * (len(lines) + 2)
    for kind, name, begin, end, signature in sorted(found, key=lambda item: item[2]):
        begin += len(plain[begin:end]) - len(plain[begin:end].lstrip()) if kind != "source_macro" else 0
        here, last = line(begin), line(max(begin, end - 1))
        first = here
        # The comment right above belongs to it.
        while first > 1 and not covered[first - 1] and lines[first - 2].strip() and not code[starts[first - 2]:starts[first - 1]].strip():
            first -= 1
        body = code[begin:end]
        record = {"kind": kind, "name": name.split("::")[-1], "first": first, "line": here, "last": last, "text": lines[first - 1:last]}
        if "::" in name:
            record["qualified_name"] = name
        if signature:
            record["signature"] = signature
        strings = [value for _, value in literals[bisect.bisect_left(places, begin):bisect.bisect_left(places, end)] if value]
        record["strings"] = list(dict.fromkeys(strings))[:MAX_STRINGS]
        record["numbers"] = sorted({_number(value) for value in NUMBER.findall(body)})[:MAX_STRINGS]
        if kind == "source_function":
            record["calls"] = sorted({call for call in CALLED.findall(plain[begin:end]) if call not in KEYWORDS} - {record["name"]})
        if kind == "source_type":
            record["members"] = _members(plain[begin:end])
        yield record
        for number in range(first, last + 1):
            covered[number] = True
    # The rest: prototypes, includes, and comments that stand alone.
    at = 1
    while at <= len(lines):
        if covered[at]:
            at += 1
            continue
        end = at
        while end <= len(lines) and not covered[end]:
            end += 1
        if re.search(r"\w", "".join(lines[at - 1:end - 1])):
            yield from _pieces(lines[at - 1:end - 1], at, "source_text", "")
        at = end


def _number(text):
    try:
        return int(text, 16 if text[:2].lower() == "0x" else 8 if text[0] == "0" and len(text) > 1 else 10)
    except ValueError:
        return int(text)


def _members(text):
    """The names of the fields of a struct, or of the values of an enum."""
    body = text[text.index("{") + 1:text.rindex("}")]
    if re.match(r"[^{]*\benum\b", text):
        return re.findall(r"(?:^|,)\s*([A-Za-z_]\w*)", body)
    found = []
    for part in re.split(r"[;{}]", body):
        for piece in part.split(","):
            match = (re.search(r"\(\s*\*\s*(\w+)\s*\)\s*\(", piece)
                     or re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?::\s*\w+\s*)?$", piece))
            if match and match[1] not in ("struct", "union", "enum"):
                found.append(match[1])
    return list(dict.fromkeys(found))


# --- Documents ---

class _Page(HTMLParser):
    """The text of an HTML page with the line that each part comes from."""

    BLOCKS = {"p", "div", "li", "tr", "br", "pre", "table", "section", "article", "ul", "ol", "dl", "dt", "dd", "blockquote",
              "h1", "h2", "h3", "h4", "h5", "h6", "title"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows, self.hidden, self.level = [], 0, None

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.hidden += 1
        elif tag in self.BLOCKS:
            self.rows.append([self.getpos()[0], 0, ""])
            if re.fullmatch("h[1-6]", tag):
                self.rows[-1][1] = int(tag[1])
        elif tag in ("code", "tt", "kbd"):
            self.handle_data("`")
        elif tag in ("td", "th"):
            self.handle_data(" | ")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden = max(0, self.hidden - 1)
        elif tag in self.BLOCKS:
            self.rows.append([self.getpos()[0], 0, ""])
        elif tag in ("code", "tt", "kbd"):
            self.handle_data("`")

    def handle_data(self, data):
        if self.hidden:
            return
        if not self.rows:
            self.rows.append([self.getpos()[0], 0, ""])
        head, *rest = data.split("\n")
        self.rows[-1][2] += head
        for number, text in enumerate(rest, 1):
            # A line break inside a heading does not end it.
            if self.rows[-1][1]:
                self.rows[-1][2] += " " + text
            else:
                self.rows.append([self.getpos()[0] + number, 0, text])


def _document(text, suffix):
    """Cut a document at its headings. A section is named after its heading and those above it."""
    if suffix in (".html", ".htm", ".xhtml"):
        page = _Page()
        page.feed(text)
        page.close()
        rows = [(line, level, " ".join(part.split()) if level else part.rstrip()) for line, level, part in page.rows if part.strip()]
    else:
        lines = text.split("\n")
        levels = _headings(lines, suffix)
        rows = [(number, levels.get(number, 0), line) for number, line in enumerate(lines, 1)]
    trail, section = [], []

    def finish():
        for start in range(0, len(section), SECTION):
            piece = section[start:start + SECTION]
            full = [row for row in piece if row[2].strip()]
            if full:
                yield {"kind": DOCUMENT, "name": " > ".join(title for _, title in trail), "first": full[0][0], "line": full[0][0],
                       "last": full[-1][0], "text": [line for number, _, line in piece if full[0][0] <= number <= full[-1][0]]}

    for number, level, line in rows:
        if level:
            yield from finish()
            section = []
            trail = [item for item in trail if item[0] < level]
            trail.append((level, re.sub(r"^#+\s*|\s*#+$|^=+\s+", "", line.strip())[:200]))
        section.append((number, level, line))
    yield from finish()


def _headings(lines, suffix):
    """The level of each line that is a heading, by line number."""
    found, fence, styles = {}, None, []
    for number, line in enumerate(lines, 1):
        if suffix in (".md", ".markdown", ""):
            mark = re.match(r" {0,3}(`{3,}|~{3,})", line)
            if mark and (fence is None or mark[1].startswith(fence)):
                fence = None if fence else mark[1]
            elif fence is None and (match := re.match(r" {0,3}(#{1,6})\s+\S", line)):
                found[number] = len(match[1])
        if suffix == ".adoc" and (match := re.match(r"(={1,6})\s+\S", line)):
            found[number] = len(match[1])
        if suffix == ".txt" or number < 2 or fence is not None:
            continue
        above = lines[number - 2]
        marks = r"([=-])\1{2,}\s*" if suffix != ".rst" else r"([^\w\s])\1{2,}\s*"
        if re.fullmatch(marks, line) and above.strip() and not re.fullmatch(marks, above) and number - 1 not in found and (
                suffix != ".rst" or len(line.rstrip()) >= len(above.rstrip())):
            if suffix == ".rst":
                # The first style that a document uses is its highest level.
                if line[0] not in styles:
                    styles.append(line[0])
                found[number - 1] = styles.index(line[0]) + 1
            elif not re.match(r"\s*[-|>]", above):
                found[number - 1] = 1 if line[0] == "=" else 2
    return found
