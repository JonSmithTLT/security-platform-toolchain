"""Cut source files and text documents into the records of the search index.

Nothing is built and no header is needed. C and C++ files give one record for
each function, type, macro and global variable, and the lines between them.
Other files are cut at their headings or into pieces of some lines.
"""

import bisect
import codecs
import contextlib
import re
import sys
import zlib
from html.parser import HTMLParser
from pathlib import PurePosixPath


FORMAT = "spt.search-text/1"
SOURCE = ("source_function", "source_type", "source_variable", "source_macro", "source_text")
DOCUMENT = "document"
C = {".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".inc", ".ipp", ".tcc"}
# A new number makes the index look at each repository and each folder of documents again, also at one that it could not import.
# 2: a merged cell stands in each of its rows. 3: a "]" in a class, as in a[{1, 2}], no longer stops the import of its project.
READING = 3
# What cuts HTML files in another way takes that number here too, and the index reads them again.
READING_HTML = 2
HTML = {".html", ".htm", ".xhtml"}
DOCUMENTS = {".md", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm", ".xhtml"}
CODE = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".go", ".rs", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".pl",
        ".pm", ".rb", ".lua", ".cs", ".kt", ".swift", ".s", ".asm", ".cmake", ".mk", ".am", ".ac", ".m4", ".tcl", ".y", ".l",
        ".css", ".scss", ".vue", ".sql", ".proto", ".idl", ".asn", ".asn1", ".ld", ".lds"}
DATA = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".csv", ".tsv", ".properties"}
NAMES = {"makefile": "code", "gnumakefile": "code", "dockerfile": "code", "cmakelists.txt": "code", "readme": "document",
         "changelog": "document", "changes": "document", "news": "document", "install": "document", "todo": "document",
         "hacking": "document", "contributing": "document"}
# Pictures, sound, film and fonts. No search for words is about them.
WORDLESS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".pbm", ".pgm", ".ppm", ".pnm", ".jp2", ".avif", ".heic", ".psd", ".mp3", ".wav", ".ogg", ".flac", ".mp4", ".webm", ".avi",
            ".mov", ".mkv", ".ttf", ".otf", ".woff", ".woff2", ".eot"}
# Fax pictures (or grammars for a parser), keys and signatures. If they look packed, no text is hidden in them.
HARMLESS = {".g3", ".g4", ".snk", ".der", ".p12", ".pfx", ".jks", ".sig"}
# How PDF, Office files, archives and packages begin. They can hold text that nobody sees without opening them.
CLOSED = (b"PK\x03\x04", b"\xd0\xcf\x11\xe0", b"\x1f\x8b", b"\x1f\x9d", b"BZh", b"\xfd7zXZ", b"\x5d\x00\x00", b"7z\xbc\xaf", b"Rar!", b"\x28\xb5\x2f\xfd",
          b"\x04\x22\x4d\x18", b"MSCF", b"!<arch>\ndebian", b"\xed\xab\xee\xdb")
# Packed or encrypted data hardly gets smaller. Text and most other data does.
WINDOW, LEAST = 1 << 10, 128
PACKED = 0.9
LETTERS = re.compile(rb"[\t\n\r\x20-\x7e]")
# Text in binary data, with one or two bytes for each letter.
PRINTED = re.compile(rb"[\x20-\x7e]{3,}|(?:\0[\x20-\x7e]){3,}|(?:[\x20-\x7e]\0){3,}")
# What a new declaration can begin with.
BEGINNING = {"static", "inline", "extern", "void", "int", "char", "unsigned", "signed", "long", "short", "float", "double", "struct", "union",
             "enum", "const", "volatile", "bool", "_Bool", "size_t", "ssize_t", "register"}
ATTRIBUTES = {"__attribute__", "__attribute", "__declspec", "alignas", "_Alignas"}
# Only the spellings of an attribute. packed_header_t is the name of a type.
PACKING = re.compile(r"_+(?:packed|aligned)\w*|(?:[A-Z]+_)?(?:PACKED|ALIGNED)(?:_?[0-9]+)?")
PIECE = 60
SECTION = 120
MAX_STRINGS = 2_000
# A file with more records than this holds data and no code or text.
MAX_RECORDS = 20_000
MAX_NAME = 200
MAX_LEVELS = 6
# Enough for any real declaration. What is longer is cut, so that no file takes time beyond its size.
MAX_HEADER = 8_000
# Rows of a table that are longer and have line breaks, and tables in tables below this, keep the lines that they have in the file.
MAX_ROW = 2_000
MAX_TABLES = 10
# A cell over more columns than this, such as 100 or 1,000, only means the whole width.
MAX_WIDE = 50
# How much of a merged cell the other rows show.
MAX_REPEATED = 200
KEYWORDS = set("if for while switch return sizeof do else case goto break continue typeof __typeof__ alignof _Alignof "
               "defined catch throw new delete static_assert _Static_assert decltype noexcept alignas _Alignas operator "
               "__attribute__ __declspec __asm__ asm __asm _Pragma _Generic and or not".split())
TYPES = set("void char short int long float double signed unsigned bool _Bool auto const volatile static inline extern".split())
# Comments and literals. A comment without an end reaches to the end of the file.
TOKEN = re.compile(r'''//(?:[^\\\n]|\\.)*|/\*.*?(?:\*/|\Z)|(?:\b(?:u8|[uUL])?R"([^()\\\s]{0,16})\(.{0,20000}?\)\1")'''
                   r'''|(?:\b(?:u8|[uUL]))?"(?:\\.|[^"\\\n])*"|(?<![0-9a-fA-F])'(?:\\.|[^'\\\n])*\'''', re.DOTALL)
DIRECTIVE = re.compile(r"^[ \t]*#(?:[^\\\n]|\\\n|\\.)*", re.MULTILINE)
DEFINE = re.compile(r"[ \t]*#[ \t]*define[ \t]+(\w+)")
NUMBER = re.compile(r"(?<![\w.])(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})[uUlL]{0,3}(?![\w.])")
WORD = re.compile(r"[A-Za-z_~$][\w$]*|\d[\w.]*|::|\S")
# In old C the types of the parameters stand between the parameters and the body: int f(a) int a; { }
OLD_STYLE = re.compile(r"\s*[A-Za-z_][\w\s*]*\([\w\s,]*\)\s*[A-Za-z_][^()]*")
CALLED = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


class TooMuch(ValueError):
    """The file has more parts than a file with code or text has."""


OWN = (LookupError, TypeError, AttributeError)   # A mistake of this program, which a strange file brings out.
ODD = (ValueError, RecursionError, AssertionError, *OWN)   # What records() can raise. One odd file must not keep out the others.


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


def reading(path):
    """What the index adds to the state of a file, so that it reads the file again when a new version cuts it in another way."""
    return f"-{READING_HTML}" if PurePosixPath(path).suffix.lower() in HTML else ""


def _packed(part):
    """Whether this part looks packed or encrypted. A short text gets no smaller either, but it has letters."""
    if len(part) < LEAST or len(part) < WINDOW and len(LETTERS.findall(part)) > len(part) / 2:
        return False
    press = zlib.compressobj(1, wbits=-15)
    return len(press.compress(part)) + len(press.flush()) > PACKED * len(part)


def seen(raw):
    """The text in a file of an unknown kind, also in the middle of binary data, and whether that can be all of it. If not, only
    another program can open the file or a part of it."""
    if raw.startswith(CLOSED) or b"%PDF-" in raw[:1024]:
        return "", False
    if not raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        # A few zeros in a text do not make it something else. Many are the other half of each letter.
        if raw.count(0) <= len(raw) / 10:
            with contextlib.suppress(UnicodeDecodeError):
                raw.decode()
                return decode(raw.replace(b"\0", b"\n")), True
        whole = not any(_packed(raw[at:at + WINDOW]) for at in range(0, len(raw), WINDOW))
        if b"\0" in raw:
            return "\n".join(run.replace(b"\0", b"").decode() for run in PRINTED.findall(raw)), whole
        return decode(raw), whole
    return decode(raw), True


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
    if kind == "c":
        found = _c(text)
    elif kind == "document":
        found = _document(text, PurePosixPath(path).suffix.lower())
    else:
        found = _pieces(text.split("\n"), 1, DOCUMENT if documents and kind == "data" else "source_text", "")
    used, last = set(), {}
    for count, record in enumerate(found):
        if count >= MAX_RECORDS:
            raise TooMuch
        name = record["name"] or PurePosixPath(path).name
        # Two versions of a function can stand in one file, under #if.
        key = first = f"{path}#{record['kind']}:{name}"
        while key in used:
            last[first] = last.get(first, 1) + 1
            key = f"{first}~{last[first]}"
        used.add(key)
        yield {"format": FORMAT, "status": "complete", **record, "name": name, "path": path, "id": key}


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
            found[-1][1].append(value)
        else:
            found.append((match.start(), [value]))
        end = match.end()
    return [(start, "".join(values)) for start, values in found]


def _name(word):
    return word[0].isalpha() or word[0] in "_~$"


def _qualified(words, end):
    """The name that ends at this place, with the classes before it."""
    start = end
    while start >= 2 and words[start - 1] == "::" and _name(words[start - 2]):
        start -= 2
    return "".join(words[start:end + 1])


def _function_name(words):
    """The name in front of the parameters, or None. Attributes and macros in capitals can stand before it."""
    depth, names, inner, spare = 0, [], None, []
    if words[-1:] and words[-1] in ("=", "]"):
        return None
    for at, word in enumerate(words):
        if word == "(":
            before = words[at - 1] if at else ""
            if before and _name(before) and before not in KEYWORDS and before not in TYPES:
                if depth == 0:
                    names.append(_qualified(words, at - 1))
                elif depth == 1 and inner is None and words[at - 2] == "*" and words[at - 3] == "(":
                    inner = before   # A function that returns a pointer to a function: void (*name(int))(int)
            elif depth == 0 and "operator" in words[max(0, at - 4):at]:
                place = max(number for number in range(max(0, at - 4), at) if words[number] == "operator")
                names.append(_qualified(words, place) + (" " if _name(words[place + 1:at + 1][0]) else "") + "".join(words[place + 1:at]))
            depth += 1
        elif word == ")":
            depth -= 1
            after = words[at + 1:at + 4]
            if len(after) == 3 and after[0] in ("const", "volatile") and (
                    not _name(after[1]) or after[1].isupper() or after[1] in ("override", "final", "requires", "noexcept") or after[2] == "("):
                # A method that is const, with more about it behind that.
                continue
            if depth == 0 and names and after and after[0] in BEGINNING and "(" in words[at + 1:]:
                # A macro call without a semicolon stood before the function: module_init(x) static int f(void)
                spare, names = names, []
    names = names or spare
    return next((name for name in names if not name.isupper()), names[0] if names else inner)


def _tag(words):
    """What a struct, union, enum or class in front of its body is called, as (word, name or None), or None."""
    start = 0
    while words[start:start + 2] == ["template", "<"]:
        start, depth = start + 2, 1
        while start < len(words) and depth:
            depth += (words[start] == "<") - (words[start] == ">")
            start += 1
    key = next((at for at in range(start, len(words)) if words[at] in ("struct", "union", "enum", "class") or words[at] in "(="), None)
    if key is None or words[key] in "(=":
        return None
    names, at = [], key + 1
    while at < len(words) and words[at] != ":":
        word = words[at]
        if word in ("(", "["):
            # Only an attribute has these before the body. Else it is a function or a variable of this type.
            before = words[at - 1]
            macro = word == "(" and names[-1:] == [before] and before not in ATTRIBUTES and (before.startswith("__") or before.isupper())
            # A function has no number for a parameter, and no typedef in front.
            sure = "typedef" in words[:key] or words[at + 1:at + 2] and words[at + 1][0].isdigit() and words[at + 2:at + 3] == [")"]
            if word == "(" and not macro and before not in ATTRIBUTES or word == "[" and words[at + 1:at + 2] != ["["]:
                return None
            if word == "(" and names[-1:] == [before]:
                names.pop()
            depth = 0
            while at < len(words):
                depth += (words[at] in "([") - (words[at] in ")]")
                if not depth:
                    break
                at += 1
            if macro and not sure and not (not names and at + 1 < len(words) and _name(words[at + 1])):
                return None
        elif word in ("*", "&", "=", ")", ","):
            return None
        elif _name(word) and word not in ("class", "struct", "final"):
            names.append(word)
        at += 1
    plain = [name for name in names if not name.isupper()] or names
    return words[key], plain[-1] if plain else None


def _without_attributes(words):
    """What stands between the body of a type and its semicolon, without __attribute__((packed)), ALIGNED(8) or __packed."""
    kept, at = [], 0
    while at < len(words):
        word, call = words[at], words[at + 1:at + 2] == ["("]
        if call and (word in ATTRIBUTES or word.startswith("__") or word.isupper() and _name(word)):
            depth, at = 1, at + 2
            while at < len(words) and depth:
                depth += (words[at] == "(") - (words[at] == ")")
                at += 1
            continue
        kept.append(word)
        at += 1
    names = [word for word in kept if not PACKING.fullmatch(word)]
    return names if any(_name(word) for word in names) else kept


def _declared(words):
    """The variable that a statement declares, or None."""
    if len(words) < 2 or words[0] in ("using", "template", "return", "friend", "typedef", "extern", "namespace"):
        return None
    depth, end, parts = 0, len(words), False
    for at, word in enumerate(words):
        depth += (word in "<[") - (word in ">]")
        if word == "=" or word == "," and depth <= 0:
            end = at
            break
        parts = parts or word == "("
    if parts and words[end:end + 1] != ["="] or not _name(words[0]):
        return None
    while end > 1 and words[end - 1] == "]":
        while end > 1 and words[end - 1] != "[":
            end -= 1
        end -= 1
    if end < 2 or not _name(words[end - 1]) or end == 2 and words[0] in ("struct", "union", "enum", "class"):
        return None
    name = _qualified(words, end - 1)
    # Something must stand in front of it: the type.
    return None if name in TYPES or name == "".join(words[:end]) else name


def _definitions(plain, branches=()):
    """Find what C or C++ text defines outside of functions, as (kind, name, start, end, signature). Comments, literals
    and directives are blank in it. `branches` are the places of #if, #else and the like."""
    found = []
    # Blocks that are open: None for one whose content counts as the outside, such as a namespace, then the others.
    blocks, start, fresh, old = [], 0, 0, None

    def outside():
        return not blocks or blocks[-1] is None

    def another(at):
        """Whether a function begins in the first column of a line right after this place."""
        header = re.compile(r"[^\S\n]*\n\s*^(?=[A-Za-z_])([^{};]{1,2000})\{", re.M).match(plain, at)
        words = WORD.findall(header[1]) if header else []
        return bool(words[1:]) and words[0] not in KEYWORDS and words[1] != "(" and "=" not in words and _function_name(words) is not None

    outer = 0
    for match in re.finditer(r"[{};]", plain):
        at, sign = match.start(), match[0]
        if sign == "}" and plain[at - 1:at] in ("\n", "") and not outside() and isinstance(blocks[outer], tuple) and (
                bisect.bisect_left(branches, at) > bisect.bisect_left(branches, blocks[outer][0]) or another(at + 1)):
            # #if and #else can each open a block that only one of them closes, and a macro can close one unseen.
            # This brace ends the definition.
            del blocks[outer + 1:]
        if sign == "{" and not outside():
            blocks.append(True)
        elif sign == "{":
            begin = max(start, fresh)
            words = WORD.findall(plain, max(begin, at - MAX_HEADER), at)
            if old is not None and not words:
                # The declarations in between were its parameters.
                begin, words = old[0], WORD.findall(plain, old[0], min(at, old[0] + MAX_HEADER))[:-1]
                del found[old[1]:]
            old = None
            if words == ["extern"] or "namespace" in words and "=" not in words and all(
                    word in ("inline", "export", "extern") or word.isupper() and _name(word) for word in words[:words.index("namespace")]):
                blocks.append(None)
                outer, start = len(blocks), at + 1
            else:
                blocks.append((begin, at, words))
        elif sign == "}":
            block = blocks.pop() if blocks else None
            if not isinstance(block, tuple):
                if outside():
                    outer, start = len(blocks), at + 1
                continue
            begin, brace, words = block
            tag, name = _tag(words), None
            fresh = at + 1
            if tag:
                end = plain.find(";", at, at + MAX_HEADER)
                end = at if end < 0 else end
                after = WORD.findall(plain, at + 1, end)
                after = _without_attributes(after)
                # } FOO, *PFOO;
                after = after[:after.index(",")] if "," in after else after
                name = tag[1] if tag[1] and not ("typedef" in words and PACKING.fullmatch(tag[1])) else None
                name = name or _declared(["struct", *after]) or (after[0] if len(after) == 1 and _name(after[0]) else None)
                name = name or next(iter(_members(plain, begin, end)), None)
                if name:
                    found.append(("source_type", name, begin, end, f"{tag[0]} {name}"))
                start = end + 1
            elif name := _function_name(words):
                found.append(("source_function", name, begin, at + 1, " ".join(plain[max(begin, brace - MAX_HEADER):brace].split())[:1000]))
                start = at + 1
            elif words[-1:] != ["="] and words[-1:] != ["]"]:
                start = at + 1
            # Anything else is a variable with its values. The semicolon ends it.
        elif outside():
            if at >= start:
                stop = min(at, start + MAX_HEADER)
                name = _declared(WORD.findall(plain, start, stop))
                if OLD_STYLE.match(plain, start, stop):
                    old = start, len(found)
                elif old is not None and "(" in plain[start:stop]:
                    old = None
                if name:
                    found.append(("source_variable", name, start, at + 1, " ".join(plain[start:stop].split())[:300]))
                start = at + 1
    return found


def _c(text):
    code = TOKEN.sub(_blank, text)
    found = [("source_macro", name[1], match.start(), match.end(), "") for match in DIRECTIVE.finditer(code)
             if (name := DEFINE.match(match[0])) and not re.search(r"_H_*$|_INCLUDED$", name[1])]
    branches = [match.start() for match in DIRECTIVE.finditer(code) if re.match(r"[ \t]*#[ \t]*(?:if|el)", match[0])]
    plain = DIRECTIVE.sub(_blank, code)
    literals = _literals(text)
    places = [start for start, _ in literals]
    starts = [0, *(match.end() for match in re.finditer("\n", text)), len(text) + 1]
    lines = text.split("\n")

    def line(at):
        return bisect.bisect_right(starts, at)

    found = [(plain.find(plain[begin:end].lstrip()[:1], begin) if kind != "source_macro" else begin, end, kind, name, signature)
             for kind, name, begin, end, signature in found + _definitions(plain, branches)]
    found.sort()
    covered = [False] * (len(lines) + 2)
    for place, (begin, end, kind, name, signature) in enumerate(found):
        if len(name) > MAX_NAME:
            continue
        here, last = line(begin), line(max(begin, end - 1))
        first, left, right = here, starts[here - 1], starts[last] - 1
        # The comment right above belongs to it.
        while first > 1 and not covered[first - 1] and lines[first - 2].strip() and not code[starts[first - 2]:starts[first - 1]].strip():
            first -= 1
            left = starts[first - 1]
        # Several things can stand on one line. Then each has its own part of it.
        if code[starts[here - 1]:begin].strip():
            first, left = here, begin
        if place + 1 < len(found) and found[place + 1][0] < right:
            right = max(end, begin)
        body = code[begin:end]
        record = {"kind": kind, "name": name.split("::")[-1], "first": first, "line": here, "last": last, "text": text[left:right].split("\n")}
        if "::" in name:
            record["qualified_name"] = name
        if signature:
            record["signature"] = signature
        strings = [value for _, value in literals[bisect.bisect_left(places, begin):bisect.bisect_left(places, end)] if value]
        record["strings"] = list(dict.fromkeys(strings))[:MAX_STRINGS]
        record["numbers"] = sorted({value_of(value) for value in NUMBER.findall(body)})[:MAX_STRINGS]
        if kind == "source_function":
            record["calls"] = sorted({call for call in CALLED.findall(plain[begin:end]) if call not in KEYWORDS} - {record["name"]})
        if kind == "source_type":
            record["members"] = _members(plain, begin, end)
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


def value_of(text):
    try:
        return int(text, 16 if text[:2].lower() == "0x" else 8 if text[0] == "0" and len(text) > 1 else 10)
    except ValueError:
        return int(text)


def _members(plain, begin, end):
    """The names of the fields of a struct, or of the values of an enum."""
    first, last = plain.find("{", begin, end), plain.rfind("}", begin, end)
    found = {}
    if first < 0 or last < first:
        return []
    if "enum" in WORD.findall(plain, max(begin, first - MAX_HEADER), first):
        for part in plain[first + 1:last].split(","):
            words = WORD.match(part.lstrip())
            if words and _name(words[0]):
                found[words[0]] = None
        return list(found)
    for part in re.split(r"[;{},]", plain[first + 1:last]):
        words = WORD.findall(part[-MAX_HEADER:])
        name = None
        for at in range(len(words) - 4):
            if words[at] == "(" and words[at + 1] == "*" and words[at + 3] == ")" and words[at + 4] == "(":
                name = words[at + 2]
                break
        else:
            if words[-2:-1] == [":"]:
                words = words[:-2]
            stop = len(words)
            while stop > 0 and words[stop - 1] == "]":
                while stop > 0 and words[stop - 1] != "[":
                    stop -= 1
                stop -= 1   # Without a "[", as in the second part of a[{1, 2}], there is no name.
            name = words[stop - 1] if stop > 0 else None
        if name and _name(name) and name not in ("struct", "union", "enum", *TYPES):
            found[name] = None
    return list(found)


# --- Documents ---

class _Table:
    """A table of a page while it is read."""

    def __init__(self):
        self.line, self.number, self.cells = 0, -1, None
        # The value of each merged cell by its column, with the last row that it reaches, and the last row of any.
        self.held, self.until = {}, -1


class _Page(HTMLParser):
    """The text of an HTML page with the line that each part comes from. A row of a table is one line, and a merged cell
    stands in every row and column that it covers."""

    BLOCKS = {"p", "div", "li", "tr", "br", "pre", "table", "section", "article", "ul", "ol", "dl", "dt", "dd", "blockquote",
              "h1", "h2", "h3", "h4", "h5", "h6", "title"}

    def __init__(self, size):
        super().__init__(convert_charrefs=True)
        self.rows, self.hidden = [], 0
        # The cells that are open have their own rows. The rows around them wait in `outer`.
        self.tables, self.outer, self.deep = [], [], 0
        # How much the values of merged cells may add downwards and sideways, so that a small file cannot make a huge record.
        self.spare = [size + 50_000] * 2

    def _new(self, level=0):
        self.rows.append([self.getpos()[0], level, []])

    def handle_starttag(self, tag, attrs):
        table = self.tables[-1] if self.tables and not self.deep else None
        if tag in ("script", "style"):
            self.hidden += 1
        elif table and tag in ("thead", "tbody", "tfoot"):
            # No cell reaches from the head of a table into its body.
            self._end_row(table)
            table.held, table.until = {}, table.number
        elif table and tag == "tr":
            self._end_row(table)
            table.line, table.cells = self.getpos()[0], []
        elif table and tag in ("td", "th"):
            self._end_cell(table)
            if table.cells is None:
                table.line, table.cells = self.getpos()[0], []
            given = dict(attrs)
            wide = _span(given.get("colspan"), 1000) or 1
            table.cells.append({"wide": wide if wide <= MAX_WIDE else 1, "high": _span(given.get("rowspan"), 65_534), "apart": False})
            self.outer.append(self.rows)
            self.rows = []
            self._new()
        elif tag in self.BLOCKS:
            if table and table.cells is not None and re.fullmatch("h[1-6]", tag) and not (table.cells and "rows" not in table.cells[-1]):
                # The table has no end. What follows is not in it.
                self._end_row(table)
            if table and table.cells and "rows" not in table.cells[-1] and (tag == "table" or re.fullmatch("h[1-6]|pre", tag)):
                table.cells[-1]["apart"] = True
            self._new(int(tag[1]) if re.fullmatch("h[1-6]", tag) else 0)
            if tag == "table" and len(self.tables) < MAX_TABLES:
                self.tables.append(_Table())
            elif tag == "table":
                self.deep += 1
        elif tag in ("code", "tt", "kbd"):
            self.handle_data("`")
        elif tag in ("td", "th"):
            self.handle_data(" | ")

    def handle_endtag(self, tag):
        table = self.tables[-1] if self.tables and not self.deep else None
        if tag in ("script", "style"):
            self.hidden = max(0, self.hidden - 1)
        elif table and tag in ("td", "th"):
            self._end_cell(table)
        elif tag in self.BLOCKS:
            if table and tag in ("tr", "table"):
                self._end_row(table)
            if tag == "table":
                if table:
                    self.tables.pop()
                self.deep = max(0, self.deep - 1)
            self._new()
        elif tag in ("code", "tt", "kbd"):
            self.handle_data("`")

    def handle_data(self, data):
        if self.hidden:
            return
        if not self.rows:
            self._new()
        head, *rest = data.split("\n")
        self.rows[-1][2].append(head)
        for number, text in enumerate(rest, 1):
            # A line break inside a heading does not end it.
            if self.rows[-1][1]:
                self.rows[-1][2].append(" " + text)
            else:
                self.rows.append([self.getpos()[0] + number, 0, [text]])

    def close(self):
        super().close()
        while self.tables:
            self._end_row(self.tables[-1])
            self.tables.pop()

    def _end_cell(self, table):
        if table.cells and "rows" not in table.cells[-1]:
            cell = table.cells[-1]
            cell["rows"], self.rows = self.rows, self.outer.pop()
            texts = ["".join(part) for _, _, part in cell["rows"]]
            cell["text"] = texts[0] if len(texts) == 1 else " ".join(" ".join(texts).split())

    def _end_row(self, table):
        self._end_cell(table)
        if table.cells is None:
            return
        cells, table.cells = table.cells, None
        table.number += 1
        if not cells:
            return
        # What stands in each column: a text, or a cell of this row.
        row, column = ["\u2026"] if self.spare[0] <= 0 and table.until >= table.number else [], 0

        def room(text, way=0):
            """Whether there is room to show this value of a merged cell again. The first time that there is none, the row says so."""
            fits = self.spare[way] > 0
            self.spare[way] -= len(text) + 3
            if not fits and "\u2026" not in row[-1:]:
                row.append("\u2026")
            return fits

        # A title across the whole table is no value of its columns.
        title = len(cells) == 1 and table.until < table.number
        for cell in cells:
            while column in table.held and table.held[column][0] >= table.number and room(table.held[column][1]):
                row.append(table.held[column][1])
                column += 1
            row.append(cell)
            last = table.number + cell["high"] - 1 if cell["high"] else sys.maxsize
            if cell["wide"] > 1 or last > table.number:
                table.until = max(table.until, last)
                text = cell["text"].strip()
                text = text if len(text) <= MAX_REPEATED else text[:MAX_REPEATED] + "\u2026"
                for place in range(cell["wide"]):
                    if last > table.number and room(text):
                        table.held[column + place] = last, text
                    if place and not title and room(text, 1):
                        row.append(text)
            column += cell["wide"]
        table.held = {place: held for place, held in table.held.items() if held[0] >= table.number and self.spare[0] > 0}
        for place in sorted(place for place in table.held if place >= column):
            # This row has too few cells of its own.
            text = table.held[place][1]
            if not room(" | " * (place - column) + text):
                break
            row += [""] * (place - column) + [text]
            column = place + 1
        size = sum(len(part if isinstance(part, str) else part["text"]) for part in row)
        if len(row) > 1 and not any(cell["apart"] for cell in cells) and (size <= MAX_ROW or all(len(cell["rows"]) == 1 for cell in cells)):
            self.rows.append([table.line, 0, [" | " + (part if isinstance(part, str) else part["text"]) for part in row]])
        else:
            # A table that only arranges a page, or a cell with code in it, keeps its lines.
            for part in row:
                if isinstance(part, str):
                    self.rows.append([table.line, 0, [" | ", part]])
                else:
                    part["rows"][0][2].insert(0, " | ")
                    self.rows += part["rows"]
        self._new()


def _span(value, most):
    """How many rows or columns a cell covers. For rows, 0 is the rest of the table."""
    match = re.match(r"\s*\+?([0-9]{1,9})", value or "")
    return min(int(match[1]), most) if match else 1


def _document(text, suffix):
    """Cut a document at its headings. A section is named after its heading and those above it."""
    if suffix in HTML:
        page = _Page(len(text))
        page.feed(text)
        page.close()
        rows = [(line, level, " ".join("".join(part).split()) if level else "".join(part).rstrip()) for line, level, part in page.rows]
        # Text that stands beside the cells comes before their row.
        last, rows = 0, [row for row in rows if row[2]]
        for at, (line, level, part) in enumerate(rows):
            last = max(last, line)
            rows[at] = last, level, part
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
                shown = [row for row in piece if full[0][0] <= row[0] <= full[-1][0]]
                numbers = [number for number, _, _ in shown]
                record = {"kind": DOCUMENT, "name": " > ".join(title for _, title in trail), "first": full[0][0], "line": full[0][0],
                          "last": full[-1][0], "text": [line for _, _, line in shown]}
                if numbers != list(range(numbers[0], numbers[0] + len(numbers))):
                    # In HTML the lines of the text are not those of the file.
                    record["text_lines"] = numbers
                yield record

    for number, level, line in rows:
        if level:
            yield from finish()
            section = []
            trail = [item for item in trail if item[0] < level]
            title = line.strip()
            title = title.lstrip("#").rstrip("#") if title[0] == "#" else title.lstrip("=") if title.startswith(("= ", "==")) else title
            trail.append((level, title.strip()[:MAX_NAME // 2]))
        section.append((number, level, line))
    yield from finish()


def _headings(lines, suffix):
    """The level of each line that is a heading, by line number."""
    found, fence, styles, marked = {}, None, [], False
    for number, line in enumerate(lines, 1):
        if suffix in (".md", ".markdown", ""):
            mark = re.match(r" {0,3}(`{3,}|~{3,})", line)
            if mark and (fence is None or mark[1].startswith(fence)):
                fence = None if fence else mark[1]
            elif fence is None and (match := re.match(r" {0,3}(#{1,6})\s+\S", line)):
                found[number] = len(match[1])
        if suffix == ".adoc":
            above = lines[number - 2].rstrip() if number > 1 else ""
            if (fence is None and re.fullmatch(r"(?:={3,}|-{3,}|~{3,})\s*", line) and re.match(r"[^\s.\[|=-]", above)
                    and abs(len(line.rstrip()) - len(above)) < 2 and not marked
                    and (number < 3 or re.match(r"\s*$|\[.*\]\s*$|//", lines[number - 3]))):
                found[number - 1] = "=-~".index(line[0]) + 1
            elif re.fullmatch(r"(?:-{4,}|\.{4,}|={4,}|`{3,})\s*", line):
                fence = None if fence == line.strip() else fence or line.strip()
            elif fence is None and (match := re.match(r"(={1,6})\s+\S", line)):
                found[number] = len(match[1])
                # A document that marks its headings like this does not underline others.
                marked = marked or len(match[1]) > 1
        if suffix in (".txt", ".adoc") or number < 2 or fence is not None:
            continue
        above = lines[number - 2]
        marks = r"([=-])\1{2,}\s*" if suffix != ".rst" else r"([^\w\s])\1{2,}\s*"
        if re.fullmatch(marks, line) and above.strip() and not re.fullmatch(marks, above) and number - 1 not in found and (
                suffix != ".rst" or len(line.rstrip()) >= len(above.rstrip())):
            if suffix == ".rst":
                # The first style that a document uses is its highest level.
                if line[0] not in styles:
                    styles.append(line[0])
                found[number - 1] = min(styles.index(line[0]) + 1, MAX_LEVELS)
            elif not re.match(r"\s*[-|>]", above):
                found[number - 1] = 1 if line[0] == "=" else 2
    return found
