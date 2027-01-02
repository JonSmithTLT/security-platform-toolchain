"""Every text in a C or C++ file, as text_form.py says. Knows nothing else of SPT, and needs no build, header or package.

It reads a file as a compiler does before it looks at the grammar: as words, strings, comments and brackets. So a macro that
no parser can follow hides nothing, and the right side of a #define and both sides of an #if are read like all other code.

    "a" "b"         one text, and a macro beside a string is a value: "%" PRIu64 " bytes" is %{} bytes. An #if, #else or #endif
                    between two parts makes two texts of them, because no build has all of it
    #error "a" b    no text
    R"(a            a raw string without an end is read as if the R was not there
    used_in         the function or macro that the text is given to, also through brackets that only group: f((a), { "b" }).
                    In std::string name("b") it is the type

A file whose name doesn't say so, such as a .h, is C++ if it has what C has not, outside of #ifdef __cplusplus: see CPP_MARK.

`clean` is False for a string, character or comment without an end, for brackets and #if that don't fit together, and for a sign
that C has not. It does not notice code that is wrong in another way, such as a missing semicolon, and no text depends on that.
The time grows with the size of the file and not with its square, also in a file that was made to take long.
"""

from array import array
from bisect import bisect_left, bisect_right
import re

try:
    from text_c_words import comment, meaning
    from text_form import Reading, Text
except ImportError:  # Where the programs are a folder `commands`
    from commands.text_c_words import comment, meaning
    from commands.text_form import Reading, Text

SPLICE = re.compile(r"\\[ \t\f\v]*\n")
TOKEN = re.compile(
    r"(?P<comment>//[^\n]*|/\*)"
    r'|(?P<raw>(?:u8|[LuU])?R"[^ ()\\\t\v\f\n"]{0,16}\()'
    r'|(?P<prefix>u8|[LuU])?"(?P<string>(?:[^"\\\n]|\\[^\n])*+)(?P<end>"?)'
    r"|(?P<plain>(?:u8|[LuU])?'(?:[^'\\\n]|\\[^\n]){1,20}+'|\.?\d(?:[eEpP][+-]|'?\w|\.)*+)"
    r"|(?P<word>(?:[^\W\d]|\$)[\w$]*+)|(?P<sign>->|::|[^\s])|(?P<line>\n)")
DIRECTIVE = re.compile(r"[ \t]*((?:[^\W\d]\w*)?)")
MACRO = re.compile(r"[ \t]*[\w$]+(?:\([^)\n]*\)?)?")
RAW_END = re.compile(r'\)[^ ()\\\t\v\f\n"]{0,16}"')
FILE = re.compile(r'[ \t]*(?:<([^>\n]*)>|"([^"\n]*)")')
SUFFIX = re.compile(r"_\w+|sv?")
PROSE = ("error", "warning")
INCLUDES = ("include", "include_next", "import", "embed")
CODE = (None, "define", "pragma", "if", "ifdef", "ifndef", "elif", "elifdef", "elifndef", "else", "endif", "line", "")
# Words that are no macro beside a string, and no function before a bracket
KEYWORDS = frozenset(
    "alignas alignof and auto bitand bitor bool break case catch char class co_await co_return co_yield compl const constexpr "
    "continue decltype default delete do double else enum explicit extern false final float for friend goto if inline int long "
    "mutable namespace new noexcept not not_eq nullptr operator or private protected public register requires return short "
    "signed sizeof static struct switch template throw true try typedef typeid typename typeof union unsigned using virtual "
    "void volatile while xor asm __asm __asm__ __extension__ __inline __inline__ __typeof__ __volatile __volatile__ "
    "_Alignof".split())
ASM = ("asm", "__asm", "__asm__")
BESIDE_ASM = ("volatile", "__volatile", "__volatile__", "goto", "inline", "__inline", "__inline__")
BEFORE_VALUE = ("=", "(", "return", "throw", "new", "?", "<", "&", "|", "+", "!")
CASTS = ("static_cast", "reinterpret_cast", "const_cast")
CPP_ENDINGS = (".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".tcc", ".tpp")
CPP_MARK = re.compile(
    r"\btemplate <|(?<!struct )\bclass (?:\w+ ){1,5}[{:;]|\bnamespace (?:(?:\w+|::) ){0,9}\{"
    r"|[{};:] (?:public|private|protected) :|\bfriend class \w|\busing (?:namespace )?\w+ [;=:]|\bvirtual [~\w]|\b(?:static|reinterpret|const|dynamic)_cast <"
    r"|(?<!\[ )\b\w+ :: [~\w]|<\w+>")
NOWHERE = -1


def read(source, name):
    return _File(source.decode("utf-8", "replace"), name).reading()


class _File:
    def __init__(self, source, name):
        self.source = source
        # Where a backslash at the end of a line took something away, and how much until there
        self.cuts, self.removed, code, last = [], [0], [], 0
        for cut in SPLICE.finditer(source):
            code.append(source[last:cut.start()])
            self.cuts.append(cut.start() - self.removed[-1])
            self.removed.append(self.removed[-1] + cut.end() - cut.start())
            last = cut.end()
        self.code = "".join([*code, source[last:], "\n"])
        self.lines = [found.start() for found in re.finditer("\n", source)]
        self.clean, self.found = True, []   # found: (start, end, kind, used_in, text)
        # One entry for each word, string, number and sign. The sign "\n" parts what nothing goes across
        self.texts, self.words, self.starts, self.ends = [], bytearray(), array("q"), array("q")
        self.around, self.partner = array("q"), {}  # the innermost open bracket around each, and the other end of a bracket
        self.strings, self.kinds, self.done = {}, {}, set()  # (prefix, characters, raw), its kind, what is written
        self.users = {NOWHERE: None}                # what uses the text in a bracket
        self.inside, self.branches, self.only_cpp, self.marks = NOWHERE, [], False, []
        self.cpp = True if name.lower().endswith(CPP_ENDINGS) else False if name.lower().endswith(".c") else None
        self.scan()
        if self.cpp is None:
            self.cpp = bool(CPP_MARK.search(" ".join(self.marks)))

    def place(self, position):
        return position + self.removed[bisect_right(self.cuts, position)]

    def line(self, position):
        return bisect_left(self.lines, self.place(position)) + 1

    def add(self, text, start, end, word=False):
        self.texts.append(text)
        self.starts.append(start)
        self.ends.append(end)
        self.words.append(word)
        self.around.append(self.inside)
        if self.cpp is None and not self.only_cpp:
            self.marks.append(text)

    def scan(self):
        """Split the code into its tokens. Comments and the names after #include are texts already."""
        code, at, fresh, directive, outside, closing = self.code, int(self.code[0] == "\ufeff"), True, None, NOWHERE, {}
        if 'R"' in code:
            closing = {end[0]: end.start() for end in RAW_END.finditer(code)}  # Where each way to end a raw string stands last
        while token := TOKEN.search(code, at):
            kind, text, start, at = token.lastgroup, token[0], token.start(), token.end()
            begins, fresh = fresh and text == "#", kind == "line" or fresh and kind == "comment"
            if kind == "line" and directive is not None:
                self.inside, directive = outside, None
                self.add("\n", start, at)
            elif kind == "comment":
                if text == "/*":
                    at = code.find("*/", at) + 2
                    if at < 2:
                        self.clean, at = False, len(code)
                text = comment(code[start:at])
                self.found.append((start, at, "comment" if text else "empty", None, text))
            elif begins:
                self.add("\n", start, at)
                directive, at = self.direct(at)
                outside, self.inside = self.inside, NOWHERE
            elif kind == "raw" and directive not in PROSE:
                quote = text.index('"')
                mark = ")" + text[quote + 1:-1] + '"'
                if closing.get(mark, NOWHERE) < at:  # It has no end
                    self.clean, at = False, start + quote
                    self.add("\n", start, at)
                else:  # A backslash at the end of a line stays
                    end = code.index(mark, at)
                    inner = self.source[self.place(at - 1) + 1:self.place(end)]
                    at = end + len(mark)
                    self.string((text[:quote - 1], inner, True), start, at, directive)
            elif kind == "end" and token["end"] and directive not in PROSE:
                self.string((token["prefix"] or "", token["string"], False), start, at, directive)
            elif kind == "sign" and directive in CODE:
                self.sign(text, start, at, directive is None)
            elif kind in ("plain", "word") and directive in CODE:
                if directive == "pragma" and self.inside == NOWHERE:  # Each word in #pragma GCC diagnostic stands alone
                    self.add("\n", start, start)
                self.add(text if kind == "word" else "0", start, at, kind == "word")
            elif kind != "line":  # Words that are no code, as after #error, or a string without an end. No text begins in the rest of its line
                self.clean = self.clean and directive is not None
                self.add("\n", start, at)
        self.add("\n", len(code), len(code))
        self.clean = self.clean and self.inside == NOWHERE and not self.branches

    def direct(self, at):
        """What a line with # does, and where the rest of it begins."""
        code, word = self.code, DIRECTIVE.match(self.code, at)
        name, at = word[1], word.end()
        if name in INCLUDES and (file := FILE.match(code, at)):
            self.found.append((file.start(file.lastindex) - 1, file.end(), "import", None, file[file.lastindex]))
            if file[1] and not self.only_cpp:
                self.marks.append(f"<{file[1]}>")  # <string> is C++, <string.h> is not
            at = file.end()
        elif name == "define" and (macro := MACRO.match(code, at)):
            at = macro.end()
            self.add("\n", at, at)
        elif name in ("if", "ifdef", "ifndef"):
            asked = code[at:code.index("\n", at)]
            cpp = None if "__cplusplus" not in asked else not (name == "ifndef" or re.search(r"!\s*defined", asked))
            self.branches.append([self.inside, None, self.only_cpp, cpp, False])
            self.only_cpp = self.only_cpp or cpp is True
        elif name.startswith("el") and self.branches and not self.branches[-1][4]:  # Each goes on from the brackets before the #if
            before, first, only_cpp, cpp, _ = branch = self.branches[-1]
            branch[1], branch[4] = self.inside if first is None else first, name == "else"
            self.inside, self.only_cpp = before, only_cpp or name == "else" and cpp is False
        elif name == "endif" and self.branches:
            _, first, self.only_cpp, *_ = self.branches.pop()  # And the code after it from those of the first branch
            self.inside = self.inside if first is None else first
        elif name == "endif" or name.startswith("el"):
            self.clean = False
        return name, at

    def string(self, string, start, end, directive):
        if directive == "pragma" and self.inside == NOWHERE:  # #pragma message "a" is the same as #pragma message("a")
            self.sign("(", start, start, False)
        number, kind = len(self.texts), "string"
        two, one = self.before(number - 1), self.before(number)
        if directive in ("line", "") or one == "import" or two in ("__has_include", "__has_embed"):
            kind = "import"
        elif directive in ("if", "elif") or one in ("extern", "operator"):  # Also #if __has_warning("-Wall"), and operator""_s
            kind = "syntax" if string[1] else "empty"
        self.strings[number], self.kinds[number] = string, kind
        self.add('"', start, end)

    def sign(self, text, start, end, strict):
        if text in ")]}":
            wanted, opened = "([{"[")]}".index(text)], self.inside
            for _ in range(100 if text == "}" else 0):  # A } also ends what was left open in it
                if opened == NOWHERE or self.texts[opened] == "{":
                    break
                opened = self.around[opened]
            if strict and (opened != self.inside or opened == NOWHERE or self.texts[opened] != wanted):
                self.clean = False
            if opened != NOWHERE and self.texts[opened] == wanted:
                self.inside = self.around[opened]
                self.partner[opened], self.partner[len(self.texts)] = len(self.texts), opened
        elif strict and text in "\"'\\`@":
            self.clean = False
        self.add(text, start, end)
        if text in "([{":
            self.inside = len(self.texts) - 1

    def reading(self):
        for number in self.strings:
            if number not in self.done:
                self.run(number)
        language = "cpp" if self.cpp else "c"
        return Reading([Text(self.line(start), self.line(end - 1), language, kind, used_in, text)
                        for start, end, kind, used_in, text in sorted(self.found, key=lambda one: one[:2])], self.clean)

    def run(self, first):
        """Write down the text that begins with this string."""
        begin, number, parts, kind = first, first + 1, [self.strings[first]], self.kinds[first]
        while kind == "string":
            if number in self.strings:
                self.done.add(number)
                parts.append(self.strings[number])
                number += 1
            elif self.cpp and self.starts[number] == self.ends[number - 1] and SUFFIX.fullmatch(self.texts[number]):
                number += 1  # As in "a"_s
            elif end := self.value_from(number):
                parts.append(None)
                number = end
            else:
                break
        values = 0
        while kind == "string" and (start := self.value_until(begin - 1)) is not None:
            begin, values = start, values + 1
        text, empty = meaning([None] * values + parts)
        used_in = self.used_in(first, begin) if kind == "string" else None
        kind = "empty" if empty and kind == "string" else kind
        self.found.append((self.starts[begin], self.ends[number - 1], kind, used_in, text))

    def before(self, number):
        return self.texts[number - 1] if number > 0 else ""

    def named(self, number):
        """Whether a word stands here that can be the name of a macro, a function or a type."""
        return number >= 0 and self.words[number] and self.texts[number] not in KEYWORDS

    def value_from(self, number):
        """The token after the macro that begins here, such as PRIu64, NAME(x) or #x. None if there is none."""
        if self.texts[number] == "#" and self.words[number + 1]:
            return number + 2
        if not self.named(number) or self.texts[number + 1] in ("::", ".", "->"):
            return None
        return self.partner.get(number + 1, number) + 1 if self.texts[number + 1] == "(" else number + 1

    def value_until(self, number):
        """The token with which the macro begins that ends here."""
        if self.before(number + 1) == ")":
            number = self.partner.get(number, 0) - 1
        if self.named(number) and self.before(number) not in ("::", ".", "->"):
            return number - 1 if self.before(number) == "#" and self.before(number - 1) != "#" else number
        return None

    def used_in(self, first, begin):
        bracket, passed = self.around[first], []
        if self.before(begin) == "=" and begin > bracket + 3 and self.words[begin - 2] and (
                self.words[begin - 3] or self.texts[begin - 3] in "*&>") and bracket != NOWHERE:
            bracket = self.around[bracket]  # The default of an argument, as in f(const char *name = "a")
        while bracket not in self.users:
            passed.append(bracket)
            if user := self.user(bracket):
                self.users[bracket] = user
            else:
                bracket = self.around[bracket] if user == "" else NOWHERE
        self.users.update(dict.fromkeys(passed, self.users[bracket]))
        return self.users[bracket]

    def user(self, bracket):
        """What uses the text in this bracket: a name, "" if the bracket only groups, or None if nothing uses it."""
        last, sign, before = bracket - 1, self.texts[bracket], self.before(bracket)
        while before in BESIDE_ASM:
            last -= 1
            before = self.before(last + 1)
        if before in ASM or sign == "[":
            return before if sign == "(" else ""
        start, name = self.name_until(last)
        if sign == "{":
            if name:  # T{ "a" }, or the body of a class, a namespace or a function
                listed = self.before(start) == "," and self.around[bracket] != NOWHERE and not self.in_head(start)
                listed = listed or self.before(start) == "{" and self.before(self.around[bracket]) in ("=", "(", ",", "{", "return")
                return name if before != ")" and (listed or self.before(start) in BEFORE_VALUE) else None
            if before == ")":  # Of a type, as in (struct parcel){ "a" }, or of a function
                before = self.before(self.partner.get(last, 0))
            return "" if before in ("=", "(", ",", "{", "return", ":", "?") else None
        if name:  # Or the type in front of it: std::string name("a")
            return "" if name in CASTS else self.cpp and self.type_until(start - 1) or name
        return None if before == "]" or before in KEYWORDS and before not in BEFORE_VALUE else ""

    def in_head(self, number):
        """Whether this is the head of a class, as B in struct Box : A, B { }."""
        for at in range(number - 1, max(number - 60, NOWHERE), -1):
            if self.texts[at] in ("struct", "class", "union", "enum"):
                return True
            if self.texts[at] in (";", "{", "}", "(", ")", "\n"):
                break
        return False

    def type_until(self, number):
        """The type in front of a name. An if (a) can stand there too, or a macro on a line of its own."""
        same_line = self.texts[number] == ">" or "\n" not in self.code[self.ends[number]:self.starts[number + 1]]
        return self.name_until(number)[1] if same_line and self.texts[number] not in ")]" else ""

    def name_until(self, number):
        """Where the name begins that ends here, and the name, such as log.error, open()->log or table[]. What stands in the
        brackets is left out, and types go with theirs: make<T> is make. ("", if there is none.)"""
        best, name = (number, ""), ""
        for _ in range(20 if number >= 0 else 0):
            text, opening = self.texts[number], self.partner.get(number)
            if text == ">" and self.cpp:
                opening = self.template(number)
                if opening is None:
                    break
                number = opening - 1
            elif text in ")]" and opening is not None:
                if self.named(opening - 1) or self.before(opening) in (")", "]", ">"):
                    name = {")": "()", "]": "[]"}[text] + name.removeprefix("()")
                    number = opening - 1
                    continue
                if text == "]" or not (name or self.texts[opening + 1] == "*" and number - opening < 10):
                    break  # A lambda, a cast, or the brackets of an if
                name, number = "()" + name if name else "".join(self.texts[opening:number + 1]), opening
            if self.named(number):
                name = self.texts[number] + name
            elif self.texts[number] != "(":
                break
            if self.before(number) == "::" and not self.named(number - 2) and self.before(number - 1) != ">":
                name, number = "::" + name, number - 1
            best = number, name
            if self.before(number) not in (".", "->", "::"):
                break
            name, number = self.before(number) + name, number - 2
        return best

    def template(self, number):
        """The < that belongs to this >."""
        depth = 0
        for at in range(number, max(number - 60, NOWHERE), -1):
            text = self.texts[at]
            depth += (text == ">") - (text == "<")
            if text == self.before(at) == "&" and self.texts[at + 1] not in (">", ",", ")"):
                return None  # a < b && c > d
            if depth == 0 or text not in (">", "<", "::", ",", "*", "&", "0", ".", "(", ")", "[", "]") and not self.words[at]:
                return at if depth == 0 else None
