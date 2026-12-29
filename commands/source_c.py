"""Read C source text into facts for tracing, with no compiler, headers or build.

Every branch of every #if is read. A file is parsed once for each set of branches that can be
on together, so braces stay balanced. Macros defined in the project are expanded. The reader
never guesses past code it cannot follow: it records the place as unread and goes on.
"""

import bisect
import posixpath
import re
from array import array
from typing import NamedTuple


MAX_PASSES = 8
MAX_VARIANTS = 4
MAX_EXPANSION = 50_000
MAX_NESTED = 120         # macros inside macros
MAX_KEY = 200            # characters of a printed name
MAX_CONDITION = 300      # words in one #if
MAX_ARMS = 100           # earlier arms that one #elif still rules out
MAX_CASES = 100          # cases that fall through to one place
MAX_TRIES = 1_000        # ways tried to turn one #if on
MAX_SHOWN = 2_000        # characters of one expression that are kept
MAX_DEPTH = 150
MAX_RETRIES = 50        # statements in one function that do not parse
# Work one file may take, and more for each character. Real files need a small part of it.
WORK, WORK_EACH = 3_000_000, 60
MAX_COPIED, COPIED_EACH = 1_000_000, 4      # tokens that macros may add to one file
TEXTUAL = (".def", ".inc", ".tbl", ".x", ".c")

TOKEN = re.compile(
    r'(?P<space>(?:\s|\\\r?\n)+|//(?:\\\r?\n|[^\n])*|/\*.*?(?:\*/|\Z))'
    r'|(?P<string>(?:u8|[uUL])?"(?:\\.|[^"\\\n])*"?|(?:[uUL])?\'(?:\\.|[^\'\\\n])*\'?)'
    r'|(?P<word>(?:[^\W\d]|\$)[\w$]*)|(?P<number>\.?\d(?:[eEpP][+-]|[\w.])*)'
    r'|(?P<punct>\.\.\.|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[*/%+\-&|^]=|\#\#|[^\s\w])', re.S)
WORD = re.compile(r"(?:[^\W\d]|\$)[\w$]*\Z")
NAMES = re.compile(r"[^\W\d]\w*")
BASIC = frozenset("void char short int long float double signed unsigned _Bool bool _Complex __complex__ __int128 "
                  "__int128_t __uint128_t __signed__ __signed __builtin_va_list __auto_type _Float16 _Float32 "
                  "_Float64 _Float128 _Decimal32 _Decimal64 _Decimal128".split())
STORAGE = frozenset("typedef extern static auto register _Thread_local __thread thread_local inline __inline "
                    "__inline__ _Noreturn constexpr __extension__".split())
QUALIFIERS = frozenset("const volatile restrict __const __const__ __volatile__ __volatile __restrict __restrict__ "
                       "_Atomic".split())
ATTRIBUTES = frozenset("__attribute__ __attribute __declspec _Alignas alignas __asm__ __asm asm".split())
TAGGED = frozenset("struct union enum".split())
TYPEOF = frozenset("decltype typeof __typeof__ __typeof typeof_unqual".split())
SIZEOF = frozenset("sizeof _Alignof alignof __alignof__ __alignof".split())
STATEMENTS = frozenset("if else while do for switch case default goto return break continue".split())
KEYWORDS = BASIC | STORAGE | QUALIFIERS | ATTRIBUTES | TAGGED | TYPEOF | SIZEOF | STATEMENTS
TYPE_START = BASIC | STORAGE | QUALIFIERS | TAGGED | TYPEOF | {"__attribute__", "_Alignas", "alignas"}
NO_RETURN = frozenset("exit _exit _Exit abort longjmp siglongjmp __builtin_unreachable __builtin_trap "
                      "__assert_fail quick_exit unreachable".split())
# Conditions of the code inside them, unlike an earlier exit.
AROUND = frozenset(("if", "else", "case", "loop", "short-circuit"))
# Library functions, by what they do with the memory behind their pointers.
CLEARS = frozenset("memset bzero explicit_bzero __builtin_memset".split())
COPIES = frozenset("memcpy memmove strcpy strncpy strlcpy strcat strncat strlcat stpcpy sprintf snprintf vsprintf "
                   "vsnprintf __builtin_memcpy __builtin_memmove".split())
READERS = frozenset("printf fprintf dprintf syslog puts fputs perror strlen strnlen strcmp strncmp strcasecmp "
                    "strncasecmp memcmp strspn strcspn strdup strndup write send sendto fwrite strchr strrchr strstr "
                    "strcasestr strpbrk memchr memrchr atoi atol atoll atof".split())
PARSERS = frozenset("strtol strtoul strtoll strtoull strtod strtof strtold strtoimax strtoumax".split())
WRITERS = frozenset("read pread recv recvfrom recvmsg readv fread fgets gets getline scanf fscanf sscanf ioctl fcntl poll "
                    "stat fstat lstat time gettimeofday clock_gettime getsockopt getsockname getpeername accept readlink "
                    "getcwd qsort wait waitpid copy_from_user".split())
# Their result points into, or is, their first argument.
INTO = CLEARS | frozenset("memcpy memmove strcpy strncpy strcat strncat stpcpy strchr strrchr strstr strcasestr strpbrk "
                          "memchr memrchr rawmemchr strchrnul strtok index rindex __builtin_memcpy "
                          "__builtin_memmove".split())
OFFSETOF = frozenset(("offsetof", "__builtin_offsetof"))
ASSIGN = frozenset("= += -= *= /= %= &= |= ^= <<= >>=".split())
BINARY = {"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7,
          "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10}
LOGICAL = frozenset(("&&", "||", "==", "!=", "<", ">", "<=", ">=", "?"))
NEVER = ("__cplusplus", "__DOXYGEN__", "DOXYGEN", "S_SPLINT_S", "__CHECKER__")
OPERAND = frozenset("( [ ! ~ = == != < > <= >= && || + - * / % & | ^ ? : , += -= |= &= return".split())
CLOSE = {"(": ")", "[": "]", "{": "}"}
ESCAPES = re.compile(r"\\(.)", re.S)
CONVERSION = re.compile(r"%(?:%|[-+ #0']*(\*)?(?:\d+)?(?:\.(?:(\*)|\d+)?)?(?:hh|h|ll|l|j|z|t|L|q)?[a-zA-Z])")
KEY = re.compile(r"[\"']?([A-Za-z_][\w.\-]*)[\"']?\s*[:=]\s*[\"'\[(]?\s*\Z")
UNKNOWN = ("basic", "?")


class Unread(Exception):
    """This piece of code does not parse as C the reader knows."""


class TooMuch(Exception):
    """Reading this file takes more work than its size explains."""


class Meter:
    """Counts the work for one file, so that no file can hold up a whole project."""

    __slots__ = ("left",)

    def __init__(self, size):
        self.left = WORK + WORK_EACH * size

    def spend(self, amount=1):
        self.left -= amount
        if self.left < 0:
            raise TooMuch


# Tokens are (text, line, start, end, macro). A token from a macro has the place of its use.


class Macro:
    __slots__ = ("name", "params", "variadic", "body", "path", "line", "when", "number")

    def __init__(self, name, params, variadic, body, path, line, when):
        self.name, self.params, self.variadic, self.body = name, params, variadic, body
        self.path, self.line, self.when = path, line, when
        self.number = None      # its place among all definitions of the project

    def drops(self):
        """Whether this macro leaves out something that it gets."""
        return bool(self.params) and not set(self.params) <= {token[0] for token in self.body}

    def shape(self):
        return self.params is None, len(self.params or ()), self.variadic, tuple(token[0] for token in self.body)


# ---------------------------------------------------------------- #if conditions

# A condition is a constant, an atom, or not/and/or over them. Atoms are "D:NAME" for
# defined(NAME), "NAME" for its value, or the text of a comparison. A name that changed inside
# a branch that tests it is another atom from there on: "NAME", a NUL and a number.


def condition(words):
    if len(words) > MAX_CONDITION:
        return ("atom", " ".join(words))
    position = 0

    def peek():
        return words[position] if position < len(words) else ""

    def either():
        nonlocal position
        left = both()
        while peek() == "||":
            position += 1
            left = ("or", left, both())
        return left

    def both():
        nonlocal position
        left = one()
        while peek() == "&&":
            position += 1
            left = ("and", left, one())
        return left

    def one():
        nonlocal position
        start = position
        if peek() == "!":
            position += 1
            return ("not", one())
        if peek() == "(":
            position += 1
            inner = either()
            if peek() == ")":
                position += 1
                if peek() in ("&&", "||", ")", ""):
                    return inner
            position = start
        depth = 0
        while position < len(words) and (depth or peek() not in ("&&", "||", ")")):
            depth += {"(": 1, ")": -1}.get(peek(), 0)
            position += 1
        part = words[start:position]
        if part and part[0] == "defined":
            name = [word for word in part[1:] if word not in "()"]
            if name and name[0] in NEVER:
                return False
            return ("atom", "D:" + "".join(name))
        if len(part) == 1 and part[0][0].isdigit():
            return bool(number(part[0]))
        if len(part) == 1 and part[0] in NEVER:
            return False
        return ("atom", " ".join(part))

    return either()


def words(text):
    return [found.group() for found in TOKEN.finditer(text) if found.lastgroup != "space"]


def number(text):
    try:
        return int(text.rstrip("uUlL"), 0)
    except ValueError:
        text = text.rstrip("uUlL")
        return int(text, 8) if text.isdigit() and set(text) <= set("01234567") else None


def truth(tree, known):
    if type(tree) is bool:
        return tree
    if tree[0] == "atom":
        name = tree[1]
        value = known.get(name)
        if value is None and known.get("D:" + name) is False and named(name):
            return False
        return value
    if tree[0] == "not":
        value = truth(tree[1], known)
        return None if value is None else not value
    left, right = truth(tree[1], known), truth(tree[2], known)
    stop = tree[0] == "or"
    if left is stop or right is stop:
        return stop
    return None if left is None or right is None else not stop


def named(atom):
    """Whether an atom is the value of one name."""
    return WORD.match(atom.partition("\0")[0])


def names_in(tree):
    """The names that a condition tests."""
    found, queue = set(), [tree]
    while queue:
        tree = queue.pop()
        if type(tree) is tuple:
            if tree[0] == "atom":
                found.update(NAMES.findall(tree[1].partition("\0")[0].removeprefix("D:")))
            else:
                queue += tree[1:]
    return found


def holds(when, known):
    """Whether every part of a branch's condition is on. Undecided parts count as off."""
    return all((truth(tree, known) or False) is want for tree, want, _ in when)


def without(tree, name):
    """The condition as it stands before `name` is defined."""
    if type(tree) is bool:
        return tree
    if tree[0] == "atom":
        return False if tree[1] == "D:" + name else tree
    return (tree[0], *(without(part, name) for part in tree[1:]))


def reach(when, known, meter=None):
    """Extend `known` so that a branch is on. Return None only if nothing can turn it on.

    If there are too many ways to try, `known` comes back as it was.
    """
    goals = None
    for tree, want, _ in reversed(when):
        goals = (tree, want), goals
    left, open_ways = MAX_TRIES + 4 * len(when), [(goals, known)]
    while open_ways:
        goals, now = open_ways.pop()
        while goals:
            left -= 1
            if meter:
                meter.spend(4)
            if left < 0:
                return known
            (tree, want), goals = goals
            value = truth(tree, now)
            if value is not None:
                if value is not want:
                    break
            elif tree[0] == "atom":
                now = {**now, tree[1]: want}
                if want and named(tree[1]):
                    now["D:" + tree[1]] = True
            elif tree[0] == "not":
                goals = (tree[1], not want), goals
            elif (tree[0] == "and") is want:
                goals = (tree[1], want), ((tree[2], want), goals)
            else:
                open_ways.append((((tree[2], want), goals), now))
                goals = (tree[1], want), goals
        else:
            return now
    return None


def assignments(branches, meter):
    """Choose branch sets that together turn on every branch that can be on."""
    left = [when for when in branches if reach(when, {}, meter) is not None]
    dead = set(branches) - set(left)
    chosen = []
    while left and len(chosen) < MAX_PASSES:
        known = {}
        for when in left:
            known = reach(when, known, meter) or known
        chosen.append(known)
        left = [when for when in left if not holds(when, known)]
    return chosen or [{}], len(left), dead


def when_text(when):
    return [text for _, _, text in when]


# ---------------------------------------------------------------- lexing


class Places:
    """Where the tokens of a file are, in a few bytes for each."""

    __slots__ = ("text", "lines", "starts", "ends")

    def __init__(self, text):
        self.text = text
        self.lines, self.starts, self.ends = array("I"), array("I"), array("I")

    def add(self, tokens):
        first = len(self.lines)
        self.lines.extend([token[1] for token in tokens])
        self.starts.extend([token[2] for token in tokens])
        self.ends.extend([token[3] for token in tokens])
        return Tokens(self, first, len(self.lines))

    def __getstate__(self):
        return self.lines, self.starts, self.ends

    def __setstate__(self, state):
        self.lines, self.starts, self.ends = state


class Tokens:
    """A list of tokens that is made anew whenever somebody looks at it. As tuples they take ten times the memory."""

    __slots__ = ("places", "first", "last")

    def __init__(self, places, first, last):
        self.places, self.first, self.last = places, first, last

    def __len__(self):
        return self.last - self.first

    def __iter__(self):
        return iter(self[:])

    def __getitem__(self, index):
        places, text = self.places, self.places.text
        if type(index) is slice:
            first, last, step = index.indices(len(self))
            assert step == 1
            here = slice(self.first + first, self.first + max(first, last))
            return [(text[start:end], line, start, end, None)
                    for line, start, end in zip(places.lines[here], places.starts[here], places.ends[here])]
        at = (self.last if index < 0 else self.first) + index
        if not self.first <= at < self.last:
            raise IndexError(index)
        start, end = places.starts[at], places.ends[at]
        return text[start:end], places.lines[at], start, end, None


class Source:
    """One file as segments of tokens, each under its #if condition."""

    def __init__(self, path, text):
        self.path, self.text = path, text
        self.items = []         # (kind, value, when, offset)
        self.macros = []
        self.includes = []      # (name, quoted, line, #if condition)
        self.typedefs = set()
        self.defined = set()    # names that look like function definitions
        self.declared = set()   # and those that look like prototypes
        self.meter = Meter(len(text))
        self.read_in = set()    # files read in place
        self.copied = 0         # tokens that macros added so far
        self.tests = {}         # name -> first line of an #if that asks for it
        self.undefs = set()
        self.failed = False
        self.changed, self.clock = {}, 0    # name -> when an earlier line last defined or undefined it
        try:
            self._lex()
            self._typedefs()
        except TooMuch:
            self.failed = True
            self.items, self.macros, self.includes = [], [], []
        self.starts = [item[3] for item in self.items]
        self.ends = None
        self.places = Places(text)
        self.items = [(kind, self.places.add(value) if kind == "text" else value, when, start)
                      for kind, value, when, start in self.items]

    def __getstate__(self):
        """Everything but the text. Whoever gets this has it, and gives it to `attach`."""
        return dict(self.__dict__, text=None)

    def attach(self, text):
        self.text = self.places.text = text

    def _lex(self):
        text, line, fresh, tokens, stack = self.text, 1, True, [], []
        when, position = (), 0
        match = TOKEN.match
        size = len(text)

        def flush():
            nonlocal tokens
            if tokens:
                self.items.append(("text", tokens, when, tokens[0][2]))
                tokens = []

        while position < size:
            found = match(text, position)
            kind, word, start = found.lastgroup, found.group(), position
            position = found.end()
            if kind == "space":
                breaks = word.count("\n")
                line += breaks
                # A comment keeps the line; only a real newline outside one starts a directive.
                if breaks and (word[0] not in "/" or word.startswith("//")):
                    fresh = fresh or "\n" in re.sub(r"\\\r?\n", "", word)
                continue
            if word == "#" and fresh:
                flush()
                at, words = line, []
                while position < size:
                    found = match(text, position)
                    word = found.group()
                    if found.lastgroup == "space":
                        plain = re.sub(r"\\\r?\n", "", word) if word[0] != "/" else ""
                        if "\n" in plain:
                            break
                        line += word.count("\n")
                    else:
                        words.append((word, at, position, found.end(), None))
                    position = found.end()
                when = self._directive(words, at, start, position, when, stack)
                fresh = True
                continue
            fresh = False
            tokens.append((word, line, start, position, None))
            if kind == "string":
                line += word.count("\n")
        flush()

    def _directive(self, words, line, start, end, when, stack):
        name = words[0][0] if words else ""
        rest = words[1:]
        self.meter.spend(1 + len(words) + (len(when) + len(stack)) // 2)
        text = " ".join(self.text[rest[0][2]:end].split()) if rest else ""
        text = re.sub(r"/\*.*?(?:\*/|\Z)|//.*", "", text.replace("\\ ", "")).strip()
        if name in ("if", "ifdef", "ifndef"):
            if name == "if":
                tree = condition([word[0] for word in rest])
            else:
                tree = condition(["defined", *[word[0] for word in rest[:1]]])
            asks = names_in(tree)
            for word in asks:
                self.tests.setdefault(word, line)
            tree = self._now(tree, stack)
            named = [word for word in rest if word[0] not in "()"]
            # A guard can stand inside an #if, but only before any code of the file.
            outer = not stack or not self.macros and all(item[0] == "include" for item in self.items)
            guard = outer and (name == "ifndef" and self._guard(rest, end) or name == "if" and len(named) == 3 and (
                [word[0] for word in named[:2]] == ["!", "defined"] and self._guard(named[2:], end)))
            want = name != "ifndef"
            shown = text if name == "if" else f"{'' if want else '!'}defined({text})"
            entry = {"outer": when, "before": [], "guard": guard, "asks": set() if guard else asks, "from": self.clock}
            stack.append(entry)
            if guard:
                return when
            entry["before"].append((tree, want, shown))
            return when + ((tree, want, shown),)
        if name in ("elif", "elifdef", "elifndef", "else") and stack:
            entry = stack[-1]
            entry["from"] = self.clock
            past = tuple((tree, not want, f"!({shown})") for tree, want, shown in entry["before"][-MAX_ARMS:])
            self.meter.spend(len(past) * 4)
            if entry["guard"]:
                past = ((False, True, "else of an include guard"),)
            if name == "else":
                return entry["outer"] + past
            words = [word[0] for word in rest]
            tree = condition(words if name == "elif" else ["defined", *words[:1]])
            for word in names_in(tree):
                self.tests.setdefault(word, line)
                entry["asks"].add(word)
            tree = self._now(tree, stack)
            want = name != "elifndef"
            entry["before"].append((tree, want, text))
            return entry["outer"] + past + ((tree, want, text),)
        if name == "endif" and stack:
            return stack.pop()["outer"]
        if name == "define" and rest:
            self._define(rest, line, start, when)
        elif name == "undef" and rest:
            self.items.append(("undef", rest[0][0], when, start))
            self.undefs.add(rest[0][0])
            self._change(rest[0][0])
        elif name in ("include", "include_next", "import") and rest:
            if rest[0][0].startswith('"'):
                target, quoted = rest[0][0].strip('"'), True
            else:
                target, quoted = "".join(word[0] for word in rest).strip("<>"), False
            self.includes.append((target, quoted, line, when))
            for name in {name for entry in stack for name in entry["asks"]}:
                self._change(name)      # the file can define what the #if around it asks for
            self.items.append(("include", (target, line, start, end), when, start))
        return when

    def _guard(self, rest, end):
        """Whether the next line only defines the name that this #if asks for."""
        words = []
        while end < len(self.text) and len(words) < 5:
            found = TOKEN.match(self.text, end)
            end = found.end()
            if found.lastgroup != "space":
                words.append(found.group())
            elif len(words) > 2 and "\n" in found.group() and found.group()[0] not in "/\\":
                break
        return bool(rest) and words[:3] == ["#", "define", rest[0][0]] and words[3:] in ([], ["1"])

    def _define(self, rest, line, start, when):
        name, params, variadic, body = rest[0], None, False, rest[1:]
        if body and body[0][0] == "(" and body[0][2] == name[3]:
            params, index = [], 1
            while index < len(body) and body[index][0] != ")":
                word = body[index][0]
                if word == "...":
                    variadic = True
                    if body[index - 1][0] in "(,":
                        params.append("__VA_ARGS__")
                elif word != ",":
                    params.append(word)
                index += 1
            body = body[index + 1:]
        macro = Macro(name[0], params, variadic, body, self.path, line, when)
        self.macros.append(macro)
        self.items.append(("define", macro, when, start))
        self._change(name[0])

    def _change(self, name):
        self.changed[name] = self.clock
        self.clock += 1

    def _now(self, tree, stack):
        """Tell a name apart from itself before a line inside the same branch changed it."""
        if type(tree) is bool:
            return tree
        if tree[0] != "atom":
            return (tree[0], *(self._now(part, stack) for part in tree[1:]))
        times = [self.changed[name] for name in names_in(tree) if name in self.changed and
                 any(name in entry["asks"] and self.changed[name] >= entry["from"] for entry in stack)]
        return ("atom", f"{tree[1]}\0{max(times)}") if times else tree

    def _typedefs(self):
        for kind, tokens, _, _ in self.items:
            if kind != "text":
                continue
            ends = group_ends(tokens)
            for index, token in enumerate(tokens):
                if token[0] == "(" and index > 1 and defines(tokens, index - 1, ends[index]):
                    self.defined.add(tokens[index - 1][0])
                elif (token[0] == "(" and index > 1 and ends[index] < len(tokens) and tokens[ends[index]][0] in (";", "__attribute__")
                      and WORD.match(tokens[index - 1][0]) and tokens[index - 2][0] not in STATEMENTS
                      and (tokens[index - 2][0] == "*" or WORD.match(tokens[index - 2][0]))):
                    self.declared.add(tokens[index - 1][0])
                if token[0] != "typedef":
                    continue
                depth, last = 0, None
                for step in range(index + 1, len(tokens)):
                    word = tokens[step][0]
                    self.meter.spend()
                    if word == "typedef":
                        break
                    if word in "([{":
                        if word == "(" and depth == 0 and tokens[step + 1:step + 2] and tokens[step + 1][0] == "*":
                            last = next((t[0] for t in tokens[step + 1:step + 4] if WORD.match(t[0])), last)
                            self.typedefs.add(last)
                        depth += 1
                    elif word in ")]}":
                        depth -= 1
                    elif depth == 0 and word in ";,":
                        if last:
                            self.typedefs.add(last)
                        if word == ";":
                            break
                    elif depth == 0 and WORD.match(word):
                        last = word

    def find(self, word):
        """Every token that is this word: (tokens around it, its place in them, #if condition)."""
        places, at = self.places, self.text.find(word)
        while at >= 0 and word:
            number = bisect.bisect_left(places.starts, at)
            if number < len(places.starts) and places.starts[number] == at and places.ends[number] == at + len(word):
                _, tokens, when, _ = self.items[bisect.bisect_right(self.starts, at) - 1]
                yield tokens, number - tokens.first, when
            at = self.text.find(word, at + 1)

    def when(self, offset):
        """The #if condition at a place in the file."""
        index = bisect.bisect_right(self.starts, offset) - 1
        return self.items[index][2] if index >= 0 else ()

    def when_line(self, line):
        """The #if condition of the code on a line."""
        if self.ends is None:
            self.ends = [found.start() for found in re.finditer(r"\n", self.text)]
        return self.when(self.ends[line - 1] if 0 < line <= len(self.ends) else len(self.text))

    def snippet(self, start, end):
        text = self.text[start:end]
        text = re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)
        return " ".join(text.replace("\\\n", " ").replace("\\\r\n", " ").split())


def group_end(tokens, index):
    """The position after the parenthesis that closes the one at `index`."""
    depth = 0
    for step in range(index, len(tokens)):
        word = tokens[step][0]
        if word == "(":
            depth += 1
        elif word == ")":
            depth -= 1
            if depth == 0:
                return step + 1
        elif word in ("{", ";") and depth:
            break
    return len(tokens)


def group_ends(tokens):
    """The same for every opening parenthesis at once."""
    ends, open_ = {}, []
    for step, token in enumerate(tokens):
        word = token[0]
        if word == "(":
            open_.append(step)
        elif word == ")":
            if open_:
                ends[open_.pop()] = step + 1
        elif word in ("{", ";"):
            ends.update(dict.fromkeys(open_, len(tokens)))
            open_ = []
    ends.update(dict.fromkeys(open_, len(tokens)))
    return ends


def defines(tokens, index, end):
    """Whether NAME(...) at `index` is a function's own definition or prototype, not a use."""
    before = tokens[index - 1][0] if index else ""
    after = tokens[end][0] if end < len(tokens) else ""
    typed = bool(WORD.match(before)) and before not in STATEMENTS
    return after == "{" and (typed or before == "*") and bool(WORD.match(tokens[index][0]))


# ---------------------------------------------------------------- macro expansion


class Expander:
    """Turn one file into one token stream, for one set of branches."""

    def __init__(self, source, known, lookup, resolve, variant):
        self.source, self.known, self.lookup, self.resolve = source, known, lookup, resolve
        self.variant = variant
        self.local = {}
        self.several = {}       # macro use offset -> number of different definitions
        self.used = {}          # macro use offset -> definitions it used, nested ones included
        self.unexpanded = []    # (line, name)
        self.stuck = set()      # lines of those uses
        self.inlined = set()    # (path of a file read in place, line of its #include)
        self.replaced = set()   # lines where a macro took all its arguments
        self.meter = source.meter
        self.most = MAX_COPIED + COPIED_EACH * len(source.text)
        self.cost = self.level = 0

    def stream(self):
        out, pending = [], []
        depth = 0
        self._items(self.source, out, pending, depth, None, 0)
        self._flush(out, pending)
        return out

    def _flush(self, out, pending):
        if pending:
            out.extend(self.expand(pending, frozenset()))
            pending.clear()

    def _items(self, source, out, pending, depth, place, nested):
        for kind, value, when, _ in source.items:
            if when and not holds(when, self.known):
                continue
            if kind == "text":
                for token in value:
                    if token[0] == "{":
                        depth += 1
                    elif token[0] == "}":
                        depth -= 1
                pending.extend(value if place is None else [(token[0], *place) for token in value])
            elif kind == "define":
                self._flush(out, pending)
                self.local[value.name] = value
            elif kind == "undef":
                self._flush(out, pending)
                self.local[value] = None
            elif nested < 4:
                name, line, start, end = value
                if depth <= 0 and not name.endswith(TEXTUAL):
                    continue
                target = self.resolve(source.path, name)
                if target is not None and target is not self.source:
                    here = place or (line, start, end, f'#include "{name}"')
                    if target.path not in self.source.read_in:
                        self.source.read_in.add(target.path)
                        self.meter.left += WORK_EACH * len(target.text)
                        self.most += COPIED_EACH * len(target.text)
                    self.meter.spend(len(target.text))
                    self.inlined.add((target.path, here[0]))
                    self._items(target, out, pending, depth, here, nested + 1)
        return depth

    def find(self, name, place, member=False):
        if name in self.local:
            return self.local[name]
        # A field such as p->close is not the close() macro of a header that this file never includes.
        choices = self.lookup(name, member)
        if not choices:
            return None
        live = [macro for macro in choices
                if macro is None or not macro.when or reach(macro.when, self.known) is not None]
        if len(live) > 1:
            self.several[place] = max(self.several.get(place, 0), len(live))
        return live[min(self.variant, len(live) - 1)] if live else None

    def expand(self, tokens, hidden):
        self.level += 1
        try:
            return self._expand(tokens, hidden)
        finally:
            self.level -= 1

    def _expand(self, tokens, hidden):
        out, index, size = [], 0, len(tokens)
        self.meter.spend(size)
        while index < size:
            token = tokens[index]
            word = token[0]
            first = word[0]
            if not (first.isalpha() or first in "_$") or word in KEYWORDS or word in hidden or word[-1] in "\"'":
                out.append(token)
                index += 1
                continue
            end = index + 1
            macro = self.find(word, token[2], bool(out) and out[-1][0] in (".", "->"))
            if macro is not None and token[4] is None and self._declares(self.meter, tokens, index, macro):
                macro = None
            if macro is None:
                out.append(token)
                index += 1
                continue
            if macro.params is None:
                body, args = macro.body, None
            else:
                if end >= size or tokens[end][0] != "(":
                    out.append(token)
                    index += 1
                    continue
                start = end
                args, end = self._arguments(tokens, end, macro)
                if args is None:
                    self._stuck(token, tokens[group_end(tokens, start) - 1])
                    out.append(token)
                    index += 1
                    continue
                body = macro.body
            self.used.setdefault(token[2], set()).add(macro.number)
            if self.level == 1:
                self.cost = 0       # each use in the source has its own allowance
            place = (token[1], token[2], max(token[3], tokens[end - 1][3]), token[4] or word)
            self.cost += len(body)
            if self.cost > MAX_EXPANSION or len(hidden) > MAX_NESTED or self.source.copied > self.most:
                self._stuck(token, tokens[end - 1])
                out.append(token)
                index += 1
                continue
            if args is not None and not body and (out[-1][0] in OPERAND if out else end < size and
                                                  tokens[end][0] in LOGICAL):
                # An empty stand-in for a hook where a value is needed. Keep it as a call.
                out.append(token)
                index += 1
                continue
            result = self._substitute(macro, body, args, place, hidden)
            self.cost += len(result)
            self.source.copied += len(result)
            if self.cost > MAX_EXPANSION:
                self._stuck(token, tokens[end - 1])
                out.append(token)
                index += 1
                continue
            if args and self.level == 1 and token[4] is None and self.several.get(token[2], 0) <= MAX_VARIANTS:
                self.replaced.update(range(token[1], tokens[end - 1][1] + 1))
            result = self.expand(result, hidden | {word})
            # A macro that expands to a function-like macro's name takes its arguments from here.
            if result and end < size and tokens[end][0] == "(" and WORD.match(result[-1][0]):
                last = self.find(result[-1][0], token[2]) if result[-1][0] not in hidden | {word} else None
                if last is not None and last.params is not None:
                    out.extend(result[:-1])
                    tokens = [result[-1], *tokens[end:]]
                    index, size = 0, len(tokens)
                    self.meter.spend(size)
                    continue
            out.extend(result)
            index = end
        return out

    def _stuck(self, token, last):
        """Note a macro use that stays as it is, so what it does with its arguments is not known."""
        self.unexpanded.append((token[1], token[0]))
        self.stuck.update(range(token[1], last[1] + 1))

    @staticmethod
    def _declares(meter, tokens, index, macro):
        """Whether this is a function or variable that shares its name with a macro for other builds."""
        if index == 0 or index + 1 >= len(tokens):
            return False
        before, after = tokens[index - 1][0], tokens[index + 1][0]
        if macro.params is not None:
            if after != "(":
                return False
            end = group_end(tokens, index + 1)
            meter.spend(end - index)
            if defines(tokens, index, end):
                return True
            after = tokens[end][0] if end < len(tokens) else ""
            inside = [token[0] for token in tokens[index + 2:end - 1]]
            if len(inside) == 1 and WORD.match(inside[0]):
                # One plain name is no parameter list, so the macro makes up a field's name.
                if inside[0] not in KEYWORDS and not inside[0].endswith("_t"):
                    return False
            return bool(WORD.match(before)) and before not in STATEMENTS and after == ";"
        value = bool(macro.body) and (macro.body[0][0][0].isdigit() or macro.body[0][0] == "(")
        return value and after in (";", "=", ",", "[") and bool(WORD.match(before)) and before not in STATEMENTS

    def _arguments(self, tokens, index, macro):
        args, current, depth = [], [], 0
        limit = len(macro.params)
        while index < len(tokens):
            token = tokens[index]
            word = token[0]
            self.meter.spend()
            if word == "(":
                depth += 1
                if depth > 1:
                    current.append(token)
            elif word == ")":
                depth -= 1
                if depth == 0:
                    if current or args or limit:
                        args.append(current)
                    if macro.variadic and len(args) == limit - 1:
                        args.append([])
                    return (args, index + 1) if len(args) == limit else (None, index)
                current.append(token)
            elif word == "," and depth == 1 and not (macro.variadic and len(args) == limit - 1):
                args.append(current)
                current = []
            else:
                current.append(token)
            index += 1
        return None, index

    def _substitute(self, macro, body, args, place, hidden):
        named = dict(zip(macro.params, args)) if args is not None else {}
        ready = {}
        out, index = [], 0
        while index < len(body) and len(out) <= MAX_EXPANSION:
            word = body[index][0]
            following = body[index + 1][0] if index + 1 < len(body) else ""
            if word == "#" and following in named:
                text = " ".join(token[0] for token in named[following])
                text = re.sub(r" ?(->|\.|\(|\)|\[|\]) ?", r"\1", text)
                out.append(('"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"', *place))
                index += 2
                continue
            if following == "##":
                parts = list(named.get(word, [body[index]]))
                while index + 1 < len(body) and body[index + 1][0] == "##":
                    right = body[index + 2:index + 3]
                    right = list(named.get(right[0][0], right)) if right else []
                    if parts and right and parts[-1][0] != ",":
                        parts[-1:] = [(parts[-1][0] + right[0][0], *place)]
                        parts += right[1:]
                    else:
                        parts += right
                    index += 2
                out += [(token[0], *place) for token in parts]
                index += 1
                continue
            if word in named:
                if word not in ready:
                    ready[word] = self.expand(named[word], hidden)
                # A macro argument keeps its own place, unless the whole use is inside a macro.
                out += [(token[0], *place) for token in ready[word]]
            else:
                out.append((word, *place))
            index += 1
        return out


# ---------------------------------------------------------------- facts


class Access:
    """One use of a field or variable. `chain` is a root and the steps from it."""

    __slots__ = ("kind", "op", "step", "chain", "line", "last", "offset", "macro", "guards", "run", "callee", "arg",
                 "value", "when")

    def __init__(self, kind, chain, line, macro, guards, run, when, **more):
        self.kind, self.chain, self.line, self.macro = kind, chain, line, macro
        self.guards, self.run, self.when = guards, run, when
        self.op = self.step = self.callee = self.arg = self.value = self.offset = None
        self.last = line        # the last line of a macro use that covers several
        for name, value in more.items():
            setattr(self, name, value)


class Call:
    __slots__ = ("name", "chain", "args", "texts", "line", "last", "macro", "guards", "run", "when")

    def __init__(self, name, chain, args, texts, line, macro, guards, run, when):
        self.name, self.chain, self.args, self.texts = name, chain, args, texts
        self.line, self.macro, self.guards, self.run, self.when = line, macro, guards, run, when
        self.last = line


class Exit(NamedTuple):
    """One statement that leaves the code after it out."""

    kind: str
    line: int
    guards: tuple           # only the conditions around it
    label: str | None       # where a goto goes
    owner: int              # the guard of the loop or switch that a break or continue leaves, or -1
    when: tuple             # the #if conditions around it


class Leaving(NamedTuple):
    """The exits inside one statement: `first` to `end` in Function.exits. Guards from `base` on are inside it."""

    text: str
    first: int
    end: int
    base: int
    before: int | None      # an earlier guard of this kind, straight before this one


class Join:
    """A label, or a case inside a block of its switch: a jump arrives here around the code above."""

    __slots__ = ("number", "gotos", "passed", "ways")

    def __init__(self, number, gotos):
        self.number, self.gotos = number, gotos
        self.passed = None      # guards that every jump to it has passed, or None without a jump
        self.ways = {}          # the loops around a jump to it -> the last join before one of those jumps


class Function:
    def __init__(self, name, path, line):
        self.name, self.path, self.line, self.end = name, path, line, line
        self.static = False
        self.private = False        # whether it is static in every build, as far as its own line says
        self.type = None            # return type
        self.params = 0
        self.variables = []         # (name, type, parameter index or None, line)
        self.assigns = {}           # variable index -> [(values, text, line, reads, guards)]
        self.accesses, self.calls, self.returns = [], [], []
        self.guards = []            # (kind, text, line, reads, #if conditions it depends on, Leaving or None)
        self.exits = []             # Exit, in the order of the text
        self.joins = []             # Join, in the order of the text
        self.labels = {}            # name -> {"line", "run", "falls", "at", "gotos": [(line, guards, run)]}
        self.spans = []             # (first, end) of the exits in each loop
        self.ways = {}              # name of a label -> way() to it
        self.again = {}             # a loop that a jump enters -> the last join in it
        self.reach = {}             # guard -> the first join that a jump reaches without passing it
        self.keys = []              # (key, chain, line, when)
        self.stores = []            # (chain, values, line)
        self.sets = []              # (chain inside a local, text, line)
        self.casts = []             # (pointer type, value or None, line)
        self.runs = 0
        self.when = ()
        self.unread = []            # lines

    def joined(self, guards):
        """The last join before a place, or -1. Every list of guards starts with it."""
        return guards[0] if guards and self.guards[guards[0]][0] == "join" else -1

    def lands(self, name, first, last, guards):
        """Whether a label has a guard number in this range, in a block that a place with these guards is in too."""
        label = self.labels.get(name) or {}
        return first <= (label.get("number") or -1) <= last and all(guard in guards for guard in label["held"])

    def leaves(self, exit, base, end):
        """Whether an exit leaves the statement with these guards. A goto into another arm of it counts too."""
        return exit.owner < base and not (exit.kind == "goto" and self.lands(exit.label, base, end, exit.guards))

    def way(self, guards):
        """Which exits come before a place. Return (start, last): those from `start` on, and those up to `last`.

        If only gotos lead to the label above it, the code between the last of them and the label does not count.
        """
        name = next((self.guards[n][1] for n in reversed(guards) if self.guards[n][0] == "label"), None)
        if name is None or name in self.ways:
            return self.ways.get(name, (0, -1))
        jumped = {}
        for place, exit in enumerate(self.exits):
            if exit.kind == "goto":
                jumped[exit.label] = place
        known, last, seen = name, jumped.get(None, -1), set()
        while known is not None and known not in seen:
            seen.add(known)
            last, start = max(last, jumped.get(known, -1)), self.labels[known]["at"]
            if not self.labels[known]["falls"]:
                break
            known = self.labels[known]["above"]
        else:
            start = 0
        # A loop around the goto, also one made of gotos, can come to all of its exits before it.
        loops = self.spans + [(info["at"], jumped[label] + 1) for label, info in self.labels.items()
                              if label in jumped and info["line"]]
        more = True
        while more:
            end = max([last, *(end - 1 for first, end in loops if first <= last < end)])
            more, last = end > last, end
        self.ways[name] = start, last
        return start, last

    def jumps(self, guards):
        """What passes() has to know about the way to a place: the last join before it, and the loops around it."""
        return self.joined(guards), tuple(number for number in guards if number in self.again)

    def passes(self, number, way):
        """Whether every way to a place passes this guard. No jump may go around it. `way` is what jumps() says of the place."""
        def last(way):
            # A jump into a loop comes to the start of the loop too. It passes the guards inside, but not those outside.
            return max([way[0], *(self.again[loop] for loop in way[1] if loop > number)])

        if number not in self.reach:
            reach, more = float("inf"), True
            while more:
                more = False
                for join in self.joins:
                    if number < join.number < reach and join.passed is not None and (
                            number not in join.passed or any(last((joined, loops)) >= reach for loops, joined in join.ways.items())):
                        reach, more = join.number, True
                        break
            self.reach[number] = reach
        return last(way) < self.reach[number]


class Variable:
    __slots__ = ("name", "type", "path", "line", "static", "extern", "values", "when", "init", "given")

    def __init__(self, name, type_, path, line, static, extern, values, when, init, given=False):
        self.name, self.type, self.path, self.line = name, type_, path, line
        self.static, self.extern, self.values, self.when, self.init = static, extern, values, when, init
        self.given = given      # whether it has an initializer


class Facts:
    """What one file says. Plain data, joined with the other files later."""

    def __init__(self, path):
        self.path = path
        self.structs = {}       # tag key -> {"name", "kind", "path", "line", "fields": {name: (type, line, when)}}
        self.enums = {}
        self.typedefs = {}      # name -> type
        self.variables = []
        self.prototypes = {}    # name -> (type, line, static)
        self.functions = []
        self.outside = None     # accesses in file-scope initializers of one reading
        self.outsides = []      # the same, of every reading
        self.unread = []        # (line, why)
        self.lost = []          # (first line, last line) of each unread piece
        self.unexpanded = []
        self.named = set()      # (name, line) of everything declared
        self.used = set()       # number of every macro definition that was expanded
        self.stuck = set()
        self.inlined = set()
        self.replaced = set()
        self.offsets = {}       # (type, steps, line) of each offsetof
        self.missed_branches = 0
        self.dead = set()       # #if conditions that nothing can turn on
        self.over = False       # reading stopped early, because it took too much work


# ---------------------------------------------------------------- parsing


class Parser:
    def __init__(self, source, tokens, typedefs, facts, fresh=None):
        self.source, self.t, self.typedefs, self.facts = source, tokens, typedefs, facts
        self.fresh = fresh      # (start, end) spans worth reading again, or None for everything
        self.i, self.n = 0, len(tokens)
        self.function = None
        self.nameless = {}      # name of a struct with no tag -> token numbers that got it
        self.depth = 0
        self.meter = source.meter

    # -- token helpers

    def word(self, ahead=0):
        index = self.i + ahead
        return self.t[index][0] if index < self.n else ""

    def need(self, word):
        if self.word() != word:
            raise Unread(word)
        self.i += 1

    def take(self, word):
        if self.word() == word:
            self.i += 1
            return True
        return False

    def name(self, ahead=0):
        word = self.word(ahead)
        return word if word and WORD.match(word) and word not in KEYWORDS else None

    def skip_group(self):
        """Move past one bracketed group."""
        depth = 0
        while self.i < self.n:
            word = self.t[self.i][0]
            self.i += 1
            self.meter.spend()
            if word in ("(", "[", "{"):
                depth += 1
            elif word in (")", "]", "}"):
                depth -= 1
                if depth <= 0:
                    return
        raise Unread("end")

    def attributes(self):
        while True:
            word = self.word()
            if word in ATTRIBUTES:
                self.i += 1
                while self.word() in QUALIFIERS or self.word() in ("goto", "inline"):
                    self.i += 1
                if self.word() == "(":
                    self.skip_group()
            elif word == "[" and self.word(1) == "[":
                self.skip_group()
            else:
                return

    def text(self, first, last):
        """The source text of tokens first..last-1, as written where possible."""
        if first >= last or first >= self.n:
            return ""
        start, end = self.t[first], self.t[min(last, self.n) - 1]
        before = self.t[first - 1] if first else None
        inside = start[4] and before and before[4] and before[2] == start[2]
        if inside or start[2] > end[2]:
            return re.sub(r" ?(->|\.|\[|\]|\)|;|,|\+\+|--) ?", r"\1", " ".join(token[0] for token in self.t[first:min(last, first + MAX_SHOWN)])
                          ).replace("( ", "(").replace(",", ", ").replace("! ", "!").strip()
        self.meter.spend(min(end[3] - start[2], MAX_SHOWN) // 20)
        return self.source.snippet(start[2], min(end[3], start[2] + MAX_SHOWN))

    # -- declarations

    def specifiers(self):
        """Return (type, flags) or raise. The type is (base, ()) until a declarator adds to it."""
        base, flags, basic = None, set(), []
        self.meter.spend(2)
        while self.i < self.n:
            word = self.word()
            if word in STORAGE:
                flags.add(word)
                self.i += 1
            elif word in QUALIFIERS:
                self.i += 1
                if word == "_Atomic" and self.word() == "(":
                    self.i += 1
                    base = self.type_name()
                    self.need(")")
            elif word in ATTRIBUTES or word == "[" and self.word(1) == "[":
                self.attributes()
            elif word in TAGGED:
                base = (self.tagged(), ())
            elif word in BASIC:
                basic.append(word)
                self.i += 1
                if base and base[0][0] == "name":
                    base = None     # the name before was a macro, such as an export mark
            elif word in TYPEOF:
                self.i += 1
                base = self.typeof()
            elif base is None and not basic and self.name():
                after = self.word(1)
                if after == "(" and self.word(2) != "*" and word not in self.typedefs:
                    break
                if after in (";", "=", ",", "[", ")") and word not in self.typedefs and not flags - {"static"}:
                    break
                base = (("name", word), ())
                self.i += 1
            elif (base or basic) and self.name() and self.name(1) and word not in self.typedefs:
                self.i += 1         # an unknown macro between type and name, such as WINAPI
            elif (base or basic) and self.name() and word.isupper() and self.word(1) == "(" and self.skips_to_name():
                pass
            elif base and not basic and base[0][0] == "name" and base[0][1].isupper() and self.name() and (
                    base[0][1] not in self.typedefs and (self.word(1) == "(" and self.word(2) == "*"
                                                         or self.word(1) == "*")):
                base = (("name", word), ())
                self.i += 1
            else:
                break
        if base is None:
            if not basic and not flags:
                raise Unread("type")
            base = (("basic", " ".join(basic) or "int"), ())
        return base, flags

    def skips_to_name(self):
        """Move past NAME(...) if another name follows, as in `char ALIGNED(16) table[4]`."""
        start = self.i
        self.i += 1
        self.skip_group()
        if self.name():
            return True
        self.i = start
        return False

    def typeof(self):
        start = self.i
        try:
            self.need("(")
            if self.type_ahead():
                found = self.type_name()
                self.need(")")
                return found
        except Unread:
            pass
        self.i = start
        self.skip_group()
        return UNKNOWN, ()

    def tagged(self):
        kind, line, start, index = self.word(), self.t[self.i][1], self.t[self.i][2], self.i
        self.i += 1
        self.attributes()
        tag = self.name()
        if tag:
            self.i += 1
        self.attributes()
        name = tag or f"@{self.source.path}:{line}:{start}"
        if not tag:
            # Everything from one macro, or from a file read in place, has the same offset.
            same = self.nameless.setdefault(name, [])
            if index not in same:
                same.append(index)
            name += f":{same.index(index)}" if same.index(index) else ""
        if self.word() == ":" and kind == "enum":
            self.i += 1
            self.specifiers()
        if self.word() == "{":
            if kind == "enum":
                self.enum(name, line)
            else:
                self.struct(kind, name, line)
        elif not tag:
            raise Unread(kind)
        self.attributes()
        return ("basic", "enum " + name) if kind == "enum" else ("struct", name)

    def enum(self, name, line):
        self.need("{")
        while not self.take("}"):
            at = self.t[self.i][1] if self.i < self.n else 0
            constant = self.name()
            if not constant:
                raise Unread("enum")
            self.i += 1
            self.attributes()
            self.facts.enums[constant] = (name, at)
            self.facts.named.add((constant, at))
            if self.take("="):
                while self.i < self.n and self.word() not in (",", "}"):
                    if self.word() in CLOSE:
                        self.skip_group()
                    else:
                        self.i += 1
            self.take(",")

    def struct(self, kind, name, line):
        when = self.source.when(self.t[self.i][2])
        found = self.facts.structs.setdefault(
            name, {"name": name, "kind": kind, "path": self.source.path, "line": line, "fields": {}, "when": when})
        fields = found["fields"]
        self.need("{")
        while not self.take("}"):
            if self.i >= self.n:
                raise Unread("}")
            if self.take(";"):
                continue
            start = self.i
            try:
                type_, _ = self.specifiers()
                if self.word() == ";":
                    if type_[0][0] == "struct":
                        fields.setdefault(f"@{type_[0][1]}", (type_, self.t[start][1], ()))
                    self.i += 1
                    continue
                while True:
                    field, full, _ = self.declarator(type_)
                    if self.take(":"):
                        self.assignment()
                    self.attributes()
                    if field:
                        token = self.t[self.i - 1]
                        self.facts.named.add((field, token[1]))
                        fields.setdefault(field, (full, token[1], self.source.when(token[2])))
                    if not self.take(","):
                        break
                self.need(";")
            except Unread:
                self.facts.unread.append((self.t[min(start, self.n - 1)][1], "struct field"))
                self.i = max(self.i, start + 1)
                while self.i < self.n and self.word() not in (";", "}"):
                    if self.word() in CLOSE:
                        self.skip_group()
                    else:
                        self.i += 1
        self.attributes()

    def declarator(self, base):
        """Return (name, type, parameters). Type is (base, steps), outermost step first."""
        pointers = []
        while True:
            self.attributes()
            word = self.word()
            if word in ("*", "^"):
                pointers.append("*")
                self.i += 1
            elif word in QUALIFIERS or word == "__extension__":
                self.i += 1
            else:
                break
        name, inner, params = None, None, None
        if self.word() == "(" and (self.word(1) in ("*", "^", "(") or self.word(1) in ATTRIBUTES
                                   or self.name(1) and self.name(1) not in self.typedefs and self.word(2) in (")", "[", "(")):
            self.i += 1
            mark = self.i
            depth = 1
            while self.i < self.n and depth:
                self.meter.spend()
                depth += {"(": 1, ")": -1}.get(self.word(), 0)
                self.i += 1
            inner = (mark, self.i - 1)
        elif self.name():
            name = self.name()
            self.i += 1
        self.attributes()
        suffix = []
        while True:
            if self.word() == "[":
                start = self.i
                self.skip_group()
                suffix.append("[" + self.text(start + 1, self.i - 1) + "]")
            elif self.word() == "(":
                found = self.parameters()
                suffix.append("()")
                params = found if params is None else params
            else:
                break
            self.attributes()
        full = (base[0], tuple(suffix) + tuple(pointers) + base[1])
        if inner:
            after = self.i
            self.i = inner[0]
            name, full, own = self.declarator(full)
            params = own if own is not None else params
            self.i = after
        return name, full, params

    def parameters(self):
        self.need("(")
        found = []
        if self.word() == "void" and self.word(1) == ")":
            self.i += 2
            return found
        while not self.take(")"):
            if self.i >= self.n:
                raise Unread(")")
            line = self.t[self.i][1]
            if self.take("..."):
                continue
            start = self.i
            try:
                if self.name() and self.word(1) in (",", ")") and self.word() not in self.typedefs:
                    found.append((self.word(), (UNKNOWN, ()), line))
                    self.facts.named.add((self.word(), line))
                    self.i += 1
                else:
                    type_, _ = self.specifiers()
                    name, full, _ = self.declarator(type_)
                    if full[1] and full[1][0][0] == "[":
                        full = (full[0], ("*",) + full[1][1:])
                    found.append((name, full, line))
                    self.facts.named.add((name, line))
            except Unread:
                self.i = max(start, self.i)
                found.append((None, (UNKNOWN, ()), line))
            while self.i < self.n and self.word() not in (",", ")"):
                if self.word() in CLOSE:
                    self.skip_group()
                else:
                    self.i += 1
            self.take(",")
        return found

    def type_name(self):
        type_, _ = self.specifiers()
        _, full, _ = self.declarator(type_)
        return full

    def type_ahead(self, ahead=0):
        word = self.word(ahead)
        if word in TYPE_START:
            return True
        return bool(self.name(ahead)) and word in self.typedefs and self.variable(word) is None

    # -- file scope

    def file(self):
        while self.i < self.n:
            start = self.i
            self.function = None
            self.depth = 0
            try:
                self.external()
            except (Unread, RecursionError) as error:
                self.function = None
                self.resync(start, "code" if isinstance(error, Unread) else "nesting")
            if self.i <= start:
                self.i = start + 1

    def resync(self, start, why):
        self.facts.unread.append((self.t[start][1], why))
        self.i = start
        self._past(start)
        self.facts.lost.append((self.t[start][1], self.t[max(start, min(self.i, self.n) - 1)][1]))

    def _past(self, start):
        """Find the end of a piece that did not parse."""
        while self.i < self.n:
            word = self.word()
            if word == ";":
                self.i += 1
                return
            if word in CLOSE:
                try:
                    self.skip_group()
                except Unread:
                    # An unclosed brace. Go on at the next closing brace in the first column.
                    self.i = start + 1
                    while self.i < self.n:
                        token = self.t[self.i]
                        self.i += 1
                        if token[0] == "}" and token[4] is None and self.source.text[token[2] - 1:token[2]] in ("\n", ""):
                            return
                    return
                if word == "{":
                    self.take(";")
                    return
            else:
                self.i += 1

    def external(self):
        word = self.word()
        if word in (";", "}"):
            self.i += 1
            return
        if word == "extern" and self.word(1)[:1] == '"':
            self.i += 2
            self.take("{")
            return
        if word in ("asm", "__asm__", "__asm") or word == "_Static_assert" or word == "static_assert":
            while self.i < self.n and self.word() != ";":
                self.skip_group() if self.word() in CLOSE else self.advance()
            self.take(";")
            return
        start = self.i
        name = self.name()
        if name and self.word(1) == "(" and self.word(2) != "*":
            # NAME(...) with no type: an unknown macro, or a function with an implied int.
            self.i += 1
            self.skip_group()
            if self.word() != "{":
                self.take(";")
                return
            self.i = start
            type_, flags = (("basic", "int"), ()), set()
        else:
            type_, flags = self.specifiers()
        if self.take(";"):
            return
        first = True
        while True:
            token = self.t[min(self.i, self.n - 1)]
            name, full, params = self.declarator(type_)
            self.attributes()
            if self.name() and self.word(1) in (";", "{", "=", ","):
                self.i += 1         # a trailing macro, such as a visibility mark
            if first and params is not None and full[1][:1] == ("()",) and self.word() not in (";", ",", "="):
                self.definition(name, full, params, flags, start)
                return
            first = False
            if not name:
                raise Unread("name")
            line = self.t[self.i - 1][1] if self.i else token[1]
            for index in range(start, self.i):
                if self.t[index][0] == name:
                    line = self.t[index][1]
            self.facts.named.add((name, line))
            self.declare(name, full, flags, line, self.source.when(token[2]))
            if not self.take(","):
                break
        self.need(";")

    def advance(self):
        self.i += 1

    def declare(self, name, full, flags, line, when):
        if "typedef" in flags:
            self.facts.typedefs.setdefault(name, full)
            self.typedefs.add(name)
            return
        if full[1][:1] == ("()",):
            self.facts.prototypes.setdefault(name, ((full[0], full[1][1:]), line, "static" in flags))
            return
        values, init = [], []
        given = self.take("=")
        if given:
            if self.facts.outside is None:
                self.facts.outside = Function(None, self.source.path, 0)
            self.function = self.facts.outside
            self.scopes, self.stack, self.run = [{}], [None], 0
            expression = self.initializer()
            Walker(self).visit(expression)
            values = Walker(self).values(expression)
            init = Walker(self).positions(expression)
            self.function = None
        self.facts.variables.append(
            Variable(name, full, self.source.path, line, "static" in flags, "extern" in flags and not values,
                     values, when, init, given))

    def definition(self, name, full, params, flags, start):
        if not name:
            raise Unread("name")
        while self.word() != "{":
            # Old-style parameter declarations.
            if self.i >= self.n:
                raise Unread("{")
            type_, _ = self.specifiers()
            while True:
                field, kind, _ = self.declarator(type_)
                params = [(entry[0], kind, entry[2]) if entry[0] == field else entry for entry in params]
                if not self.take(","):
                    break
            self.need(";")
        line = next((self.t[index][1] for index in range(start, self.i) if self.t[index][0] == name), self.t[start][1])
        if self.fresh is not None:
            mark = self.i
            self.skip_group()
            first, last = self.t[start][2], self.t[self.i - 1][3]
            if not any(begin <= last and end >= first for begin, end in self.fresh):
                return
            self.i = mark
        function = Function(name, self.source.path, line)
        self.facts.named.add((name, line))
        function.static = "static" in flags
        function.type = (full[0], full[1][1:])
        function.when = self.source.when(self.t[start][2])
        # Not if the word comes from a macro or stands under an #if of its own. Another build can then do without it.
        named = next((index for index in range(start, self.i) if self.t[index][0] == name), start)
        function.private = any(token[0] == "static" and not token[4] and self.source.when(token[2]) == self.source.when(self.t[named][2])
                               for token in self.t[start:named])
        function.params = len(params)
        self.function = function
        self.scopes = [{}]
        for index, (field, kind, at) in enumerate(params):
            self.scopes[0][field] = len(function.variables)
            function.variables.append((field, kind, index, at))
        self.stack, self.run = [None], 0        # the first place is for the last join
        body = self.i
        try:
            block = self.block()
        except Unread:
            # Statements recover on their own, so only a missing brace ends here.
            self.i = body
            raise
        function.end = self.t[self.i - 1][1]
        self.scopes = [dict(self.scopes[0])]
        walker = Walker(self)
        walker.statements(block)
        walker.finish()
        self.facts.functions.append(function)

    # -- statements

    # The parser gives names their variable while it reads, so scopes follow the braces.

    def variable(self, name):
        if self.function is None:
            return None
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def block(self):
        self.need("{")
        self.scopes.append({})
        found = []
        while not self.take("}"):
            if self.i >= self.n:
                raise Unread("}")
            found.append(self.guarded())
        self.scopes.pop()
        return ("block", found)

    def guarded(self):
        """One statement. If it does not parse, record it, keep its field uses and go on."""
        start, scopes = self.i, len(self.scopes)
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                raise RecursionError
            return self.statement()
        except Unread:
            del self.scopes[scopes:]
            self.function.unread.append(self.t[min(start, self.n - 1)][1])
            if len(self.function.unread) > MAX_RETRIES:
                raise
            self.i = start
            while self.i < self.n and self.word() not in (";", "}", "{"):
                self.skip_group() if self.word() in ("(", "[") else self.advance()
            loose = ("loose", start, self.i)
            if self.word() == ";":
                self.i += 1
            elif self.word() == "}" and self.i == start:
                raise
            return loose
        finally:
            self.depth -= 1

    def statement(self):
        start = self.i
        word = self.word()
        line = self.t[start][1] if start < self.n else 0
        if word == "{":
            return self.block()
        if word == ";":
            self.i += 1
            return ("block", [])
        if word == "if":
            arms, last = [], None
            while True:
                at = self.t[self.i][1]
                self.need("if")
                self.take("constexpr")
                arms.append((*self.parens(), at, self.guarded()))
                if not self.take("else"):
                    break
                if self.word() != "if":
                    last = self.guarded()
                    break
            return ("if", arms, last)
        if word == "while":
            self.i += 1
            return ("while", *self.parens(), line, self.guarded())
        if word == "do":
            self.i += 1
            body = self.guarded()
            self.need("while")
            test = self.parens()
            self.take(";")
            return ("do", *test, line, body)
        if word == "for":
            return self.loop(line)
        if word == "switch":
            self.i += 1
            return ("switch", *self.parens(), line, self.guarded())
        if word in ("case", "default"):
            self.i += 1
            first = self.i
            while self.i < self.n and self.word() != ":":
                if self.word() == "?":
                    raise Unread("case")
                self.skip_group() if self.word() in CLOSE else self.advance()
            text = self.text(first, self.i)
            self.need(":")
            return ("case", text if word == "case" else None, line)
        if word == "goto":
            self.i += 1
            target = self.name()
            while self.i < self.n and self.word() != ";":
                self.i += 1
            self.need(";")
            return ("goto", target, line)
        if word in ("break", "continue"):
            self.i += 1
            self.take(";")
            return (word, line)
        if word == "return":
            self.i += 1
            value = None if self.word() == ";" else self.expression()
            text = self.text(start + 1, self.i)
            self.take(";")
            return ("return", value, line, text)
        if word in ("asm", "__asm__", "__asm"):
            while self.i < self.n and self.word() != ";":
                self.skip_group() if self.word() in CLOSE else self.advance()
            self.take(";")
            return ("asm", start, self.i, line)
        if self.name() and self.word(1) == ":" and self.word(2) != ":":
            self.i += 2
            self.attributes()
            self.facts.named.add((word, line))
            return ("label", word, line)
        if word == "__label__" or word in ("_Static_assert", "static_assert"):
            while self.i < self.n and self.word() != ";":
                self.i += 1
            self.take(";")
            return ("block", [])
        if self.declares():
            return self.local(line)
        value = self.expression()
        if self.word() == "{" and value[0] == "call":
            # An unknown macro that opens a block, such as LIST_FOREACH(...) { }.
            return ("while", value, self.text(start, self.i), line, self.guarded())
        if not self.take(";") and self.word() != "}":
            if value[0] != "call":
                raise Unread(";")
        return ("expression", value)

    def parens(self):
        self.need("(")
        start = self.i
        value = self.expression()
        text = self.text(start, self.i)
        self.need(")")
        return value, text

    def loop(self, line):
        self.i += 1
        self.need("(")
        self.scopes.append({})
        first = test = step = None
        text = ""
        if not self.take(";"):
            if self.declares():
                first = self.local(line)
            else:
                first = ("expression", self.expression())
                self.need(";")
        if self.word() != ";":
            start = self.i
            test = self.expression()
            text = self.text(start, self.i)
        self.need(";")
        if self.word() != ")":
            step = self.expression()
        self.need(")")
        body = self.guarded()
        self.scopes.pop()
        return ("for", first, test, text, step, line, body)

    def declares(self):
        word = self.word()
        if word in TYPE_START:
            return True
        name = self.name()
        if not name or self.variable(name) is not None:
            return False
        if self.name(1) and self.word(2) in (";", "=", ",", "[", "(", ")", "__attribute__", ":"):
            return True
        if name in self.typedefs and self.word(1) in ("*", "(") or self.word(1) in QUALIFIERS:
            return self.word(1) != "(" or self.word(2) == "*"
        step = 1
        while self.word(step) == "*" or self.word(step) in QUALIFIERS:
            step += 1
        if step > 1:
            return bool(self.name(step)) and self.word(step + 1) in (";", "=", ",", "[")
        # A function pointer that returns a type from outside the project: intptr_t (*read)(int);
        if name in self.source.defined:
            return False
        step = 2
        while self.word(1) == "(" and self.word(step) == "*":
            step += 1
        if step == 2 or not self.name(step):
            return False
        step += 1
        while self.word(step) == "[" and self.word(step + 2) == "]":
            step += 3
        return self.word(step) == ")" and self.word(step + 1) == "("

    def local(self, line):
        type_, flags = self.specifiers()
        found = []
        while self.word() != ";":
            mark = self.i
            if mark >= self.n:
                raise Unread("end")
            name, full, _ = self.declarator(type_)
            self.attributes()
            self.facts.named.add((name, self.t[max(mark, self.i - 1)][1]))
            self.facts.named.add((name, self.t[mark][1]))
            if "typedef" in flags:
                self.facts.typedefs.setdefault(name, full)
                self.typedefs.add(name)
            elif name and full[1][:1] != ("()",) and "extern" not in flags:
                index = len(self.function.variables)
                at = self.t[mark][1]
                own = next((token for token in self.t[mark:self.i] if token[0] == name), self.t[mark])
                self.function.variables.append((name, full, None, at))
                self.scopes[-1][name] = index
                if self.take("="):
                    start = self.i
                    value = self.initializer()
                    found.append(("set", index, value, self.text(start, self.i), at, own))
            elif name:
                self.scopes[-1][name] = None    # this names the global or function, whatever is outside
            if not self.take(","):
                break
        self.need(";")
        return ("block", found)

    # -- expressions

    def expression(self):
        left = self.assignment()
        while self.word() == ",":
            self.i += 1
            left = ("comma", left, self.assignment())
        return left

    def initializer(self):
        if self.word() != "{":
            return self.assignment()
        self.i += 1
        found, position = [], 0
        while not self.take("}"):
            if self.i >= self.n:
                raise Unread("}")
            where = []
            while self.word() == "." and self.name(1) or self.word() == "[":
                if self.word() == ".":
                    where.append("." + self.word(1))
                    self.i += 2
                else:
                    start = self.i
                    self.skip_group()
                    where.append("[" + self.text(start + 1, self.i - 1) + "]")
            if not where and self.name() and self.word(1) == ":":
                where.append("." + self.word())
                self.i += 2
            self.take("=")
            found.append((tuple(where) or (position,), self.initializer()))
            position += 1
            if not self.take(",") and self.word() != "}":
                raise Unread(",")
        return ("list", found)

    def assignment(self):
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                raise RecursionError
            start = self.i
            left = self.ternary()
            word = self.word()
            if word in ASSIGN:
                token = self.t[self.i]
                self.i += 1
                begin = self.i
                right = self.assignment() if self.word() != "{" else self.initializer()
                return ("assign", word, left, right, token, self.text(begin, self.i), self.text(start, self.i))
            return left
        finally:
            self.depth -= 1

    def ternary(self):
        start = self.i
        test = self.binary(1)
        if self.word() != "?":
            return test
        text = self.text(start, self.i)
        self.i += 1
        yes = test if self.word() == ":" else self.expression()
        self.need(":")
        return ("cond", test, yes, self.ternary(), text, self.t[start][1])

    def binary(self, level):
        start = self.i
        left = self.unary()
        while True:
            word = self.word()
            rank = BINARY.get(word)
            if rank is None or rank < level:
                return left
            text, line = "", self.t[self.i][1]
            if rank < 3:
                text = self.text(start, self.i)
            self.i += 1
            left = ("binary", word, left, self.binary(rank + 1), text, line)

    def unary(self):
        word = self.word()
        self.meter.spend(4)
        if word == "&&" and self.name(1):
            self.i += 2
            return ("other",)
        if word in ("++", "--"):
            token = self.t[self.i]
            self.i += 1
            return ("step", word, self.unary(), token)
        if word in ("&", "*", "+", "-", "!", "~"):
            token = self.t[self.i]
            self.i += 1
            return ("unary", word, self.unary(), token)
        if word in ("__extension__", "__real__", "__imag__"):
            self.i += 1
            return self.unary()
        if word in SIZEOF:
            self.i += 1
            if self.word() == "(" and self.type_ahead(1):
                self.i += 1
                type_ = self.type_name()
                self.need(")")
                return ("sizeof", type_)
            self.unary()
            return ("sizeof", None)
        if word == "(":
            cast = self.cast()
            if cast is not None:
                return cast
        return self.postfix()

    def cast(self):
        """Read a cast or compound literal, or leave the position alone and return None."""
        start = self.i
        if not self.type_ahead(1):
            # An unknown name in parentheses before an operand can only be a type.
            step = 2
            while self.word(step) == "*":
                step += 1
            if not self.name(1) or self.word(step) != ")" or self.variable(self.word(1)) is not None:
                return None
            after = self.word(step + 1)
            operand = after and (WORD.match(after) and after not in STATEMENTS or after[0].isdigit() or after[0] in "\"'")
            if not (step > 2 or operand or self.word(1).endswith("_t") and after in ("(", "&", "*", "-", "~", "!")):
                return None
            type_ = (("name", self.word(1)), ("*",) * (step - 2))
            self.i += step + 1
        else:
            self.i += 1
            try:
                type_ = self.type_name()
                self.need(")")
            except Unread:
                self.i = start
                return None
        if self.word() == "{":
            return self.suffixes(("cast", type_, self.initializer()), start)
        return ("cast", type_, self.unary())

    def postfix(self):
        start = self.i
        if start >= self.n:
            raise Unread("end")
        token = self.t[start]
        word = token[0]
        if word == "(":
            if self.word(1) == "{":
                self.i += 1
                value = ("block", self.block())
                self.need(")")
            else:
                self.i += 1
                value = self.expression()
                self.need(")")
        elif word[-1] == '"':
            text = []
            while self.i < self.n and self.word()[-1] == '"' or self.name() and self.word(1)[:1] == '"':
                # An unknown name between strings is a format macro such as PRIu64.
                text.append(plain(self.word()) if self.word()[-1] == '"' else "u" if text and "%" in text[-1][-6:] else "")
                self.i += 1
            if self.name() and "%" in text[-1][-6:]:
                text.append("u")
                self.i += 1
            value = ("string", "".join(text))
        elif word[0].isdigit() or word[0] == "." and len(word) > 1 or word[-1] == "'":
            self.i += 1
            value = ("number", word)
        elif word in TYPEOF or word in STATEMENTS or word in STORAGE or word in BASIC or word in TAGGED:
            raise Unread(word)
        elif WORD.match(word):
            self.i += 1
            index = self.variable(word)
            if word in OFFSETOF and self.word() == "(":
                return self.offsetof()
            if self.word()[:1] == '"' and index is None:
                return self.postfix()
            value = ("name", word, index, token)
        else:
            raise Unread(word)
        return self.suffixes(value, start)

    def offsetof(self):
        start = self.i
        try:
            self.i += 1
            type_ = self.type_name()
            self.need(",")
            first = self.i
            while self.i < self.n and self.word() != ")":
                self.skip_group() if self.word() in CLOSE else self.advance()
            steps = tuple((".", word) for word in re.findall(r"[A-Za-z_]\w*", self.text(first, self.i)))
            self.need(")")
            before = self.t[start - 2][0] if start > 1 else ""
            if before != "-" and self.word() not in ("==", "!=", "<", ">", "<=", ">=", "%"):
                self.facts.offsets[type_, steps, self.t[start][1]] = None
            return ("offsetof", type_, steps)
        except Unread:
            self.i = start
            self.skip_group()
            return ("other",)

    def suffixes(self, value, start):
        while True:
            word = self.word()
            token = self.t[self.i] if self.i < self.n else None
            if word == "(":
                self.i += 1
                args, texts = [], []
                while not self.take(")"):
                    if self.i >= self.n:
                        raise Unread(")")
                    first = self.i
                    if self.type_ahead():
                        # A type as an argument, as in va_arg(ap, int).
                        try:
                            args.append(("sizeof", self.type_name()))
                        except Unread:
                            self.i = first
                            args.append(self.assignment())
                    elif self.word() in (",", ")"):
                        args.append(("other",))
                    else:
                        args.append(self.assignment())
                    texts.append(self.text(first, self.i))
                    if not self.take(",") and self.word() != ")":
                        raise Unread(")")
                value = ("call", value, args, texts, self.t[start])
            elif word == "[":
                self.i += 1
                first = self.i
                index = self.expression()
                text = self.text(first, self.i)
                self.need("]")
                value = ("index", value, index, text, token)
            elif word in (".", "->"):
                self.i += 1
                field = self.word()
                if not WORD.match(field or "0"):
                    raise Unread(word)
                value = ("member", value, word, field, self.t[self.i])
                self.i += 1
            elif word in ("++", "--"):
                self.i += 1
                value = ("step", word, value, token)
            else:
                return value


def plain(literal):
    """The text of a string literal, with simple escapes undone."""
    start = literal.index('"') + 1
    return ESCAPES.sub(lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m[1], m[1]), literal[start:-1])


# ---------------------------------------------------------------- meaning of statements


class Walker:
    """Visit parsed code and record accesses, calls, conditions and straight-line runs."""

    def __init__(self, parser):
        self.p, self.f = parser, parser.function
        self.switches = []      # (text, tested expression, guards outside)
        self.left = None        # line of the last statement that never goes on
        self.loops = []         # (kind, guard, first exit) of the loops and switches around this place
        self.floor = 1          # where the guards of this block start on the stack
        self.falls = True       # whether the code above goes on into the next nested case
        self.entries = 0        # labels and nested cases so far

    # -- guards and runs

    # The stack holds guard numbers. A label that another one follows becomes None, so that the
    # blocks around it still know their own size.

    def push(self, kind, text, line, test=None, left=None, leaving=None):
        reads = tuple(dict.fromkeys(self.reads(test))) if test is not None else ()
        when = self.p.source.when_line(line)
        if left and left != line:
            when += tuple(part for part in self.p.source.when_line(left) if part not in when)
        self.f.guards.append((kind, text, line, reads, when, leaving))
        self.p.stack.append(len(self.f.guards) - 1)

    def held(self, start=0):
        self.p.meter.spend(1 + len(self.p.stack) // 2)
        return tuple(number for number in self.p.stack[start:] if number is not None)

    def around(self):
        """Only the conditions of the blocks around this place."""
        self.p.meter.spend(1 + len(self.p.stack) // 8)
        return tuple(number for number in self.p.stack if number is not None and self.f.guards[number][0] in AROUND)

    def join(self, text, line, gotos, start=1):
        """Note that a jump arrives here. finish() works out which earlier exits it goes around."""
        for place in range(start, len(self.p.stack)):
            number = self.p.stack[place]
            if number is not None and self.f.guards[number][0] == "label":
                self.p.stack[place] = None
        self.p.stack[0] = self.mark("join", text, line)
        self.f.joins.append(Join(self.p.stack[0], gotos))

    def mark(self, kind, text, line):
        """A guard that is no condition and only has a number."""
        self.f.guards.append((kind, text, line, (), (), None))
        return len(self.f.guards) - 1

    def leave(self, kind, line, label=None):
        self.left = line
        owner = next((number for loop, number, _ in reversed(self.loops)
                      if kind == "break" or kind == "continue" and loop != "switch"), -1)
        self.f.exits.append(Exit(kind, line, self.around(), label, owner, self.p.source.when_line(line)))
        return True

    def may_leave(self, text, line, first, end, base):
        """Note that code before this point can leave from inside a statement, so that no exit is left out silently."""
        for number in range(end - 1, first - 1, -1):
            self.p.meter.spend(1)
            if self.f.leaves(self.f.exits[number], base, len(self.f.guards)):
                break
        else:
            return
        before = self.p.stack[-1] if len(self.p.stack) > self.floor else None
        if before is not None and self.f.guards[before][0] == "may-exit":
            self.p.stack.pop()      # the new one leads to it
        else:
            before = None
        self.push("may-exit", text, line, leaving=Leaving(text, first, end, base, before))

    def inside(self, base, first, end, always=False):
        """The same for exits in an expression, if && or ?: decides whether they run."""
        for exit in self.f.exits[first:end]:
            if always or any(guard >= base and self.f.guards[guard][0] == "short-circuit" for guard in exit.guards):
                self.may_leave("an expression", exit.line, first, end, base)
                return

    def finish(self):
        """Work out which guards every jump to each label or nested case has behind it."""
        computed = self.f.labels.get(None, {"gotos": []})["gotos"]
        ways, passed = self.arrive(computed)
        known = {}      # the same label twice in one function is an error, but must not take long
        for join in self.f.joins:
            name = self.f.guards[join.number][1]
            if name is None or name not in known:
                known[name] = self.arrive(join.gotos, *((ways, passed) if name is not None else ()))
            join.ways, join.passed = known[name]

    def arrive(self, gotos, ways=None, passed=None):
        """What jumps() says of the gotos, and the guards that all of them have passed. Start with those of other gotos."""
        self.p.meter.spend(1 + sum(len(guards) for _, guards, _ in gotos) // 2)
        ways = dict(ways or {})     # the loops around a goto -> the last join before one of them
        for _, guards, _ in gotos:
            joined, loops = self.f.jumps(guards)
            ways[loops] = max(joined, ways.get(loops, -1))
            passed = frozenset(guards) if passed is None else passed.intersection(guards)
        return ways, passed

    def cut(self, size):
        del self.p.stack[size:]

    def split(self):
        self.f.runs += 1
        self.p.run = self.f.runs

    def statements(self, node):
        """Visit one statement. Return True if control never goes on to the next one."""
        first, base = len(self.f.exits), len(self.f.guards)
        never = self.statement(node)
        if node[0] in ("expression", "set") and not never and len(self.f.exits) > first:
            self.inside(base, first, len(self.f.exits))
        return never

    def statement(self, node):
        kind = node[0]
        if kind == "block":
            return self.sequence(node[1])
        if kind == "expression":
            self.visit(node[1])
            value = node[1]
            while value[0] == "cast":
                value = value[2]
            if value[0] == "call" and value[1][0] == "name" and value[1][1] in NO_RETURN:
                self.left = value[4][1]
                return True
            return False
        if kind == "set":
            _, index, value, text, line, token = node
            type_ = self.f.variables[index][1]
            if value[0] == "list" or "*" not in type_[1] and type_[0][0] in ("struct", "name"):
                self.access("write", (("local", index), ()), token, value=text)     # all of an object at once
            self.visit(value)
            self.assigned(index, value, text, line)
            if value[0] == "list":
                self.spread(("local", index), (), value, line)
            return False
        if kind == "if":
            return self.branch(node)
        if kind in ("while", "do", "for"):
            return self.repeat(node)
        if kind == "switch":
            return self.switch(node)
        if kind == "return":
            if node[1] is not None:
                self.visit(node[1])
                self.f.returns.append((tuple(self.values(node[1])), node[3], node[2], tuple(self.reads(node[1]))))
            return self.leave(kind, node[2])
        if kind == "goto":
            self.label(node[1])["gotos"].append((node[2], self.held(), self.p.run))
            return self.leave(kind, node[2], node[1])
        if kind in ("break", "continue"):
            return self.leave(kind, node[1])
        if kind == "label":
            # A goto can arrive here, so earlier exits no longer guard what follows.
            before = self.p.run
            above = next((self.f.guards[number][1] for number in reversed(self.p.stack)
                          if number is not None and self.f.guards[number][0] == "label"), None)
            self.join(node[1], node[2], self.label(node[1])["gotos"])
            self.split()
            self.entries += 1
            self.label(node[1]).update(line=node[2], run=self.p.run, before=before, above=above, number=len(self.f.guards), at=len(self.f.exits),
                                       held=self.around())
            self.push("label", node[1], node[2])
            return False
        if kind == "case":
            if self.switches:
                # A case inside a block of the switch. The jump goes around the conditions of that block.
                text, test, size, guards, run = self.switches[-1]
                self.entries += 1
                self.join(None, node[2], [(node[2], guards, run)], size)
                self.split()
                above = node[2], self.held(), self.p.run
                self.push("case", f"switch ({text}) " + (f"case {node[1]}" if node[1] is not None else "default"),
                          node[2], test)
                if self.falls:
                    self.join(None, node[2], [above], size)     # the code above goes on into this case
            return False
        if kind in ("loose", "asm"):
            self.jumped(node[1], node[2])
        if kind == "loose":
            self.loose(node[1], node[2])
        elif kind == "asm":
            self.loose(node[1], node[2])
        return False

    def label(self, name):
        return self.f.labels.setdefault(name, {"line": None, "run": None, "before": None, "falls": True, "gotos": []})

    def follow(self, child, leaves):
        """Visit the next statement. Return whether what comes after it is not reached."""
        entries = self.entries
        # A jump into the statement goes on after it, also if nothing else reaches it.
        return self.statements(child) or leaves and self.entries == entries

    def sequence(self, children):
        leaves = False
        for child in children:
            if child[0] == "case":
                self.falls = not leaves
                self.statements(child)
                leaves = False
                continue
            if child[0] == "label":
                falls = not leaves
                self.statements(child)
                self.f.labels[child[1]]["falls"] = falls
                leaves = False
                continue
            leaves = self.follow(child, leaves)
        return leaves

    def body(self, node):
        """Visit an arm or a loop body as its own scope of early exits."""
        size, floor = len(self.p.stack), self.floor
        self.floor = size
        leaves = self.sequence(node[1]) if node[0] == "block" else self.statements(node)
        self.cut(size)
        self.floor = floor
        return leaves

    def branch(self, node):
        size, base = len(self.p.stack), len(self.f.guards)
        arms, tests, entered = [], [], False
        for test, text, line, arm in [*node[1], *([(None, None, None, node[2])] if node[2] is not None else ())]:
            first = len(self.f.exits)
            if test is not None:
                self.visit(test)
                tests.append((first, len(self.f.exits)))
                self.push("if", text, line, test)
                self.split()
                texts = text, f"!({text})"
            else:
                test, text, line, _ = node[1][-1]
                texts = f"!({text})", text
            entries, first, inner = self.entries, len(self.f.exits), len(self.f.guards)
            leaves = self.body(arm)
            if leaves:
                self.stuck(first, inner, line)
            entered = entered or not leaves and self.entries > entries
            arms.append((leaves, *texts, line, test, self.left, first, len(self.f.exits)))
            if len(arms) <= len(node[1]):
                self.cut(len(self.p.stack) - 1)
                self.split()
                self.push("else", f"!({text})", line, test)
        self.cut(size)
        self.split()
        for first, end in tests:
            self.inside(base, first, end, always=True)
        last = node[2] is not None and arms[-1][0]
        if last and all(arm[0] for arm in arms):
            # Only a label can follow. The code there still wants to know the exits before the gotos to it.
            for _, text, _, line, _, _, first, end in arms:
                self.may_leave(text, line, first, end, base)
            return True
        # Arms that always leave give a condition for what follows. Any other exit is only a possible one.
        # A jump into an arm goes on after it without passing any of these tests.
        if entered:
            sure = ()
        elif last:
            sure = (1,) if len(arms) == 2 else ()
        else:
            sure = range(next(number for number, arm in enumerate([*arms, (False,)]) if not arm[0]))
        for number, (_, text, other, line, test, left, first, end) in enumerate(arms):
            if number in sure:
                self.push("early-exit", other, line, test, left, Leaving(text, first, end, base, None))
            else:
                self.may_leave(text, line, first, end, base)
        return False

    def stuck(self, first, base, line):
        """Note a statement that never goes on, if it has no exit: it is an endless loop."""
        for number in range(len(self.f.exits) - 1, first - 1, -1):
            self.p.meter.spend(1)
            if self.f.leaves(self.f.exits[number], base, len(self.f.guards)):
                return
        self.leave("loop", line)

    def repeat(self, node):
        text, line = (node[3], node[5]) if node[0] == "for" else node[2:4]
        base, first, floor = self.mark("scope", None, line), len(self.f.exits), self.floor
        self.loops.append((node[0], base, first))
        self.p.stack.append(base)
        place, joins = len(self.p.stack) - 1, len(self.f.joins)
        never, told = self.loop(node)
        self.loops.pop()
        del self.p.stack[place]
        if len(self.f.joins) > joins and not (node[0] == "do" and node[1][0] == "number" and number(node[1][1]) == 0):
            self.f.again[base] = self.f.joins[-1].number
        self.floor = floor
        if not told:
            self.f.spans.append((first, len(self.f.exits)))
            self.may_leave(f"{node[0]} ({text or ''})", line, first, len(self.f.exits), base)
        if never:
            self.stuck(first, base, line)
        return never

    def loop(self, node):
        """Visit a loop. Return whether it never ends, and whether what follows already knows its exits."""
        size = self.floor = len(self.p.stack)
        if node[0] == "for":
            _, first, test, text, step, line, arm = node
            if first is not None:
                self.statements(first)
        else:
            _, test, text, line, arm = node
            step = None
        if node[0] == "do":
            once = test[0] == "number" and number(test[1]) == 0
            if once:
                # do { } while (0) runs once, in line with the code around it. Its exits still hold
                # after it unless one of them only leaves the loop.
                leaves = self.sequence(arm[1]) if arm[0] == "block" else self.statements(arm)
                if self.breaks(arm, ("break", "continue")) or self.left_by("break", "continue"):
                    self.cut(size)
                    self.split()
                    return False, False
                return leaves, True
            self.split()
            self.body(arm)
            self.visit(test)
        else:
            self.split()
            if test is not None:
                self.visit(test)
                self.push("loop", text, line, test)
            self.split()
            self.body(arm)
            if step is not None:
                self.visit(step)
            self.cut(size)
        self.split()
        forever = test is None or test[0] == "number" and number(test[1])
        return bool(forever) and not self.breaks(arm) and not self.left_by("break"), False

    def left_by(self, *words):
        """Whether one of these statements leaves the innermost loop or switch, also from inside an expression."""
        _, owner, first = self.loops[-1]
        return any(self.f.exits[number].owner == owner and self.f.exits[number].kind in words
                   for number in range(first, len(self.f.exits)))

    def breaks(self, node, words=("break",)):
        """Whether one of these statements in a loop's body belongs to that loop."""
        kind = node[0]
        if kind in words or kind == "loose":
            return True
        if kind == "block":
            return any(self.breaks(child, words) for child in node[1])
        if kind == "if":
            return (any(self.breaks(arm[3], words) for arm in node[1])
                    or node[2] is not None and self.breaks(node[2], words))
        if kind == "switch" and "continue" in words:
            return self.breaks(node[4], ("continue",))
        return False

    def switch(self, node):
        _, test, text, line, arm = node
        start, guards, floor = len(self.f.exits), len(self.f.guards), self.floor
        self.visit(test)
        self.inside(guards, start, len(self.f.exits))
        size, base, start = len(self.p.stack), self.mark("scope", None, line), len(self.f.exits)
        self.floor = size
        cases, default, leaves, broke = [], False, False, False
        group = first = joins = 0
        self.switches.append((text, test, size, self.held(), self.p.run))
        self.loops.append(("switch", base, start))
        for child in arm[1] if arm[0] == "block" else [arm]:
            if child[0] == "case":
                if leaves or not cases:
                    cases, group, first, joins = [], len(self.f.exits), child[2], len(self.f.joins)
                default = default or child[1] is None
                cases.append(("case " + child[1]) if child[1] is not None else "default")
                self.cut(size)
                self.split()
                # The case above goes on into this one, unless it left from inside.
                self.may_leave(f"switch ({text}) " + ", ".join(cases[:-1][-MAX_CASES:]), first, group,
                               len(self.f.exits), base + 1)
                above = child[2], self.held(), self.p.run
                self.push("case", f"switch ({text}) " + ", ".join(cases[-MAX_CASES:]), child[2], test)
                if len(self.f.joins) > joins:
                    self.join(None, child[2], [above], size)        # a jump into the case above goes on into this one
                leaves = False
                continue
            broke = broke or self.breaks(child)
            if child[0] == "label":
                self.sequence([child])
                leaves = False
            else:
                leaves = self.follow(child, leaves)
        broke = broke or self.left_by("break")
        self.switches.pop()
        self.loops.pop()
        self.floor = floor
        self.cut(size)
        self.split()
        never = default and leaves and not broke
        self.may_leave(f"switch ({text})", line, start, len(self.f.exits), base)
        return never

    # -- expressions

    def access(self, kind, chain, token, **more):
        if chain is None:
            return
        self.p.meter.spend(len(chain[1]))
        access = Access(kind, chain, token[1], token[4], self.held(), self.p.run,
                        self.p.source.when(token[2]), offset=token[2], **more)
        access.last = self.last(token)
        self.f.accesses.append(access)

    def last(self, token):
        """The last line of a use, which matters if a macro use covers several."""
        return token[1] + (self.p.source.text.count("\n", token[2], token[3]) if token[4] else 0)

    @staticmethod
    def alone(chain):
        """The number of a local variable, if this is one and not a part of it."""
        return chain[0][1] if chain and chain[0][0] == "local" and not chain[1] else None

    def visit(self, node, role="read", **more):
        kind = node[0]
        if kind in ("name", "member", "index"):
            self.place(node, role, **more)
        elif kind == "assign":
            self.assign(node)
        elif kind == "step":
            _, op, target, token = node
            self.visit(target, "rmw", op=op, step=1 if op == "++" else -1)
            index = self.alone(self.chain(target))
            if index is not None:
                self.assigned(index, target, op, token[1], add=True)
        elif kind == "unary":
            _, op, target, token = node
            if op == "&":
                index = self.alone(self.chain(target))
                if index is not None:
                    name = self.f.variables[index][0]
                    self.assigned(index, None, f"&{name} passed to {more.get('callee')}()" if role == "arg" else
                                  f"&{name}: anything that has this address can set it", token[1])
                if role == "arg":
                    self.visit(target, "escape", **more)
                else:
                    self.visit(target, "addr", **{k: v for k, v in more.items() if k == "value"})
            elif op == "*":
                self.place(node, role, **more)
            else:
                self.visit(target)
        elif kind == "binary":
            _, op, left, right, text, line = node
            self.visit(left)
            if op in ("&&", "||"):
                size, run = len(self.p.stack), self.p.run
                self.push("short-circuit", text if op == "&&" else f"!({text})", line, left)
                self.split()
                self.visit(right)
                self.cut(size)
                self.p.run = run
            else:
                self.visit(right)
        elif kind == "cond":
            _, test, yes, no, text, line = node
            self.visit(test)
            size, run = len(self.p.stack), self.p.run
            for arm, shown in ((yes, text), (no, f"!({text})")):
                self.push("short-circuit", shown, line, test)
                self.split()
                self.visit(arm, role, **more)
                self.cut(size)
            self.p.run = run
        elif kind == "comma":
            self.visit(node[1])
            self.visit(node[2], role, **more)
        elif kind == "cast":
            if node[1][1][:1] == ("*",):
                line = self.line(node)
                self.f.casts += [(node[1], value, line) for value in self.values(node[2])]
            if node[2][0] == "list":
                # A nameless object of this type.
                line = self.line(node)
                self.f.casts.append(((node[1][0], ("*",) + node[1][1]), None, line))
                self.spread(("type", node[1]), (), node[2], line)
            self.visit(node[2], role, **more)
        elif kind == "call":
            self.call(node)
        elif kind == "list":
            for _, value in node[1]:
                self.visit(value)
            self.row_keys(node)
        elif kind == "block":
            self.statements(node[1])

    def place(self, node, role, **more):
        """Record one use of a variable or field, and the pointers and indexes read on the way."""
        chain = self.chain(node)
        token = self.token(node)
        if role == "arg":
            role = "read"
        self.access(role, chain, token, **more)
        inner = node
        while True:
            if inner[0] == "member":
                if inner[2] == "->":
                    base = inner[1]
                    if base[0] in ("member", "index") or base[0] == "unary" and base[1] == "*":
                        self.access("read", self.chain(base), self.token(base))
                inner = inner[1]
            elif inner[0] == "index":
                base = inner[1]
                if base[0] in ("member", "index"):
                    self.access("load", self.chain(base), self.token(base))
                self.visit(inner[2])
                inner = inner[1]
            elif inner[0] == "unary" and inner[1] == "*":
                base = inner[2]
                if base[0] in ("member", "index"):
                    self.access("read", self.chain(base), self.token(base))
                inner = inner[2]
            elif inner[0] == "unary" and inner[1] == "&":
                inner = inner[2]
            elif inner[0] == "cast":
                inner = inner[2]
                if inner[0] in ("member", "index") or inner[0] == "unary" and inner[1] == "*":
                    self.access("load", self.chain(inner), self.token(inner))
                elif inner[0] == "name" and inner[2] is None and inner[1] == chain_root(chain):
                    self.access("load", (("global", inner[1]), ()), inner[3])
                    return
            elif inner[0] == "name":
                if inner is not node and inner[2] is None:
                    if inner[1] != chain_root(chain):
                        self.access("read", (("global", inner[1]), ()), inner[3])
                    elif chain[1] and chain[1][0][0] in ("->", "*", "[]"):
                        self.access("load", (("global", inner[1]), ()), inner[3])
                return
            elif inner[0] == "binary" and inner[1] in "+-":
                # Arithmetic on a pointer that is used here, so the address of an array goes nowhere else.
                followed = inner[2] if self.chain(inner[2]) else inner[3]
                for part in inner[2:4]:
                    if part is followed and part[0] in ("name", "member", "index"):
                        self.place(part, "base")
                    else:
                        self.visit(part)
                return
            else:
                self.visit(inner)
                return

    def assign(self, node):
        _, op, left, right, token, text, _ = node
        target = self.chain(left)
        if op == "=":
            same = right
            if same[0] == "binary" and self.exact(same[2]) | self.exact(same[3]) and same[1] in ("+", "-", "|", "&", "*", "^", "<<", ">>", "/", "%"):
                first, second = (self.chain(part) if self.exact(part) else None for part in same[2:4])
                other = same[3] if first == target else same[2] if second == target and same[1] in "+*|&^" else None
                if target is not None and other is not None:
                    self.visit(left, "rmw", op=same[1] + "=", step=self.amount(same[1], other), value=text)
                    self.visit(other)
                    return
            self.visit(left, "write", value=text)
            self.visit(right)
            for index in [target[0][1]] if target and target[0][0] == "local" and not target[1] else []:
                self.assigned(index, right, text, token[1])
            if target and target[0][0] == "local" and target[1]:
                self.f.sets.append((target, text, token[1]))
            if target and not (target[0][0] == "local" and not target[1]):
                self.f.stores.append((target, tuple(self.values(right)), token[1]))
            return
        self.visit(left, "rmw", op=op, step=self.amount(op[0], right) if op in ("+=", "-=") else None, value=text)
        self.visit(right)
        if target and target[0][0] == "local" and not target[1]:
            self.assigned(target[0][1], right, f"{op} {text}", token[1], add=True)

    def spread(self, root, steps, node, line):
        """Note what an initializer in braces puts in each part of an object."""
        for where, value in node[1]:
            inner = steps + tuple(("#", at) if type(at) is int else (".", at[1:]) if at[0] == "." else ("[]", at[1:-1])
                                  for at in where)
            if value[0] == "list":
                self.spread(root, inner, value, line)
                continue
            values = tuple(self.values(value))
            if any(values):
                self.f.stores.append(((root, inner), values, line))

    @staticmethod
    def exact(node):
        """Whether this is one variable or field, with no arithmetic around it."""
        return node[0] in ("name", "member", "index") or node[0] == "unary" and node[1] == "*"

    @staticmethod
    def amount(op, node):
        value = number(node[1]) if node[0] == "number" else None
        return value if value is None or op == "+" else -value if op == "-" else None

    def assigned(self, index, value, text, line, add=False):
        """Note one place that sets a local variable. With no `value`, what it becomes is not known."""
        values = (None,) if value is None else () if add else tuple(self.values(value))
        reads = tuple(self.reads(value)) if value is not None else ()
        self.f.assigns.setdefault(index, []).append((values, text, line, reads, self.held()))

    def call(self, node):
        _, target, args, texts, token = node
        while target[0] == "unary" and target[1] == "*":
            target = target[2]
        name = target[1] if target[0] == "name" and target[2] is None else None
        chain = None if name else self.chain(target)
        if name is None and target[0] != "name":
            self.visit(target)
        guards, run = self.held(), self.p.run
        for index, arg in enumerate(args):
            self.visit(arg, "arg", callee=name or "a function pointer", arg=index)
            self.passed(arg, name, index)
        self.f.calls.append(Call(name, chain, tuple(tuple(self.values(arg)) for arg in args), texts, token[1], token[4],
                                 guards, run, self.p.source.when(token[2])))
        self.f.calls[-1].last = self.last(token)
        if name in NO_RETURN:
            self.leave("call", token[1])
        self.call_keys(args, token)

    def passed(self, arg, name, index):
        """Note that a call gets a pointer, and so whatever it points at."""
        if arg[0] == "cond":
            self.passed(arg[2], name, index)
            self.passed(arg[3], name, index)
            return
        if arg[0] in ("string", "number", "list") or name == "free":
            return
        chain, token = self.chain(arg), self.token(arg)
        if chain is None:
            return
        root, steps = chain
        steps += self.moved(arg, steps)
        kinds = [step[0] for step in steps if step[0] != "as"]
        if kinds[-1:] != ["&"]:
            self.access("pass", (root, steps + (("*",),)), token, callee=name or "a function pointer", arg=index)
        if root[0] == "local" and not steps and name not in READERS and not (name in COPIES and index):
            variable = self.f.variables[root[1]]
            if variable[1][1][:1] and variable[1][1][0][0] == "[":
                self.assigned(root[1], None, f"{variable[0]} passed to {name or 'a function pointer'}()", token[1])

    # -- names printed beside values

    def call_keys(self, args, token):
        when = self.p.source.when(token[2])
        for index, arg in enumerate(args):
            if arg[0] != "string":
                continue
            rest = args[index + 1:]
            position, start, found = 0, 0, False
            for conversion in CONVERSION.finditer(arg[1]):
                if conversion[0] == "%%":
                    continue
                position += sum(star is not None for star in conversion.groups())
                if position >= len(rest):
                    break
                key = KEY.search(arg[1][max(start, conversion.start() - MAX_KEY):conversion.start()])
                value = rest[position]
                chain = self.chain(value)
                if key and chain:
                    self.f.keys.append((key[1], chain, token[1], when))
                    found = True
                elif value[0] == "string" and position + 1 < len(rest) and WORD.match(value[1]):
                    # printf("%s=%u", "drops", x)
                    after = self.chain(rest[position + 1])
                    if after:
                        self.f.keys.append((value[1], after, token[1], when))
                position += 1
                start = conversion.end()
            if not found and re.fullmatch(r"[A-Za-z_][\w.\-]*", arg[1]):
                for value in rest[:2]:
                    chain = self.pointed(value)
                    if chain and (chain[1] or chain[0][0] == "global"):
                        self.f.keys.append((arg[1], chain, token[1], when))
                        break

    def row_keys(self, node):
        text = next((value[1] for _, value in node[1] if value[0] == "string"), None)
        if text is None or not re.fullmatch(r"[A-Za-z_][\w.\-]*", text):
            return
        for _, value in node[1]:
            chain = self.pointed(value)
            if chain:
                self.f.keys.append((text, chain, self.line(value), ()))

    def pointed(self, value):
        if value[0] == "offsetof":
            return (("type", value[1]), value[2])
        if value[0] == "unary" and value[1] == "&":
            value = value[2]
        return self.chain(value) if value[0] in ("member", "index", "name") else None

    def line(self, node):
        token = self.token(node)
        return token[1] if token else self.f.line

    # -- chains

    def token(self, node):
        """The token that stands for this use: its last member, or its name."""
        return self._token(node) or self.p.t[max(0, min(self.p.i, self.p.n) - 1)]

    def _token(self, node):
        kind = node[0]
        if kind in ("member", "call", "assign"):
            return node[4]
        if kind == "index":
            return self._token(node[1]) or node[4]
        if kind == "name":
            return node[3]
        if kind in ("cast", "unary", "step"):
            return self._token(node[2]) or (node[3] if kind != "cast" else None)
        if kind in ("binary", "cond"):
            return self._token(node[2]) or self._token(node[3])
        if kind == "comma":
            return self._token(node[2]) or self._token(node[1])
        return None

    def chain(self, node):
        kind = node[0]
        if kind == "name":
            return (("local", node[2]) if node[2] is not None else ("global", node[1])), ()
        if kind == "member":
            base = self.chain(node[1])
            if base is None:
                return None
            root, steps = base
            if node[2] == "->" and steps and steps[-1] == ("&",):
                return root, steps[:-1] + ((".", node[3]),)
            return root, steps + ((node[2], node[3]),)
        if kind == "index":
            base = self.chain(node[1])
            return base and (base[0], base[1] + (("[]", node[3]),))
        if kind == "unary" and node[1] in "*&":
            base = self.chain(node[2])
            if base is None:
                return None
            root, steps = base
            if node[1] == "*" and steps and steps[-1] == ("&",):
                return root, steps[:-1]
            return root, steps + ((node[1],),)
        if kind == "cast":
            base = self.chain(node[2])
            if base is None:
                return ("type", node[1]), ()
            if node[1][1][:1] != ("*",):
                return base
            return base[0], base[1] + self.moved(node[2], base[1]) + (("as", node[1]),)
        if kind == "step":
            return self.chain(node[2])
        if kind == "call":
            target = node[1]
            if target[0] == "name" and target[1] in INTO and node[2]:
                return self.chain(node[2][0])
            if target[0] == "name" and target[2] is None:
                return ("call", target[1]), ()
            base = self.chain(target)
            return base and (base[0], base[1] + (("()",),))
        if kind == "binary" and node[1] in "+-":
            base = self.chain(node[2]) or self.chain(node[3])
            # Only a cast makes bytes of an object, so only then it matters that the pointer moved.
            return (base[0], base[1] + (("+",),)) if base and base[1] and base[1][-1][0] == "as" else base
        if kind == "comma":
            return self.chain(node[2])
        if kind == "assign":
            return self.chain(node[2])
        return None

    def values(self, node):
        """What a pointer expression can be: ("&", chain), ("=", chain), or None for unknown."""
        kind = node[0]
        if kind == "cast":
            return self.values(node[2])
        if kind == "cond":
            return [*self.values(node[2]), *self.values(node[3])]
        if kind == "comma":
            return self.values(node[2])
        if kind == "assign" and node[1] == "=":
            return self.values(node[3])
        if kind == "number" and number(node[1]) == 0 or kind == "name" and node[1] == "NULL":
            return []
        if kind == "unary" and node[1] == "&":
            chain = self.chain(node[2])
            return [("&", chain) if chain else None]
        if kind in ("name", "member", "index", "unary", "call", "binary", "step"):
            chain = self.chain(node)
            return [("=", (chain[0], chain[1] + self.moved(node, chain[1]))) if chain else None]
        return [None]

    @staticmethod
    def moved(node, steps):
        """The step for a pointer that is moved by a fixed number, as in header + 1, which is behind the object."""
        fixed = node[0] == "binary" and node[1] in "+-" and node[3][0] == "number"
        return (("+", 1),) if fixed and (not steps or steps[-1][0] != "+") else ()

    def positions(self, node, where=()):
        """Names in an initializer with their place in it, for tables of function pointers."""
        if node[0] == "list":
            return [entry for at, value in node[1] for entry in self.positions(value, where + at)]
        while node[0] == "cast" or node[0] == "unary" and node[1] == "&":
            node = node[2]
        return [(where, node[1], node[3][1])] if node[0] == "name" and node[2] is None else []

    def reads(self, node):
        """Every variable or field whose value this expression uses."""
        queue = [node]
        while queue:
            node = queue.pop()
            self.p.meter.spend(2)
            if self.exact(node):
                chain = self.chain(node)
                if chain is not None:
                    yield chain
                    continue
            elif node[0] == "call" and node[1][0] == "name" and node[1][2] is None:
                yield ("call", node[1][1]), ()
                queue += reversed(node[2])
                continue
            queue += reversed(parts(node))

    def jumped(self, start, end):
        """Keep each goto in a statement that did not parse, and the labels at the end of an asm goto."""
        words = [token[0] for token in self.p.t[start:end]]
        self.p.meter.spend(len(words))
        if "goto" not in words:
            return
        first, base, line = len(self.f.exits), len(self.f.guards), self.p.t[start][1]
        names = [after for word, after in zip(words, words[1:]) if word == "goto"]
        if "(" in names:
            names += words[len(words) - words[::-1].index(":"):] if ":" in words else []
        for name in dict.fromkeys(names):
            if WORD.match(name) and name not in KEYWORDS:
                self.label(name)["gotos"].append((line, self.held(), self.p.run))
                self.leave("goto", line, name)
        self.may_leave("a statement that was not understood" if words[0] not in ATTRIBUTES else "asm goto", line, first,
                       len(self.f.exits), base)

    def loose(self, start, end):
        """Keep the names in a statement that did not parse, with what happens to them unknown."""
        tokens = self.p.t[start:end]
        self.p.meter.spend(len(tokens))
        index = 0
        while index < len(tokens):
            word = tokens[index][0]
            before = tokens[index - 1][0] if index else ""
            if WORD.match(word) and word not in KEYWORDS and before not in (".", "->", "goto", "struct", "union", "enum"):
                steps, step = [], index + 1
                while step + 1 < len(tokens) and tokens[step][0] in (".", "->"):
                    steps.append((tokens[step][0], tokens[step + 1][0]))
                    step += 2
                local = next((i for i in range(len(self.f.variables) - 1, -1, -1)
                              if self.f.variables[i][0] == word), None)
                if steps or step >= len(tokens) or tokens[step][0] != "(":
                    root = ("global", word) if local is None else ("local", local)
                    self.access("other", (root, tuple(steps)), tokens[index])
                if local is not None and not steps:
                    self.assigned(local, None, "a statement that was not understood", tokens[index][1])
                index = step
            else:
                index += 1


def parts(node):
    """The expressions directly inside one."""
    kind = node[0]
    if kind in ("member", "sizeof", "name"):
        return [node[1]] if kind == "member" else []
    if kind in ("index", "comma"):
        return [node[1], node[2]]
    if kind in ("unary", "step", "cast"):
        return [node[2]]
    if kind in ("assign", "binary"):
        return [node[2], node[3]]
    if kind == "cond":
        return [node[1], node[2], node[3]]
    if kind == "call":
        return [node[1], *node[2]]
    if kind == "list":
        return [value for _, value in node[1]]
    return []


def chain_root(chain):
    return chain[0][1] if chain else None


# ---------------------------------------------------------------- one file


def atoms(when):
    """The names and comparisons a condition depends on."""
    queue = [part[0] for part in when]
    while queue:
        tree = queue.pop()
        if type(tree) is tuple:
            if tree[0] == "atom":
                yield tree[1]
            else:
                queue += tree[1:]


def read(source, lookup, resolve, typedefs, built=None):
    """Parse one file in every useful set of branches and merge what each one says.

    `built` holds what a compile database says about the names in #if lines, if there is one.
    That set of branches is read first.
    """
    facts = Facts(source.path)
    packed = source.items
    # The whole file is gone through several times here, so it is worth making its tokens only once.
    source.items = [(kind, value[:] if kind == "text" else value, when, start) for kind, value, when, start in packed]
    try:
        return _read(source, lookup, resolve, typedefs, built, facts)
    finally:
        source.items = packed


def _read(source, lookup, resolve, typedefs, built, facts):
    try:
        source.meter.spend(sum(len(item[2]) for item in source.items))
        branches = list(dict.fromkeys(item[2] for item in source.items if item[2]))
        chosen, facts.missed_branches, facts.dead = assignments(branches, source.meter)
    except TooMuch:
        facts.over = True
        return facts
    facts.over = source.failed
    if built is not None:
        chosen.insert(0, built)
    covered, several, used = set(), [], {}
    parts = []

    def one(known, variant, fresh):
        part = Facts(source.path)
        expander = Expander(source, known, lookup, resolve, variant)
        parts.append(part)
        tokens = expander.stream()
        if fresh is not None and not variant:
            # Read again where a macro now means something else, even with no #if on the spot.
            fresh += [(place, place) for place, found in expander.used.items() if not found <= used.get(place, set())]
            fresh += [(place, place) for place in used if place not in expander.used]
        for place, found in expander.used.items():
            used.setdefault(place, set()).update(found)
        part.unexpanded, part.stuck = expander.unexpanded, expander.stuck
        part.inlined, part.replaced = expander.inlined, expander.replaced
        part.used = {number for found in expander.used.values() for number in found}
        Parser(source, tokens, set(typedefs), part, fresh).file()
        if variant:
            # Another definition of a macro may not fit here. The first reading already covers this code.
            part.unread, part.lost = [], []
            for function in part.functions:
                function.unread = []
        return expander

    try:
        for index, known in enumerate(chosen):
            fresh = None
            live = {item[2] for item in source.items if item[2] and holds(item[2], known)}
            if index:
                fresh = [(value[0][2], value[-1][3]) for kind, value, when, _ in source.items
                         if kind == "text" and when in live - covered]
            covered |= live
            known_places = {place for places in several for place in places}
            several.append({place: count for place, count in one(known, 0, fresh).several.items()
                            if place not in known_places})
        for known, places in zip(chosen, several):
            for variant in range(1, min(MAX_VARIANTS, max(places.values(), default=1))):
                one(known, variant, [(place, place) for place, count in places.items() if count > variant])
    except TooMuch:
        facts.over = True       # what was read so far still counts
    return merge(facts, parts)


def merge(facts, parts):
    functions = {}
    unread, unexpanded = {}, {}
    for part in parts:
        for name, struct in part.structs.items():
            known = facts.structs.setdefault(name, struct)
            for field, value in struct["fields"].items():
                known["fields"].setdefault(field, value)
        facts.enums.update(part.enums)
        for name, value in part.typedefs.items():
            facts.typedefs.setdefault(name, value)
        for name, value in part.prototypes.items():
            facts.prototypes.setdefault(name, value)
        seen = {(v.name, v.line): v for v in facts.variables}
        for variable in part.variables:
            if (variable.name, variable.line) not in seen:
                facts.variables.append(variable)
        for function in part.functions:
            functions.setdefault((function.name, function.line), []).append(function)
        if part.outside:
            facts.outsides.append(part.outside)
        for line, why in part.unread:
            unread[line, why] = unread.get((line, why), 0) + 1
        facts.lost += part.lost
        for name in ("named", "used", "stuck", "inlined", "replaced", "offsets"):
            getattr(facts, name).update(getattr(part, name))
        unexpanded.update(dict.fromkeys(part.unexpanded))
    # A piece that one set of branches could not read may be fine in another.
    facts.unread = sorted(unread)
    facts.unexpanded = list(unexpanded)
    # The same function read under other branches stays a separate reading. Joining them
    # by hand would mix up variable numbers and conditions. Queries drop repeated sites.
    for readings in functions.values():
        facts.functions += readings
    return facts


def share(facts):
    """Keep only one of all equal tuples and texts in what a file says. More than half of them are repeated."""
    known = {}      # text, number, or the parts of a tuple -> the one that stays
    done = {}       # id of a value -> (what stays instead, the value, so that nothing else gets its id)

    def one(value):
        kind = type(value)
        if kind is str or kind is int:
            return known.setdefault(value, value)
        if value is None or kind is bool:
            return value
        found = done.get(id(value))
        if found is not None:
            return found[0]
        if kind is tuple or kind is Exit or kind is Leaving or kind is frozenset:
            parts = [one(part) for part in value]
            # Parts are the same if they are one object. Comparing them would mix up 1 and True, and take longer.
            key = kind, *map(id, parts)
            found = known.get(key)
            if found is None:
                known[key] = found = (tuple(parts) if kind is tuple else frozenset(parts) if kind is frozenset
                                      else kind._make(parts))
            done[id(value)] = found, value
            return found
        done[id(value)] = value, value
        if kind is list:
            value[:] = [one(part) for part in value]
        elif kind is dict:
            items = [(one(key), one(part)) for key, part in value.items()]
            value.clear()
            value.update(items)
        elif kind is set:
            parts = [one(part) for part in value]
            value.clear()
            value.update(parts)
        elif hasattr(value, "__slots__"):
            for name in value.__slots__:
                setattr(value, name, one(getattr(value, name)))
        elif hasattr(value, "__dict__"):
            for name, part in list(value.__dict__.items()):
                setattr(value, name, one(part))
        return value

    try:
        return one(facts)
    finally:
        known.clear()       # `one` refers to itself, so this would stay in memory for long
        done.clear()


# ---------------------------------------------------------------- includes


class Includes:
    """Find included files by name in the project. A build's -I paths only settle ties."""

    def __init__(self, paths):
        self.paths = paths
        self.ends = {}
        for path in paths:
            self.ends.setdefault(posixpath.basename(path), []).append(path)
        self.known = {}

    def resolve(self, path, name, folders=()):
        key = (posixpath.dirname(path), name, folders)
        if key not in self.known:
            self.known[key] = self._resolve(*key)
        return self.known[key]

    def _resolve(self, folder, name, folders):
        for base in (folder, *folders):
            direct = posixpath.normpath(posixpath.join(base, name))
            if direct in self.paths:
                return direct
        tail = "/" + posixpath.normpath(name).lstrip("./")
        found = [path for path in self.ends.get(posixpath.basename(name), []) if ("/" + path).endswith(tail)]
        if not found:
            return None

        def near(path):
            shared = 0
            for one, two in zip(folder.split("/"), path.split("/")):
                if one != two:
                    break
                shared += 1
            return -shared, path.count("/"), path

        return min(found, key=near)
