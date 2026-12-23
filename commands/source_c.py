"""Read C source text into facts for tracing, with no compiler, headers or build.

Every branch of every #if is read. A file is parsed once for each set of branches that can be
on together, so braces stay balanced. Macros defined in the project are expanded. The reader
never guesses past code it cannot follow: it records the place as unread and goes on.
"""

import bisect
import posixpath
import re


MAX_PASSES = 8
MAX_VARIANTS = 4
MAX_EXPANSION = 50_000
MAX_NESTED = 120         # macros inside macros
MAX_KEY = 200            # characters of a printed name
MAX_CONDITION = 600      # words in one #if
MAX_DEPTH = 150
MAX_RETRIES = 50        # statements in one function that do not parse
TEXTUAL = (".def", ".inc", ".tbl", ".x", ".c")

TOKEN = re.compile(
    r'(?P<space>(?:[ \t\r\f\v\n]|\\\r?\n)+|//(?:\\\r?\n|[^\n])*|/\*.*?(?:\*/|\Z))'
    r'|(?P<string>(?:u8|[uUL])?"(?:\\.|[^"\\\n])*"?|(?:[uUL])?\'(?:\\.|[^\'\\\n])*\'?)'
    r'|(?P<word>[A-Za-z_$][\w$]*)|(?P<number>\.?\d(?:[eEpP][+-]|[\w.])*)'
    r'|(?P<punct>\.\.\.|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[*/%+\-&|^]=|\#\#|[^\s\w])', re.S)
WORD = re.compile(r"[A-Za-z_$][\w$]*\Z")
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


# Tokens are (text, line, start, end, macro). A token from a macro has the place of its use.


class Macro:
    __slots__ = ("name", "params", "variadic", "body", "path", "line", "when")

    def __init__(self, name, params, variadic, body, path, line, when):
        self.name, self.params, self.variadic, self.body = name, params, variadic, body
        self.path, self.line, self.when = path, line, when

    def shape(self):
        return self.params is None, len(self.params or ()), self.variadic, tuple(token[0] for token in self.body)


# ---------------------------------------------------------------- #if conditions

# A condition is a constant, an atom, or not/and/or over them. Atoms are "D:NAME" for
# defined(NAME), "NAME" for its value, or the text of a comparison.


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
        if value is None and known.get("D:" + name) is False and WORD.match(name):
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


def satisfy(tree, want, known):
    """Extend `known` so the condition has the wanted value, or return None."""
    now = truth(tree, known)
    if now is not None:
        return known if now is want else None
    if tree[0] == "atom":
        name = tree[1]
        known = {**known, name: want}
        if want and WORD.match(name):
            known["D:" + name] = True
        return known
    if tree[0] == "not":
        return satisfy(tree[1], not want, known)
    if (tree[0] == "and") is want:
        known = satisfy(tree[1], want, known)
        return known if known is None else satisfy(tree[2], want, known)
    found = satisfy(tree[1], want, known)
    return found if found is not None else satisfy(tree[2], want, known)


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


def reach(when, known):
    for tree, want, _ in when:
        known = satisfy(tree, want, known)
        if known is None:
            return None
    return known


def assignments(branches):
    """Choose branch sets that together turn on every branch that can be on."""
    left = [when for when in branches if reach(when, {}) is not None]
    dead = len(branches) - len(left)
    chosen = []
    while left and len(chosen) < MAX_PASSES:
        known = {}
        for when in left:
            known = reach(when, known) or known
        chosen.append(known)
        left = [when for when in left if not holds(when, known)]
    return chosen or [{}], len(left), dead


def when_text(when):
    return [text for _, _, text in when]


# ---------------------------------------------------------------- lexing


class Source:
    """One file as segments of tokens, each under its #if condition."""

    def __init__(self, path, text):
        self.path, self.text = path, text
        self.items = []         # (kind, value, when, offset)
        self.macros = []
        self.includes = []      # (name, quoted, line, #if condition)
        self.typedefs = set()
        self.defined = set()    # names that look like function definitions
        self.problems = []      # lines
        self._lex()
        self.starts = [item[3] for item in self.items]
        self._typedefs()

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
        text = " ".join(self.text[rest[0][2]:end].split()) if rest else ""
        text = re.sub(r"/\*.*?(?:\*/|\Z)|//.*", "", text.replace("\\ ", "")).strip()
        if name in ("if", "ifdef", "ifndef"):
            if name == "if":
                tree = condition([word[0] for word in rest])
            else:
                tree = condition(["defined", *[word[0] for word in rest[:1]]])
            named = [word for word in rest if word[0] not in "()"]
            # A guard can stand inside an #if, but only before any code of the file.
            outer = not stack or not self.macros and all(item[0] == "include" for item in self.items)
            guard = outer and (name == "ifndef" and self._guard(rest, end) or name == "if" and len(named) == 3 and (
                [word[0] for word in named[:2]] == ["!", "defined"] and self._guard(named[2:], end)))
            want = name != "ifndef"
            shown = text if name == "if" else f"{'' if want else '!'}defined({text})"
            entry = {"outer": when, "before": [], "guard": guard}
            stack.append(entry)
            if guard:
                return when
            entry["before"].append((tree, want, shown))
            return when + ((tree, want, shown),)
        if name in ("elif", "elifdef", "elifndef", "else") and stack:
            entry = stack[-1]
            past = tuple((tree, not want, f"!({shown})") for tree, want, shown in entry["before"])
            if entry["guard"]:
                past = ((False, True, "else of an include guard"),)
            if name == "else":
                return entry["outer"] + past
            words = [word[0] for word in rest]
            tree = condition(words if name == "elif" else ["defined", *words[:1]])
            want = name != "elifndef"
            entry["before"].append((tree, want, text))
            return entry["outer"] + past + ((tree, want, text),)
        if name == "endif" and stack:
            return stack.pop()["outer"]
        if name == "define" and rest:
            self._define(rest, line, start, when)
        elif name == "undef" and rest:
            self.items.append(("undef", rest[0][0], when, start))
        elif name in ("include", "include_next", "import") and rest:
            if rest[0][0].startswith('"'):
                target, quoted = rest[0][0].strip('"'), True
            else:
                target, quoted = "".join(word[0] for word in rest).strip("<>"), False
            self.includes.append((target, quoted, line, when))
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

    def _typedefs(self):
        for kind, tokens, _, _ in self.items:
            if kind != "text":
                continue
            for index, token in enumerate(tokens):
                if token[0] == "(" and index > 1 and defines(tokens, index - 1, group_end(tokens, index)):
                    self.defined.add(tokens[index - 1][0])
                if token[0] != "typedef":
                    continue
                depth, last = 0, None
                for step in range(index + 1, len(tokens)):
                    word = tokens[step][0]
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

    def when(self, offset):
        """The #if condition at a place in the file."""
        index = bisect.bisect_right(self.starts, offset) - 1
        return self.items[index][2] if index >= 0 else ()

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
            if macro is not None and token[4] is None and self._declares(tokens, index, macro):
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
                args, end = self._arguments(tokens, end, macro)
                if args is None:
                    self.unexpanded.append((token[1], word))
                    out.append(token)
                    index += 1
                    continue
                body = macro.body
            self.used.setdefault(token[2], set()).add(id(macro))
            if self.level == 1:
                self.cost = 0       # each use in the source has its own allowance
            place = (token[1], token[2], max(token[3], tokens[end - 1][3]), token[4] or word)
            self.cost += len(body)
            if self.cost > MAX_EXPANSION or len(hidden) > MAX_NESTED:
                self.unexpanded.append((token[1], word))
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
            if self.cost > MAX_EXPANSION:
                self.unexpanded.append((token[1], word))
                out.append(token)
                index += 1
                continue
            result = self.expand(result, hidden | {word})
            # A macro that expands to a function-like macro's name takes its arguments from here.
            if result and end < size and tokens[end][0] == "(" and WORD.match(result[-1][0]):
                last = self.find(result[-1][0], token[2]) if result[-1][0] not in hidden | {word} else None
                if last is not None and last.params is not None:
                    out.extend(result[:-1])
                    tokens = [result[-1], *tokens[end:]]
                    index, size = 0, len(tokens)
                    continue
            out.extend(result)
            index = end
        return out

    @staticmethod
    def _declares(tokens, index, macro):
        """Whether this is a function or variable that shares its name with a macro for other builds."""
        if index == 0 or index + 1 >= len(tokens):
            return False
        before, after = tokens[index - 1][0], tokens[index + 1][0]
        if macro.params is not None:
            if after != "(":
                return False
            end = group_end(tokens, index + 1)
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

    __slots__ = ("kind", "op", "step", "chain", "line", "last", "macro", "guards", "run", "callee", "arg", "value",
                 "when")

    def __init__(self, kind, chain, line, macro, guards, run, when, **more):
        self.kind, self.chain, self.line, self.macro = kind, chain, line, macro
        self.guards, self.run, self.when = guards, run, when
        self.op = self.step = self.callee = self.arg = self.value = None
        self.last = line        # the last line of a macro use that covers several
        for name, value in more.items():
            setattr(self, name, value)

    def key(self):
        return self.kind, self.op, self.chain, self.line, self.callee, self.arg


class Call:
    __slots__ = ("name", "chain", "args", "texts", "line", "macro", "guards", "run", "when")

    def __init__(self, name, chain, args, texts, line, macro, guards, run, when):
        self.name, self.chain, self.args, self.texts = name, chain, args, texts
        self.line, self.macro, self.guards, self.run, self.when = line, macro, guards, run, when

    def key(self):
        return self.name, self.chain, self.line, tuple(self.texts)


class Function:
    def __init__(self, name, path, line):
        self.name, self.path, self.line, self.end = name, path, line, line
        self.static = False
        self.type = None            # return type
        self.params = 0
        self.variables = []         # (name, type, parameter index or None, line)
        self.assigns = {}           # variable index -> [(values, text, line, reads, guards)]
        self.accesses, self.calls, self.returns = [], [], []
        self.guards = []            # (kind, text, line, reads)
        self.labels = {}            # name -> {"line", "run", "falls", "gotos": [(line, guards, run)]}
        self.keys = []              # (key, chain, line, when)
        self.stores = []            # (chain, values, line)
        self.runs = 0
        self.when = ()
        self.unread = []            # lines


class Variable:
    __slots__ = ("name", "type", "path", "line", "static", "extern", "values", "when", "init")

    def __init__(self, name, type_, path, line, static, extern, values, when, init):
        self.name, self.type, self.path, self.line = name, type_, path, line
        self.static, self.extern, self.values, self.when, self.init = static, extern, values, when, init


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
        self.outside = None     # accesses in file-scope initializers
        self.unread = []        # (line, why)
        self.unexpanded = []
        self.missed_branches = 0
        self.dead_branches = 0


# ---------------------------------------------------------------- parsing


class Parser:
    def __init__(self, source, tokens, typedefs, facts, fresh=None):
        self.source, self.t, self.typedefs, self.facts = source, tokens, typedefs, facts
        self.fresh = fresh      # (start, end) spans worth reading again, or None for everything
        self.i, self.n = 0, len(tokens)
        self.function = None
        self.depth = 0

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
        tokens = self.t[first:last]
        if not tokens:
            return ""
        start, end = tokens[0], tokens[-1]
        before = self.t[first - 1] if first else None
        inside = start[4] and before and before[4] and before[2] == start[2]
        if inside or start[2] > end[2]:
            return re.sub(r" ?(->|\.|\[|\]|\)|;|,|\+\+|--) ?", r"\1", " ".join(token[0] for token in tokens)
                          ).replace("( ", "(").replace(",", ", ").replace("! ", "!").strip()
        return self.source.snippet(start[2], end[3])

    # -- declarations

    def specifiers(self):
        """Return (type, flags) or raise. The type is (base, ()) until a declarator adds to it."""
        base, flags, basic = None, set(), []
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
        kind, line, start = self.word(), self.t[self.i][1], self.t[self.i][2]
        self.i += 1
        self.attributes()
        tag = self.name()
        if tag:
            self.i += 1
        self.attributes()
        name = tag or f"@{self.source.path}:{line}:{start}"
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
                    self.i += 1
                else:
                    type_, _ = self.specifiers()
                    name, full, _ = self.declarator(type_)
                    if full[1] and full[1][0][0] == "[":
                        full = (full[0], ("*",) + full[1][1:])
                    found.append((name, full, line))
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
        if self.take("="):
            if self.facts.outside is None:
                self.facts.outside = Function(None, self.source.path, 0)
            self.function = self.facts.outside
            self.scopes, self.stack, self.run = [{}], [], 0
            expression = self.initializer()
            Walker(self).visit(expression)
            values = Walker(self).values(expression)
            init = Walker(self).positions(expression)
            self.function = None
        self.facts.variables.append(
            Variable(name, full, self.source.path, line, "static" in flags, "extern" in flags and not values,
                     values, when, init))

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
        function.static = "static" in flags
        function.type = (full[0], full[1][1:])
        function.when = self.source.when(self.t[start][2])
        function.params = len(params)
        self.function = function
        self.scopes = [{}]
        for index, (field, kind, at) in enumerate(params):
            self.scopes[0][field] = len(function.variables)
            function.variables.append((field, kind, index, at))
        self.stack, self.run = [], 0
        body = self.i
        try:
            block = self.block()
        except Unread:
            # Statements recover on their own, so only a missing brace ends here.
            self.i = body
            raise
        function.end = self.t[self.i - 1][1]
        self.scopes = [dict(self.scopes[0])]
        Walker(self).statements(block)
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
        return step > 1 and bool(self.name(step)) and self.word(step + 1) in (";", "=", ",", "[")

    def local(self, line):
        type_, flags = self.specifiers()
        found = []
        while self.word() != ";":
            mark = self.i
            name, full, _ = self.declarator(type_)
            self.attributes()
            if "typedef" in flags:
                self.facts.typedefs.setdefault(name, full)
                self.typedefs.add(name)
            elif name and full[1][:1] != ("()",) and "extern" not in flags:
                index = len(self.function.variables)
                at = self.t[mark][1]
                self.function.variables.append((name, full, None, at))
                self.scopes[-1][name] = index
                if self.take("="):
                    start = self.i
                    value = self.initializer()
                    found.append(("set", index, value, self.text(start, self.i), at))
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

    # -- guards and runs

    def push(self, kind, text, line, test=None):
        reads = tuple(dict.fromkeys(self.reads(test))) if test is not None else ()
        self.f.guards.append((kind, text, line, reads))
        self.p.stack.append(len(self.f.guards) - 1)

    def cut(self, size):
        del self.p.stack[size:]

    def split(self):
        self.f.runs += 1
        self.p.run = self.f.runs

    def statements(self, node):
        """Visit one statement. Return True if control never goes on to the next one."""
        kind = node[0]
        if kind == "block":
            return self.sequence(node[1])
        if kind == "expression":
            self.visit(node[1])
            value = node[1]
            return value[0] == "call" and value[1][0] == "name" and value[1][1] in NO_RETURN
        if kind == "set":
            _, index, value, text, line = node
            self.visit(value)
            self.assigned(index, value, text, line)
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
            return True
        if kind == "goto":
            self.label(node[1])["gotos"].append((node[2], tuple(self.p.stack), self.p.run))
            return True
        if kind in ("break", "continue"):
            return True
        if kind == "label":
            # A goto can arrive here, so earlier exits no longer guard what follows.
            before = self.p.run
            self.p.stack[:] = [i for i in self.p.stack if self.f.guards[i][0] not in ("early-exit", "label")]
            self.split()
            self.label(node[1]).update(line=node[2], run=self.p.run, before=before)
            self.push("label", node[1], node[2])
            return False
        if kind == "loose":
            self.loose(node[1], node[2])
        elif kind == "asm":
            self.loose(node[1], node[2])
        return False

    def label(self, name):
        return self.f.labels.setdefault(name, {"line": None, "run": None, "before": None, "falls": True, "gotos": []})

    def sequence(self, children):
        leaves = False
        for child in children:
            if child[0] == "label":
                falls = not leaves
                self.statements(child)
                self.f.labels[child[1]]["falls"] = falls
                leaves = False
                continue
            leaves = self.statements(child) or leaves
        return leaves

    def body(self, node):
        """Visit an arm or a loop body as its own scope of early exits."""
        size = len(self.p.stack)
        leaves = self.sequence(node[1]) if node[0] == "block" else self.statements(node)
        self.cut(size)
        return leaves

    def branch(self, node):
        size = len(self.p.stack)
        exits, all_leave = [], node[2] is not None
        for test, text, line, arm in node[1]:
            self.visit(test)
            self.push("if", text, line, test)
            self.split()
            leaves = self.body(arm)
            self.cut(len(self.p.stack) - 1)
            exits.append((leaves, f"!({text})", line, test))
            all_leave = all_leave and leaves
            self.split()
            self.push("else", f"!({text})", line, test)
        last = self.body(node[2]) if node[2] is not None else False
        self.cut(size)
        self.split()
        if last and node[2] is not None:
            if len(node[1]) == 1 and not exits[0][0]:
                test, text, line, _ = node[1][0]
                self.push("early-exit", text, line, test)
        else:
            for leaves, text, line, test in exits:
                if leaves:
                    self.push("early-exit", text, line, test)
                else:
                    break
        return all_leave and last

    def repeat(self, node):
        size = len(self.p.stack)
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
                # after it unless one of them is a break.
                leaves = self.sequence(arm[1]) if arm[0] == "block" else self.statements(arm)
                if self.breaks(arm):
                    self.cut(size)
                    self.split()
                    return False
                return leaves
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
        return bool(forever) and not self.breaks(arm)

    def breaks(self, node):
        kind = node[0]
        if kind == "break":
            return True
        if kind == "block":
            return any(self.breaks(child) for child in node[1])
        if kind == "if":
            return any(self.breaks(arm[3]) for arm in node[1]) or node[2] is not None and self.breaks(node[2])
        return False

    def switch(self, node):
        _, test, text, line, arm = node
        self.visit(test)
        size = len(self.p.stack)
        cases, fresh, default, leaves, broke = [], True, False, False, False
        for child in arm[1] if arm[0] == "block" else [arm]:
            if child[0] == "case":
                if fresh and leaves or not cases:
                    cases = []
                if not fresh and leaves:
                    cases = []
                default = default or child[1] is None
                cases.append(("case " + child[1]) if child[1] is not None else "default")
                self.cut(size)
                self.split()
                self.push("case", f"switch ({text}) " + ", ".join(cases), child[2], test)
                fresh, leaves = True, False
                continue
            fresh = False
            broke = broke or self.breaks(child)
            if child[0] == "label":
                self.sequence([child])
                leaves = False
            else:
                leaves = self.statements(child) or leaves
        self.cut(size)
        self.split()
        return default and leaves and not broke

    # -- expressions

    def access(self, kind, chain, token, **more):
        if chain is None:
            return
        access = Access(kind, chain, token[1], token[4], tuple(self.p.stack), self.p.run,
                        self.p.source.when(token[2]), **more)
        if token[4]:
            access.last += self.p.source.text.count("\n", token[2], token[3])
        self.f.accesses.append(access)

    def visit(self, node, role="read", **more):
        kind = node[0]
        if kind in ("name", "member", "index"):
            self.place(node, role, **more)
        elif kind == "assign":
            self.assign(node)
        elif kind == "step":
            _, op, target, token = node
            self.visit(target, "rmw", op=op, step=1 if op == "++" else -1)
        elif kind == "unary":
            _, op, target, token = node
            if op == "&":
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
            elif inner[0] == "name":
                if inner is not node and inner[2] is None and inner[1] != chain_root(chain):
                    self.access("read", (("global", inner[1]), ()), inner[3])
                return
            else:
                self.visit(inner)
                return

    def assign(self, node):
        _, op, left, right, token, text, _ = node
        target = self.chain(left)
        if op == "=":
            same = right
            if same[0] == "binary" and same[1] in ("+", "-", "|", "&", "*", "^", "<<", ">>", "/", "%"):
                first, second = self.chain(same[2]), self.chain(same[3])
                other = same[3] if first == target else same[2] if second == target and same[1] in "+*|&^" else None
                if target is not None and other is not None:
                    self.visit(left, "rmw", op=same[1] + "=", step=self.amount(same[1], other), value=text)
                    self.visit(other)
                    return
            self.visit(left, "write", value=text)
            self.visit(right)
            for index in [target[0][1]] if target and target[0][0] == "local" and not target[1] else []:
                self.assigned(index, right, text, token[1])
            if target and not (target[0][0] == "local" and not target[1]):
                self.f.stores.append((target, tuple(self.values(right)), token[1]))
            return
        self.visit(left, "rmw", op=op, step=self.amount(op[0], right) if op in ("+=", "-=") else None, value=text)
        self.visit(right)
        if target and target[0][0] == "local" and not target[1]:
            self.assigned(target[0][1], right, f"{op} {text}", token[1], add=True)

    @staticmethod
    def amount(op, node):
        value = number(node[1]) if node[0] == "number" else None
        return value if value is None or op == "+" else -value if op == "-" else None

    def assigned(self, index, value, text, line, add=False):
        values = () if add else tuple(self.values(value))
        self.f.assigns.setdefault(index, []).append((values, text, line, tuple(self.reads(value)), tuple(self.p.stack)))

    def call(self, node):
        _, target, args, texts, token = node
        while target[0] == "unary" and target[1] == "*":
            target = target[2]
        name = target[1] if target[0] == "name" and target[2] is None else None
        chain = None if name else self.chain(target)
        if name is None and target[0] != "name":
            self.visit(target)
        guards, run = tuple(self.p.stack), self.p.run
        for index, arg in enumerate(args):
            self.visit(arg, "arg", callee=name or "a function pointer", arg=index)
        self.f.calls.append(Call(name, chain, tuple(tuple(self.values(arg)) for arg in args), texts, token[1], token[4],
                                 guards, run, self.p.source.when(token[2])))
        self.call_keys(args, token)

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
        kind = node[0]
        if kind == "member":
            return node[4]
        if kind == "index":
            return self.token(node[1]) or node[4]
        if kind == "name":
            return node[3]
        if kind in ("cast", "unary", "step"):
            return self.token(node[2]) or (node[3] if kind != "cast" else None)
        if kind == "call":
            return node[4]
        return self.p.t[max(0, min(self.p.i, self.p.n) - 1)]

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
            return base[0], base[1] + (("as", node[1]),)
        if kind == "call":
            target = node[1]
            if target[0] == "name" and target[2] is None:
                return ("call", target[1]), ()
            base = self.chain(target)
            return base and (base[0], base[1] + (("()",),))
        if kind == "binary" and node[1] in "+-":
            return self.chain(node[2]) or self.chain(node[3])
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
        if kind in ("name", "member", "index", "unary", "call", "binary"):
            chain = self.chain(node)
            return [("=", chain) if chain else None]
        return [None]

    def positions(self, node, where=()):
        """Names in an initializer with their place in it, for tables of function pointers."""
        if node[0] == "list":
            return [entry for at, value in node[1] for entry in self.positions(value, where + at)]
        while node[0] == "cast" or node[0] == "unary" and node[1] == "&":
            node = node[2]
        return [(where, node[1], node[3][1])] if node[0] == "name" and node[2] is None else []

    def reads(self, node):
        """Every variable or field whose value this expression uses."""
        kind = node[0]
        if kind in ("name", "member", "index") or kind == "unary" and node[1] == "*":
            chain = self.chain(node)
            if chain is not None:
                yield chain
            return
        if kind == "call":
            target = node[1]
            if target[0] == "name" and target[2] is None:
                yield ("call", target[1]), ()
                node = node[1:]
        for child in node[1:]:
            if type(child) is tuple and child and type(child[0]) is str and child[0] in NODES:
                yield from self.reads(child)
            elif type(child) is list:
                for item in child:
                    if type(item) is tuple and item and item[0] in NODES:
                        yield from self.reads(item)

    def loose(self, start, end):
        """Keep field uses in a statement that did not parse, with their kind unknown."""
        tokens = self.p.t[start:end]
        index = 0
        while index < len(tokens):
            word = tokens[index][0]
            if WORD.match(word) and word not in KEYWORDS and (index == 0 or tokens[index - 1][0] not in (".", "->")):
                steps, step = [], index + 1
                while step + 1 < len(tokens) and tokens[step][0] in (".", "->"):
                    steps.append((tokens[step][0], tokens[step + 1][0]))
                    step += 2
                if steps:
                    local = next((i for i in range(len(self.f.variables) - 1, -1, -1)
                                  if self.f.variables[i][0] == word), None)
                    root = ("global", word) if local is None else ("local", local)
                    self.access("other", (root, tuple(steps)), tokens[index])
                index = step
            else:
                index += 1


NODES = frozenset("name member index unary assign step binary cond comma cast call list string number sizeof "
                  "offsetof other".split())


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
    branches = list(dict.fromkeys(item[2] for item in source.items if item[2]))
    chosen, facts.missed_branches, facts.dead_branches = assignments(branches)
    if built is not None:
        chosen.insert(0, built)
    covered, several, used = set(), {}, {}
    parts = []

    def one(known, variant, fresh):
        part = Facts(source.path)
        expander = Expander(source, known, lookup, resolve, variant)
        tokens = expander.stream()
        if fresh is not None and not variant:
            # Read again where a macro now means something else, even with no #if on the spot.
            fresh += [(place, place) for place, found in expander.used.items() if not found <= used.get(place, set())]
        for place, found in expander.used.items():
            used.setdefault(place, set()).update(found)
        Parser(source, tokens, set(typedefs), part, fresh).file()
        part.unexpanded = expander.unexpanded
        if variant:
            # Another definition of a macro may not fit here. The first reading already covers this code.
            part.unread = []
            for function in part.functions:
                function.unread = []
        parts.append(part)
        return expander

    for index, known in enumerate(chosen):
        fresh = None
        live = {item[2] for item in source.items if item[2] and holds(item[2], known)}
        if index:
            fresh = [(value[0][2], value[-1][3]) for kind, value, when, _ in source.items
                     if kind == "text" and when in live - covered]
        covered |= live
        several.update(one(known, 0, fresh).several)
    for variant in range(1, min(MAX_VARIANTS, max(several.values(), default=1))):
        one(chosen[0], variant, [(place, place) for place, count in several.items() if count > variant])
    return merge(facts, parts)


def merge(facts, parts):
    functions, outside = {}, None
    unread = {}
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
            if outside is None:
                outside = part.outside
            else:
                known = {access.key() for access in outside.accesses}
                outside.accesses += [a for a in part.outside.accesses if a.key() not in known]
                known = set(outside.keys)
                outside.keys += [key for key in part.outside.keys if key not in known]
        for line, why in part.unread:
            unread[line, why] = unread.get((line, why), 0) + 1
        facts.unexpanded += [entry for entry in part.unexpanded if entry not in facts.unexpanded]
    # A piece that one set of branches could not read may be fine in another.
    facts.unread = sorted(unread)
    facts.outside = outside
    # The same function read under other branches stays a separate reading. Joining them
    # by hand would mix up variable numbers and conditions. Queries drop repeated sites.
    for readings in functions.values():
        facts.functions += readings
    return facts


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
