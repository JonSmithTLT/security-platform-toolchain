"""Which strings of an expression are one text. The readers of Python and of JavaScript share this, and nothing else uses it.

A reader goes through a file word by word, and says here what it meets: a value or a string, a bracket that opens or closes,
and each sign. Strings with + between them are one text, and each other part of the sum is {}:

    "a" + b + ("c" + d)     one text, a{}c{}
    "a %s" % b + "c"        {}c. What binds closer than + makes a value of both sides, and "a %s" is a text of its own
    ("a" + b).join("c")     a{} is a text of its own, and the call makes a value of it
"""

from typing import Any


class Chain(list):
    """Terms with + between them."""
    __slots__ = ()


class Term:
    """One part of a sum. `holds` is None for a value, the parts of strings that stand one after another, or a Chain in
    brackets. In -a and a % b the term begins at `start`, and what `holds` is only its last piece, which begins at `own`.
    `name` is how it is called if it is a function: log.error, open().log, table[] or (). Of more than 200 characters only the
    last names are kept, so that a long chain of calls does not take long."""
    __slots__ = ("start", "end", "holds", "own", "name")

    def __init__(self, start, end, holds, own, name):
        self.start, self.end, self.holds, self.own, self.name = start, end, holds, own, name

    def grow(self, more, end, longest=200):
        """What follows a name belongs to it. Of a very long one, the last part is enough."""
        self.name, self.end = self.name + more, end
        if len(self.name) > longest:
            self.name = self.name[-longest:].partition(".")[2] or self.name.rpartition(".")[2]
            if len(self.name) > 2 * longest and more[-1] in ")]":  # x()()()
                self.name = self.name[:longest]


class Open:
    """An open bracket, or whatever else holds a text of its own. The first one is the file itself."""
    __slots__ = ("kind", "start", "user", "chain", "term", "value", "alone")

    def __init__(self, kind, start, user):
        self.kind, self.start, self.user = kind, start, user  # `user` is what the texts in it are given to
        self.chain: Chain | tuple = ()  # A list only once something is in it, because a file can have millions of brackets
        self.term = None
        self.value = None   # Where a value began that waits for its next piece, as after a %. There is no term then
        self.alone = True   # Nothing but one sum stood in it until now


class Sums:
    """What is open, and the texts that were found: (start, end, kind, used_in, text)."""

    def __init__(self, joined):
        self.joined = joined  # Makes (text, whether it is empty) of some parts
        self.clean, self.found = True, []
        self.open: list[Any] = [Open("", 0, None)]  # A reader has its own kind of Open

    def operand(self, start, end, holds=None, name=""):
        """A value, a string or something in brackets."""
        top = self.open[-1]
        if top.term:
            self.beside(top.term, start)
            self.flush(top)  # Two values side by side, as in print "a"
        top.term = Term(start if top.value is None else top.value, end, holds, start, name)
        top.value = None

    def beside(self, term, _start):
        """A word or value right behind a string is a mistake, as in 'don't'."""
        self.clean = self.clean and type(term.holds) is not list

    def sign_before(self, start):
        """A sign in front of a value, as in -a."""
        top = self.open[-1]
        if top.term:
            self.flush(top)
        top.value = start if top.value is None else top.value

    def plus(self, top, minus=False):
        """A + or a - behind a term."""
        self.finish(top)
        if minus:  # a + "b" - c ends the text, and is a value in front of what follows
            top.value = top.chain[0].start
            self.tell(top.chain, top.user)
            top.chain = ()

    def times(self, top):
        """A sign that binds closer than +, behind a term."""
        self.release(top)
        top.value, top.term = top.term.start, None

    def release(self, top):
        """The term turns out to be a value, as in "a".join(b). What it held is a text of its own."""
        term = top.term
        if term.holds is not None:
            self.tell(Chain([Term(term.own, term.end, term.holds, term.own, "")]), top.user)
            term.holds = None
        return term

    def finish(self, top):
        if top.term.own != top.term.start:
            self.release(top)
        top.chain = top.chain or Chain()
        top.chain.append(top.term)
        top.term = None

    def flush(self, top, kind="string"):
        """A text ends here."""
        if top.term:
            self.finish(top)
        if top.chain:
            self.tell(top.chain, top.user, kind)
            top.chain = ()
        top.value, top.alone = None, False

    def tell(self, chain, user, kind="string"):
        """Write down the text of a sum, if a string is in it."""
        while len(chain) == 1 and type(chain[0].holds) is Chain:  # The brackets around it do not belong to it
            chain = chain[0].holds
        start, end, parts, strings, waiting = chain[0].start, chain[-1].end, [], False, chain[::-1]
        while waiting:
            holds = waiting.pop().holds
            if type(holds) is Chain:
                waiting += holds[::-1]
            else:
                strings = strings or holds is not None
                parts += [None] if holds is None else holds
        if strings:
            text, empty = self.joined(parts)
            self.found.append((start, end, "empty" if empty else kind, None if empty or kind == "docstring" else user, text))

    def opened_by(self, kinds, deepest=20):
        """Which open bracket ends here, or 0. What was left open in it is a mistake. Nobody looks far for it."""
        for depth in range(len(self.open) - 1, max(len(self.open) - 1 - deepest, 0), -1):
            if self.open[depth].kind in kinds:
                self.clean = self.clean and depth == len(self.open) - 1
                return depth
        self.clean = False
        return 0

    def end_group(self, top, end):
        """These brackets were around one sum and nothing else, so it goes on outside of them."""
        self.finish(top)
        one = top.chain[0]  # Brackets around one name or string change nothing: ("a").join is join
        self.operand(top.start, end, top.chain, one.name if len(top.chain) == 1 and one.own == one.start else "()")
