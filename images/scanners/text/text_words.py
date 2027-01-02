"""Find the words of a project's own list, see [text] in spt.toml, in one text. The time doesn't grow with the length of the list."""

import re

from spt_settings import SettingsError

LONGEST = 200  # characters. Without a limit, one entry could take minutes
# A word ends where no letter, digit, _ or accent of its own follows. So "list" is not in "lists", "list_2" or "blacklist".
IN_WORD = r"[\w\u0300-\u036f]"
PIECE = re.compile(rf"{IN_WORD}+|\S")


def pieces(text):
    """Its words and single signs, each with its place, and in a form that is the same for upper and lower case. One that white space
    stands before begins with a space."""
    found, end = [], 0
    for piece in PIECE.finditer(text):
        found.append((piece.start(), piece.end(), " " * (piece.start() > end) + piece[0].casefold()))
        end = piece.end()
    return found


class Words:
    """`listed` has each word and what to write instead, or None, as project_lists.py gives it."""

    def __init__(self, listed):
        self.tree = {}  # by the first piece of a word, then by the next one. None has what to write instead, where a word ends
        for word, use in listed.items():
            if len(word) > LONGEST:
                raise SettingsError(f"[text] in spt.toml: words has one of {len(word):,} characters, {word[:30]!r}... A word can have {LONGEST} at most")
            at = self.tree
            for _, _, piece in pieces(word):
                at = at.setdefault(piece, {})
            at[None] = use

    def marked(self, text, txt_line):
        """The marks of a text that begins on this line of text.txt. At one place the longest word counts. What is inside a longer
        word of the list is not marked again, but of two words that share a part both are."""
        marks, last, seen, line_start = [], 0, 0, 0
        found = pieces(text) if self.tree else []
        for number, (start, _, first) in enumerate(found):
            at, word = self.tree.get(first.lstrip()), None
            if at and re.match(IN_WORD, text[max(start - 1, 0):start]):
                continue
            while at:
                end = found[number][1]
                if None in at and not re.match(IN_WORD, text[end:end + 1]):
                    word = end, at[None]
                number += 1
                at = at.get(found[number][2]) if number < len(found) else None
            if word and word[0] > last:
                last, use = word
                txt_line += text.count("\n", seen, start)
                line_start = max(line_start, text.rfind("\n", seen, start) + 1)
                marks.append({"found": text[start:last], "use": use, "txt_line": txt_line, "column": start - line_start + 1})
                seen = start
        return marks
