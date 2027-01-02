"""Find the words of a project's own list, see [text] in spt.toml, in one text. The time doesn't grow with the length of the list."""

import re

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
        self.uses, self.lengths = {}, {}  # by the pieces of a word, and by its first piece the numbers of pieces, longest first
        for word, use in listed.items():
            said = tuple(piece for _, _, piece in pieces(word))
            self.uses[said] = use
            self.lengths[said[0]] = sorted({*self.lengths.get(said[0], ()), len(said)}, reverse=True)

    def marked(self, text, txt_line):
        """The marks of a text that begins on this line of text.txt. At one place the longest word counts. What is inside a longer
        word of the list is not marked again, but of two words that share a part both are."""
        marks, last, seen, line_start = [], 0, 0, 0
        found = pieces(text) if self.uses else []
        for number, (start, _, first) in enumerate(found):
            for length in self.lengths.get(first.lstrip(), ()):
                said = (first.lstrip(), *(piece for _, _, piece in found[number + 1:number + length]))
                end = found[min(number + length, len(found)) - 1][1]
                if said in self.uses and not re.match(IN_WORD, text[end:end + 1]) and not re.match(IN_WORD, text[max(start - 1, 0):start]):
                    if end > last:
                        txt_line += text.count("\n", seen, start)
                        line_start = max(line_start, text.rfind("\n", seen, start) + 1)
                        marks.append({"found": text[start:end], "use": self.uses[said], "txt_line": txt_line, "column": start - line_start + 1})
                        last, seen = end, start
                    break
        return marks
