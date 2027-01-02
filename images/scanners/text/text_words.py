"""Find the words of a project's own list, see [text] in spt.toml, in one text."""

import re

# A word ends where no letter, digit, _ or accent of its own follows. So "list" is not in "lists", "list_2" or "blacklist".
IN_WORD = r"[\w\u0300-\u036f]"


class Words:
    """`listed` has each word and what to write instead, or None, as project_lists.py gives it."""

    def __init__(self, listed):
        # At one place the longest counts. A group for each tells which one it was: upper and lower case are the same, but not
        # the same text.
        ordered = sorted(listed, key=lambda word: (-len(word), word))
        self.uses = [listed[word] for word in ordered]
        each = "|".join("(" + r"\s+".join(re.escape(part.casefold()).replace("ss", "(?:ss|ß)") for part in word.split()) + ")" for word in ordered)
        # It looks ahead only, so that words which share a part are both found.
        self.pattern = re.compile(f"(?<!{IN_WORD})(?=(?:{each})(?!{IN_WORD}))", re.IGNORECASE) if ordered else None

    def marked(self, text, txt_line):
        """The marks of a text that begins on this line of text.txt. What is inside a longer word of the list is not marked again."""
        marks, last = [], 0
        for found in self.pattern.finditer(text) if self.pattern else ():
            start, end = found.span(found.lastindex)
            if end > last:
                line_start = text.rfind("\n", 0, start) + 1
                marks.append({"found": text[start:end], "use": self.uses[found.lastindex - 1], "txt_line": txt_line + text.count("\n", 0, start),
                              "column": start - line_start + 1})
                last = end
        return marks
