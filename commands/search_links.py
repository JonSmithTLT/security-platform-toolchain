"""Find what a record connects to in the other collections, how sure that is, and why.

Links are worked out when they are asked for, from the names in the index and
from one table of terms: the strings, numbers and calls of code, and the names,
addresses and quotes in documents. So a link never outlives what it rests on.

strong    Two independent things agree, such as the name and a string, or a longer text is the same and nothing else has it.
likely    One thing says so, and nothing else fits as well.
possible  Other records fit as well, or something speaks against it.

A check such as assert() leaves its file, its line and often its function in a program. That names a function even where
the program has no name for it. But the compiler can build a function into the ones that call it, with its checks and
texts. So a function gets a sure link only if those callers are ruled out.
"""

import hashlib
import json
import math
import re
import time
import zlib


CERTAINTY = ("strong", "likely", "possible")
PROGRAM = ("function", "data_type", "string", "global")
# What Ghidra calls a thing whose name it does not know.
DEFAULT = re.compile(r"(?:thunk_)?(?:FUN|SUB|LAB|DAT|PTR|UNK|EXT|BYTE|switchD|caseD)_\w*|entry|_?DT_\w+")
# The compiler's copies of a function keep its name and add this.
COPY = re.compile(r"(?:\.(?:constprop|isra|part|cold|lto_priv|localalias|llvm|clone|\d+))+$")
WORD = re.compile(r"\w+")
CALL = re.compile(r"\b([A-Za-z_]\w{2,200})(?:\s?\(\)|\([^\s()])")
QUOTED = re.compile(r"\"([^\"\n]{8,})\"|\u201c([^\u201c\u201d\n]{8,})\u201d")
CALLED = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
ADDRESS = re.compile(r"\b0x([0-9a-fA-F]{5,16})\b")
# In decompiled C: a character, a text with its end if there is one, or the end of a statement. And the name of a source file with the number of a line behind it,
# which is what assert() and its relatives leave in a program.
TOKEN = re.compile(r"""'(?:\\.|[^'\\\n]){1,8}'|"((?:\\.|[^"\\\n])*)("?)|[;{}]""")
SOURCE_FILE = re.compile(r"[^\s\"%]*[^\s\"%/]\.(?:c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|inc|inl|ipp|tcc)", re.IGNORECASE)
LINE_NUMBER = re.compile(r"\s*,\s*(0x[0-9a-fA-F]{1,8}|\d{1,8})\b")
HEADER = re.compile(r"\.(?:h\w*|h\+\+|inc|inl|ipp|tcc)$", re.IGNORECASE)
# What is no code in a piece of source: comments, texts and characters.
NO_CODE = re.compile(r"""/\*.*?(?:\*/|\Z)|//[^\n]*|"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?""", re.DOTALL)
C_FILE = re.compile(r"\.(?:c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|h\+\+|inc|inl|ipp|tcc)$", re.IGNORECASE)
MAX_WORD = 200
MAX_NAME = 1_000
MAX_TERMS = 4_000
MIN_STRING = 4
# A term that so many records of one collection share says nothing.
COMMON = 30
MAX_LINKS = 500
MAX_FOLLOWED = 300
MAX_CALLERS = 8
MAX_AROUND = 24
MAX_MACROS = 200
# What begins the name of something that checks its argument.
CHECK = r"\w*(?:assert|check|verify|require|expect|ensure|insist|panic|bug_on)\w*"
# In a macro: names that are put together.
PASTED = re.compile(r"(?<!\w)\w+(?:\s*##\s*\w+)+")
INCLUDED = re.compile(r"^[ \t]*#[ \t]*include[ \t]*[\"<]([^\">\n]+)[\">]", re.MULTILINE)
MAX_SPOTS = 200
# More functions than this that use one name are not looked at one by one.
MAX_USERS = 300
# Weight of shared rare terms that a function without a name needs.
ENOUGH = 9.0
AHEAD = 1.6
# It may be a little less if a function next to it, also without a name, calls it or is called as in the source.
# Measured on Mosquitto and Redis: at 8 about one in seven more are found and no more are wrong, at 6 some more are wrong.
ENOUGH_AROUND = 8.0
ONLY_NUMBERS = "but only numbers speak for it"


def key(role, value):
    return int.from_bytes(hashlib.blake2b(f"{role}:{value}".encode("utf-8", "replace"), digest_size=8).digest(), "big", signed=True)


def plain(name):
    """The name as the source has it."""
    return COPY.sub("", name) if name and len(name) <= MAX_NAME else name or ""


def named(name):
    return bool(name) and len(name) <= MAX_NAME and not (
        DEFAULT.fullmatch(name) and (not name.startswith(("FUN", "thunk", "SUB", "LAB", "DAT", "PTR", "UNK", "EXT", "BYTE")) or re.search("[0-9a-f]{4}", name)))


def codelike(word):
    """Whether a word in a text is a name from code: it has an underscore, a digit or a capital inside."""
    return 2 < len(word) <= MAX_WORD and not word[0].isdigit() and re.search("[A-Za-z]", word) and (
        "_" in word or re.search(r"\d|[a-z][A-Z]", word) is not None)


def _in_text(text):
    """The names, calls, quotes and addresses in a document."""
    found = {("mention", word) for word in WORD.findall(text) if codelike(word)}
    for word in CALL.findall(text):
        found |= {("mention", word), ("written as a call", word)}
    for line in text.split("\n"):
        # What stands between backticks. RST uses two of them.
        for marked in re.sub("`+", "`", line).split("`")[1::2]:
            found |= {("mention", word) for word in WORD.findall(marked) if 2 < len(word) <= MAX_WORD and not word[0].isdigit()}
            if len(marked) >= 8:
                found.add(("string", _string(marked)))
    for groups in QUOTED.findall(text):
        found.add(("string", _string("".join(groups))))
    return found | {("address", value.lower().zfill(16)) for value in ADDRESS.findall(text)}


def _unescaped(text):
    return re.sub(r"\\(.)", lambda match: {"n": "\n", "t": "\t", "r": "\r"}.get(match[1], match[1]), text)


def _says(code, text):
    """Whether source code without its spaces has this text, a short one only as what is checked, as in assert(p)."""
    text = "".join(text.split())
    return bool(text) and text in code and (len(text) > 3 or re.search(rf"(?<!\w){CHECK}\({re.escape(text)}[),]", code, re.IGNORECASE) is not None)


def _put_together(name, parts, words):
    """Whether a name consists of these parts, where None stands for any of the words."""
    ends = {0}          # how much of the name the parts so far can be
    for part in parts:
        ends = {start + len(part) for start in ends if name.startswith(part, start)} if part is not None else {
            end for start in ends for end in range(start + 1, len(name) + 1) if name[start:end] in words}
    return len(name) in ends


def _mask(value):
    """Whether a number is one run of set bits, such as 0xff0000, which code everywhere uses to take values apart."""
    return value > 0 and not (run := value // (value & -value)) & (run + 1)


def _string(value):
    return " ".join(value.split())


def facts(record):
    """The strings, numbers, calls, mentioned names and addresses of a record, each as {(role, value)}."""
    found = set()
    if record["status"] != "complete":
        return found
    kind = record["kind"]
    if kind == "function":
        found |= {("string", _string(row["value"])) for row in record["strings"] if row["value"]}
        found |= {("number", value) for row in record["constants"] for value in (int(row["hex"], 16), abs(row["signed"]))}
        found |= {("call", plain(row["name"])) for row in (*record["callees"], *record.get("imported_calls", ()))
                  if named(row["name"])}
    elif kind == "string":
        found.add(("string", _string(record["value"] or "")))
    elif kind == "document":
        found = _in_text("\n".join(record["text"]))
    elif kind.startswith("source_"):
        found |= {("string", _string(value)) for value in record.get("strings", ())}
        found |= {("number", value) for value in record.get("numbers", ())}
        found |= {("call", name) for name in record.get("calls", ())}
    return {(role, value) for role, value in found
            if (role != "string" or len(value) >= MIN_STRING) and (
                role != "number" or value > 255 and value & (value - 1) and value & (value + 1))}


def terms(record):
    """The numbers that stand for the facts in the index."""
    return sorted(key(role, value) for role, value in facts(record) if role != "written as a call")[:MAX_TERMS]


class Late(Exception):
    """Working out the links took longer than it may."""


class Links:
    """Answers for one state of the index. Keep it only as long as one transaction."""

    def __init__(self, db, load, seconds):
        self._db, self._load, self._end = db, load, time.monotonic() + seconds
        self._records, self._facts, self._matches, self._shares, self._gaps = {}, {}, {}, {}, {}
        self._first_look, self._closeness, self._hits = {}, {}, {}
        self._files, self._spots_of, self._spoken, self._reached, self._mixes = {}, {}, {}, {}, {}
        self._codes, self._uses, self._around_of, self._holds, self._named_files = {}, {}, {}, {}, {}
        self._tight, self._glued, self._inside, self._elsewheres, self._names, self._given, self._sayers = {}, {}, {}, {}, {}, {}, {}
        self._unclear, self._steps, self._direct = {}, {}, {}
        self._programs = {number: (name, type_, json.loads(details)) for number, name, type_, details in db.execute(
            "SELECT id, name, type, details FROM program")}

    # --- Reading ---

    def _in_time(self):
        if time.monotonic() > self._end:
            raise Late

    def record(self, number):
        self._in_time()
        if number not in self._records:
            program, digest, body = self._db.execute("SELECT program, digest, body FROM record WHERE id = ?", (number,)).fetchone()
            self._records[number] = program, digest, self._load(zlib.decompress(body))
        return self._records[number]

    def _known(self, number):
        if number not in self._facts:
            self._facts[number] = facts(self.record(number)[2])
        return self._facts[number]

    def _collections(self, *types):
        return [number for number, (_, type_, _) in self._programs.items() if type_ in types]

    def _by_name(self, name, kinds, program=None, copies=False):
        """Records with exactly this name. The index knows it in small letters."""
        asked = name, kinds, program, copies
        if asked not in self._names:
            self._names[asked] = self._with_name(*asked)
        return self._names[asked]

    def _with_name(self, name, kinds, program, copies):
        self._in_time()
        where, values = "", []
        if program is not None:
            where, values = " AND program = ?", [program]
        rows = self._db.execute(
            f"SELECT id, name FROM record WHERE folded = ? AND kind IN ({', '.join('?' * len(kinds))}){where} LIMIT 200",
            (name.lower(), *kinds, *values)).fetchall()
        if copies:
            # The plus: only the few names count, and not all records of the program.
            rows += self._db.execute(
                f"SELECT id, name FROM record WHERE folded > ? AND folded < ? AND kind IN ({', '.join('?' * len(kinds))}){where.replace('program', '+program')} LIMIT 50",
                (name.lower() + ".", name.lower() + "/", *kinds, *values)).fetchall()
        return [number for number, found in rows if plain(found) == name]

    def _sharing(self, role, value, kinds, program=None):
        """Records that hold this fact, or None if it is too common to say anything."""
        self._in_time()
        where, values = "", []
        if program is not None:
            where, values = " AND r.program = ?", [program]
        rows = self._db.execute(
            # CROSS JOIN keeps the order: the few records with this fact first, not every record of the repository.
            "SELECT r.id FROM term t CROSS JOIN record r ON r.id = t.record WHERE t.hash = ? "
            f"AND r.kind IN ({', '.join('?' * len(kinds))}){where} LIMIT ?",
            (key(role, value), *kinds, *values, COMMON + 1)).fetchall()
        return None if len(rows) > COMMON else [number for number, in rows]

    def _share(self, program, repository):
        """How many of the named functions of a program the repository defines, from 0 to 1."""
        if (program, repository) not in self._shares:
            rows = self._db.execute("SELECT id, name FROM record WHERE program = ? AND kind = 'function' ORDER BY digest LIMIT 400", (program,)).fetchall()
            # What it takes from a library says nothing about where it comes from.
            names = [plain(name) for number, name in rows if named(name) and not any(
                self.record(number)[2].get(kind) for kind in ("is_external", "is_thunk"))]
            hits = sum(bool(self._by_name(name, ("source_function",), repository)) for name in names)
            self._shares[program, repository] = hits / len(names) if len(names) >= 5 else None
        return self._shares[program, repository]

    # --- One pair of kinds at a time. Each gives {record: (certainty, reasons, found by)}. ---

    def _common(self, one, other, role):
        return sorted((value for kind, value in self._known(one) & self._known(other) if kind == role), key=lambda value: (-len(str(value)), str(value)))

    def _agreement(self, one, other):
        """What two functions have in common apart from the name, as reasons and as a number."""
        reasons, repository = [], self.record(other)[0]
        strings, calls, numbers = (self._common(one, other, role) for role in ("string", "call", "number"))
        if strings:
            reasons.append(f"{len(strings)} string{'s' * (len(strings) > 1)} in common, such as {json.dumps(strings[0][:80], ensure_ascii=False)}")
        # Every program calls printf. Only calls to what both define themselves say something.
        library = self._library(one)
        outside = [name for name in calls if name in library]
        calls = [name for name in calls if name not in library and self._by_name(name, ("source_function", "source_macro"), repository)]
        if calls:
            reasons.append(f"{len(calls)} call{'s' * (len(calls) > 1)} in common: {', '.join(calls[:4])}")
        rare = [name for name in outside if self._weight("call", name, repository)[0] >= 1]
        if rare:
            reasons.append(f"{len(rare)} library call{'s' * (len(rare) > 1)} in common that few functions make: {', '.join(rare[:4])}")
        if numbers:
            reasons.append(f"{len(numbers)} unusual number{'s' * (len(numbers) > 1)} in common, such as {numbers[0]:#x}")
        return reasons, sum(3 if len(value) >= 8 else 1 for value in strings) + len(numbers) + 2 * len(calls)

    def _only_numbers(self, one, other):
        """Whether two functions share nothing but numbers. A long table, such as that of a generated parser, shares many with any function."""
        reasons, points = self._agreement(one, other)
        return len(reasons) == 1 and points > 0 and points == len(self._common(one, other, "number"))

    def _library(self, number):
        """What a function calls that the program takes from a library."""
        record = self.record(number)[2]
        return {plain(call["name"]) for call in (*record.get("imported_calls", ()), *(
            call for call in record["callees"] if call.get("is_external")))} if record["status"] == "complete" else set()

    def _close(self, program, repository):
        """How many of the texts of a program the code of a repository contains, from 0 to 1. None if there are too few to tell."""
        if (program, repository) not in self._closeness:
            rows = self._db.execute("SELECT id FROM record WHERE program = ? AND kind = 'string' ORDER BY digest LIMIT 2000", (program,)).fetchall()
            texts = [value for number, in rows for role, value in self._known(number) if role == "string" and len(value) >= 8 and " " in value][:300]
            hits = {value for value in texts if self._sharing("string", value, ("source_function", "source_variable", "source_macro"), repository) != []}
            self._closeness[program, repository] = len(hits) / len(texts) if len(texts) >= 20 else None
            self._hits[program, repository] = hits, len(texts)
        return self._closeness[program, repository]

    def _unrelated(self, program, repository):
        """Whether the texts of a program are in another repository, and hardly any in this one.

        A library in a repository of its own has few of them too, but some that the closest one does not have.
        """
        closest = max(self._collections("repository"), key=lambda other: self._close(program, other) or 0)
        most, mine = self._close(program, closest) or 0, self._close(program, repository) or 0
        if most < 0.1 or mine >= most / 4:
            return False
        (hits, total), (best, _) = self._hits[program, repository], self._hits[program, closest]
        return len(hits - best) < 0.03 * total

    def _better(self, number, other):
        """The repository that fits this function of a program better than the one of `other`, and its function."""
        program, repository, name = self.record(number)[0], self.record(other)[0], self.record(other)[2]["name"]
        mine, fit, best = self._close(program, repository) or 0, self._fit(number, other), None
        alike = {self.record(rival)[0] for rival in self._by_name(name, ("source_function",))}
        for place in self._collections("repository"):
            # The whole program says which version it is. Still the function there has to fit at least as well, because
            # a program can come from two repositories, and three versions would otherwise rank each other in a circle.
            ahead = (self._close(program, place) or 0) - mine
            if place == repository or ahead < 0.02 and (ahead <= -0.02 or place not in alike):
                continue
            for rival, match in self._source_of(number, place).items():
                theirs, same = self._fit(number, rival), self.record(rival)[2]["name"] == name
                # The compiler changes a call or a text here and there. Of a far closer version that is no sign.
                near = same and ahead >= 0.1 and theirs[0] >= fit[0] - 1 and (fit[0] <= 0 or self._common(number, rival, "string"))
                # A rival by numbers alone is not sure itself, but this one is no better.
                if (match[0] != "possible" or ONLY_NUMBERS in match[1]) and (near or (theirs >= fit if ahead >= 0.02 else theirs > fit and same)) and (
                        best is None or (ahead, theirs) > best[0]):
                    best = (ahead, theirs), rival
        return best and best[1]

    def _fit(self, number, other):
        """How well two functions fit: the texts in common less those that only the source has, then the numbers and calls."""
        mine, theirs = self._known(number), self._known(other)
        missing = sum(role == "string" for role, _ in theirs - mine)
        texts = sum(role == "string" for role, _ in mine & theirs)
        return texts - missing, len(mine & theirs) - texts

    def _sources(self, number):
        """The source functions that a function of a program can come from, in every repository."""
        found = {}
        for repository in self._collections("repository"):
            for other, match in self._source_of(number, repository).items():
                found[other] = self._ranked_below(number, other, match)
        return found

    def _ranked_below(self, number, other, match):
        """The match, one level less sure if another repository fits the program better."""
        certainty, reasons, by = match
        better = self._better(number, other) if certainty != "possible" else None
        if better is None:
            return match
        return (CERTAINTY[CERTAINTY.index(certainty) + 1],
                [*reasons, f"{self._programs[self.record(better)[0]][0]} fits this program better, with {self.record(better)[2]['name']} at {place(self.record(better)[2])}"], by)

    def _source_of(self, number, repository):
        """The source functions that a function of a program can come from."""
        if (number, repository) in self._matches:
            return self._matches[number, repository]
        record, found = self.record(number)[2], {}
        name = plain(record["name"])
        where = self._programs[repository][0]
        if named(name):
            rows = [(self._agreement(number, other), other) for other in self._by_name(name, ("source_function",), repository)]
            rows.sort(key=lambda row: (-row[0][1], row[1]))
            has = {role for role, _ in self._known(number)}
            program = self.record(number)[0]
            twins = sum(not self.record(other)[2].get("is_thunk") and not self.record(other)[2].get("is_external")
                        for other in self._by_name(name, ("function",), program)[:20]) if rows else 0
            for place, ((reasons, score), other) in enumerate(rows):
                alone = len(rows) == 1
                first = f"same name, and {'the only' if alone else f'one of {len(rows)}'} definition{'s' * (not alone)} in {where}"
                if alone or place == 0 and score > AHEAD * rows[1][0][1]:
                    certainty = "strong" if score >= 2 else "likely"
                    if "string" in has and any(role == "string" for role, _ in self._known(other)) and not self._common(number, other, "string"):
                        certainty = "likely" if score >= 6 else "possible"
                        reasons = [*reasons, "both have strings, but none in common"]
                    if twins > 1 and score < 3:
                        certainty = "possible"
                    if score < 3 and (share := self._share(program, repository)) is not None and share < 0.1:
                        certainty, reasons = "possible", [*reasons, f"{where} defines only {share:.0%} of the named functions of this program"]
                    if record.get("is_external"):
                        certainty, reasons = "possible", [*reasons, "the program takes it from a library"]
                else:
                    certainty = "possible"
                if twins > 1:
                    reasons = [*reasons, f"the program has {twins} functions with this name"]
                found[other] = certainty, [first, *reasons], "name"
        elif not record.get("is_thunk") and not record.get("is_external"):
            found = self._by_content(number, repository)
        self._matches[number, repository] = found
        return found

    def _weight(self, role, value, repository):
        """How much a fact says about the function in the source that has it, and which ones do."""
        others = self._sharing(role, value, ("source_function",), repository)
        if not others:
            return 0, ()
        weight = {"string": 6.0, "number": 3.0, "call": 2.5}[role] * (1 - math.log(len(others)) / math.log(COMMON + 2))
        return (weight / 2 if role == "string" and len(value) < 12 else weight), others

    def _missing(self, caller, repository):
        """For a function with a name: which functions its source calls that the program has under no name,
        and the addresses of the functions without a name that it calls in the program."""
        if (caller, repository) not in self._gaps:
            program, _, record = self.record(caller)
            source = self._by_name(plain(record["name"]), ("source_function",), repository)
            names = []
            # A function that Ghidra did not finish has no list of what it calls. Then nobody knows which of them are missing.
            if len(source) == 1 and "callees" in record:
                names = [name for name in self.record(source[0])[2]["calls"]
                         if self._by_name(name, ("source_function",), repository) and not self._by_name(name, ("function",), program, copies=True)]
            self._gaps[caller, repository] = names, {row["target"] for row in record.get("callees") or () if not named(row["name"])}
        return self._gaps[caller, repository]

    # --- What a check in the code leaves in the program: assert(x) keeps the file, the line and often the function ---

    def _spots(self, number):
        """The places in source that a function of a program names, as [(file, line, the texts next to them)]."""
        if number not in self._spots_of:
            record, found, texts = self.record(number)[2], {}, []
            code = (record.get("decompiled") or {}).get("c") or ""
            for match in TOKEN.finditer(code):
                if match[0][0] == "'":
                    continue
                if not match[2]:            # the end of a statement, or a text that does not end
                    texts = []
                    if len(found) >= MAX_SPOTS:
                        break
                    continue
                text = _unescaped(match[1])
                if len(texts) < MAX_SPOTS:
                    texts.append(text)      # the ones behind it join the same list
                if len(found) < MAX_SPOTS and SOURCE_FILE.fullmatch(text) and (line := LINE_NUMBER.match(code, match.end())):
                    found.setdefault((text, int(line[1], 0), id(texts)), texts)
            shared = {id(texts): frozenset(texts) for texts in found.values()}
            self._spots_of[number] = [(file, line, shared[id(texts)]) for (file, line, _), texts in found.items()]
        return self._spots_of[number]

    def _in_file(self, repository, file):
        """The functions of the files that this path can mean."""
        wanted = tuple(part for part in file.replace("\\", "/").split("/") if part not in ("", ".", ".."))
        if (repository, wanted) not in self._files:
            found, name = [], wanted[-1]
            for number, path in self._db.execute(
                    "SELECT id, path FROM file WHERE program = ? AND (path = ? OR substr(path, -?) = ?)",
                    (repository, name, len(name) + 1, "/" + name)).fetchall():
                parts = tuple(path.split("/"))
                short = min(len(parts), len(wanted))
                if parts[-short:] == wanted[-short:]:
                    found += [other for other, in self._db.execute(
                        "SELECT id FROM record WHERE file = ? AND kind = 'source_function' ORDER BY id", (number,))]
            self._files[repository, wanted] = found
        return self._files[repository, wanted]

    def _named_places(self, number, repository):
        """The source functions whose checks are in a function of a program: {source: [(file, line)]}, and whether the lines fit."""
        if (number, repository) not in self._spoken:
            exact, moved, unclear = {}, {}, {}
            for file, line, texts in self._spots(number):
                # Beside the text of the check there can be the name of its function.
                named_ones = [other for other in self._in_file(repository, file) if self.record(other)[2]["name"] in texts]
                saying = {other: None for text in texts if text != file for other in self._saying(repository, file, text)
                          if self.record(other)[2]["name"] != text and (not named_ones or other in named_ones)}
                near = []
                for other in saying:
                    # The name alone is not enough: many files are called util.c, and have an init().
                    source = self.record(other)[2]
                    at = line - source["first"]
                    if source["line"] <= line <= source["last"]:
                        around = "".join("".join(source["text"][max(0, at - 5):at + 6]).split())
                        if any(_says(around, text) for text in texts if text not in (file, source["name"])):
                            near.append(other)
                if saying and not named_ones:
                    # Another version of the file can have this text in another function too, or only there, and its lines moved.
                    # So without a name the line says which one it is, if the checks before and behind it are on the lines of this source.
                    near = [other for other in near if self._on_line(other, line, texts)]
                    if len(near) != 1 or not self._in_step(self.record(number)[0], repository, file, line):
                        unclear |= dict.fromkeys([*near, *(other for other in saying if other not in near)][:4], (file, line))
                        continue
                for other in near:
                    exact.setdefault(other, []).append((file, line))
                for other in () if near else saying:
                    moved.setdefault(other, []).append((file, line))
            self._unclear[number, repository] = unclear
            self._spoken[number, repository] = (exact, True) if exact else (moved, False)
        return self._spoken[number, repository]

    def _on_line(self, other, line, texts, more=0):
        """Whether a source function has the text of a check on exactly this line, or up to `more` lines away."""
        source = self.record(other)[2]
        at = line - source["first"]
        code = "".join("".join(source["text"][max(0, at - more):at + more + 1]).split()) if at >= 0 else ""
        return any(_says(code, text) for text in texts if text != source["name"] and not SOURCE_FILE.fullmatch(text))

    def _in_step(self, program, repository, file, line):
        """Whether the checks of the program next to this line, before and behind it, are on the same lines in the source."""
        if (program, repository, file) not in self._steps:
            steps = {}
            for number in self._naming(program, file):
                for place, at, texts in self._spots(number):
                    if place != file:
                        continue
                    saying = list(dict.fromkeys(other for text in texts if text != file for other in self._saying(repository, file, text)))
                    saying = [other for other in saying if self.record(other)[2]["name"] in texts] or saying
                    if len(saying) == 1:
                        if self._on_line(saying[0], at, texts):
                            steps.setdefault(at, True)
                        elif not self._on_line(saying[0], at, texts, 3):        # a check can be several lines long
                            steps[at] = False
            self._steps[program, repository, file] = sorted(steps.items())
        steps = self._steps[program, repository, file]
        before, behind = [fits for at, fits in steps if at < line], [fits for at, fits in steps if at > line]
        return bool(before and behind) and before[-1] and behind[0]

    def _saying(self, repository, file, text):
        """The functions of a source file that have the text of a check."""
        if (repository, file, text) not in self._sayers:
            self._sayers[repository, file, text] = [other for other in self._in_file(repository, file) if _says(self._dense(other), text)]
        return self._sayers[repository, file, text]

    def _files_named(self, program, name=None):
        """The texts of a program that are the path of a source file, of any one or of the one with this name."""
        if (program, name) not in self._named_files:
            if name is None:
                rows = self._db.execute("SELECT id FROM record WHERE program = ? AND kind = 'string' AND folded LIKE '%.c%'", (program,)).fetchall()
            else:
                # Ghidra shortens the name of a long text, so this asks for the words in it.
                rows = self._db.execute("SELECT r.id FROM words w CROSS JOIN record r ON r.id = w.rowid WHERE words MATCH ? AND r.program = ? "
                                        "AND r.kind = 'string' LIMIT 3000", (self._phrase("string", name), program)).fetchall()
            files = [self.record(number)[2].get("value") or "" for number, in rows]
            self._named_files[program, name] = [file for file in files if SOURCE_FILE.fullmatch(file) and (
                name is None or re.split(r"[/\\]", file)[-1] == name)]
        return self._named_files[program, name]

    @staticmethod
    def _phrase(field, text):
        """A question to the word index for a text with a letter or digit."""
        words = " ".join(re.findall(r"[^\W_]+", text)) or "0"
        return f'{field} : "{words}"'

    def _naming(self, program, file):
        """The functions of a program that have this name of a file."""
        self._in_time()
        return [number for number, in self._db.execute(
            "SELECT r.id FROM term t CROSS JOIN record r ON r.id = t.record WHERE t.hash = ? AND r.kind = 'function' AND r.program = ? ORDER BY r.id LIMIT 3000",
            (key("string", _string(file)), program)).fetchall()]

    def _holders(self, other, program):
        """The functions of a program that have a check of this source function."""
        repository, _, record = self.record(other)
        name = record["path"].rpartition("/")[2]
        if (program, repository, name) not in self._holds:
            found = self._holds[program, repository, name] = {}
            for file in dict.fromkeys(self._files_named(program, name)):
                for number in self._naming(program, file):
                    for source in self._named_places(number, repository)[0]:
                        found.setdefault(source, {})[number] = None
        return self._holds[program, repository, name].get(other, {})

    def _code(self, number):
        """The code of a piece of source, without comments and texts."""
        if number not in self._codes:
            self._codes[number] = NO_CODE.sub(" ", "\n".join(self.record(number)[2]["text"]))
        return self._codes[number]

    def _dense(self, number):
        """A piece of source without its spaces."""
        if number not in self._tight:
            self._tight[number] = "".join("".join(self.record(number)[2]["text"]).split())
        return self._tight[number]

    def _users(self, other):
        """What uses a function in any way: a call, a macro that calls it, or its address.

        Return (the source functions, the files that use it in code that was not understood, whether that is all).
        """
        if other not in self._uses:
            repository, _, record = self.record(other)
            # Nobody has to write the name of an operator or a destructor to use it.
            found, files, names, level, whole = {}, set(), {record["name"]}, [record["name"]], re.fullmatch(r"\w+", record["name"]) is not None
            for macro in self._pasting(repository, record["name"]):
                names.add(macro)
                level.append(macro)
            while level:
                name = level.pop()
                self._in_time()
                word = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)")
                rows = self._db.execute(
                    "SELECT r.id, r.kind, r.name FROM words w CROSS JOIN record r ON r.id = w.rowid WHERE words MATCH ? AND r.program = ? "
                    "AND r.kind IN ('source_function', 'source_macro', 'source_text') LIMIT ?",
                    (self._phrase("code", name), repository, 4 * MAX_USERS)).fetchall()
                whole = whole and len(rows) < 4 * MAX_USERS
                for number, kind, called in rows:
                    path = self.record(number)[2]["path"]
                    if kind == "source_text" and (path in files or not C_FILE.search(path)) or not word.search(self._code(number)):
                        continue
                    if kind == "source_function":
                        found[number] = None
                    elif kind == "source_macro":
                        if called not in names:
                            names.add(called)
                            level.append(called)
                    elif any(not self._declares(self._code(number), match) for match in word.finditer(self._code(number))):
                        files.add(path)
                if len(found) > MAX_USERS or len(names) > 30:
                    whole = False
                    break
            self._uses[other] = [one for one in found if self.record(one)[2]["name"] != record["name"]][:MAX_USERS], files, whole
        return self._uses[other]

    def _pasting(self, repository, name):
        """The macros that put this name together, as ring_##what does for RUN(bell)."""
        if repository not in self._glued:
            self._glued[repository] = []
            for number, in self._db.execute("SELECT id FROM record WHERE program = ? AND kind = 'source_macro'", (repository,)).fetchall():
                record = self.record(number)[2]
                text = "\n".join(record["text"]).replace("\\\n", " ")
                head = re.search(rf"\b{re.escape(record['name'])}\(([^)]*)\)", text) if "##" in text else None
                if head:
                    given = set(WORD.findall(head[1]))
                    for glued in PASTED.findall(text):
                        parts = [(part.strip(), part.strip() in given) for part in glued.split("##")]
                        self._glued[repository].append((record["name"], tuple(None if gets else part for part, gets in parts)))
        found = {}
        for macro, parts in self._glued[repository]:
            if macro not in found and all(part is None or part in name for part in parts):
                words = self._gets(repository, macro)
                if words is None or _put_together(name, parts, words):
                    found[macro] = None
        return found

    def _gets(self, repository, macro):
        """The words that a macro can get wherever it is used, or None if that is not clear."""
        if (repository, macro) not in self._given:
            words, macros = set(), [macro]
            for one in macros:
                got, inside = self._gets_itself(repository, one)
                words = None if got is None or len(macros) > MAX_MACROS else words | got
                if words is None:
                    break
                # What passes on what it gets.
                macros += [other for other in inside if other not in macros]
            # A word can be the name of a macro in turn, which stands for the word that is meant.
            fresh = words
            while fresh:
                bodies = [one for word in fresh for one in self._by_name(word, ("source_macro",), repository)]
                fresh = {word for one in bodies for word in WORD.findall(self._code(one))} - words
                words = words | fresh if len(words) + len(fresh) <= 20_000 else None
                if words is None:
                    break
            self._given[repository, macro] = words
        return self._given[repository, macro]

    def _gets_itself(self, repository, macro):
        """The words next to the uses of one macro, or None if there are too many, and the macros that use it."""
        if (repository, macro) not in self._direct:
            words, inside = set(), {}
            rows = self._db.execute(
                "SELECT r.id FROM words w CROSS JOIN record r ON r.id = w.rowid WHERE words MATCH ? AND r.program = ? AND r.kind IN "
                "('source_function', 'source_macro', 'source_text', 'source_variable') LIMIT 3000", (self._phrase("code", macro), repository)).fetchall()
            for number, in rows if len(rows) < 3000 else ():
                record, code = self.record(number)[2], self._code(number)
                for use in re.finditer(rf"(?<!\w){re.escape(macro)}(?!\w)(?:\s*\(([^;{{}}]*))?", code):
                    if re.search(r"#\s*(?:define|undef|ifdef|ifndef)\s+$", code[max(0, use.start() - 40):use.start()]):
                        continue
                    if use[1] is not None:
                        got = WORD.findall(use[1])
                    else:
                        # Without a bracket it is no use of the macro, unless a list of things to do gets it, as in ALL_BELLS(RUN).
                        given_to = re.search(r"(\w+)\s*\([^()]*$", code[max(0, use.start() - 200):use.start()])
                        lists = self._by_name(given_to[1], ("source_macro",), repository) if given_to else []
                        got = [word for one in lists for word in WORD.findall(self._code(one))]
                    words.update(got)
                    if got and record["kind"] == "source_macro" and record["name"] != macro:
                        inside[record["name"]] = None
            self._direct[repository, macro] = words if len(rows) < 3000 else None, list(inside)
        return self._direct[repository, macro]

    def _together(self, other):
        """The source files that are compiled together with the one of this function, because one includes the other. The first one is its own."""
        repository, _, record = self.record(other)
        path = record["path"]
        if (repository, path) not in self._inside:
            found = [path]
            for file in found:
                name = file.rpartition("/")[2]
                for number, in self._db.execute("SELECT r.id FROM words w CROSS JOIN record r ON r.id = w.rowid WHERE words MATCH ? AND r.program = ? "
                                                "AND r.kind = 'source_text' LIMIT 1000", (self._phrase("code", name), repository)).fetchall():
                    text = self.record(number)[2]
                    names = [one.rpartition("/")[2] for one in INCLUDED.findall("\n".join(text["text"]))]
                    if name in names and text["path"] not in found:
                        found.append(text["path"])
                        # What it includes beside this one is there too.
                        found += [one for one in self._sources_named(repository, {one for one in names if C_FILE.search(one)}) if one not in found]
                if len(found) > MAX_AROUND:
                    break
            self._inside[repository, path] = found
        return self._inside[repository, path]

    def _sources_named(self, repository, names):
        return sorted({path for path, in self._db.execute(
            "SELECT path FROM file WHERE program = ?", (repository,)) if path.rpartition("/")[2] in names}) if names else []

    @staticmethod
    def _declares(code, match):
        """Whether a name between functions is only declared there: a type before it and its parameters behind it."""
        before = re.search(r"([\w*])\s*$", code[max(0, match.start() - 200):match.start()])
        return bool(before) and not re.search(r"\b(?:return|else|case|goto)\s*$", code[max(0, match.start() - 200):match.start()]) and re.match(
            r"\s*\(", code[match.end():match.end() + 200]) is not None

    def _defined_near(self, name, other):
        """What a name in a source function means: functions and macros in the same file if there are some, else anywhere."""
        repository, path = self.record(other)[0], self.record(other)[2]["path"]
        found = self._by_name(name, ("source_function", "source_macro"), repository)
        return [one for one in found if self.record(one)[2]["path"] == path] or found[:4]

    def _reach(self, other):
        """A source function with all that it calls some levels down: what the compiler can have built into it."""
        if other not in self._reached:
            reached, level = {other: None}, [other]
            for _ in range(4):
                below = {}
                for one in level:
                    record = self.record(one)[2]
                    calls = record["calls"] if "calls" in record else CALLED.findall("\n".join(record["text"]))
                    for name in calls:
                        for inner in self._defined_near(name, one):
                            if inner not in reached:
                                below[inner] = None
                level = list(below)[:max(0, 300 - len(reached))]
                reached |= dict.fromkeys(level)
            self._reached[other] = list(reached)
        return self._reached[other]

    def _mixed(self, program, repository):
        """Whether the compiler built functions of one source file into those of another, as with link-time optimization."""
        if (program, repository) not in self._mixes:
            self._mixes[program, repository] = self._checks_mixed(program, repository)
        return self._mixes[program, repository]

    def _checks_mixed(self, program, repository):
        homes = {}
        for file in self._files_named(program):
            for number in self._naming(program, file) if not HEADER.search(file) else ():
                homes.setdefault(number, set()).add(file)
                if len(homes[number]) > 1 and len({name for name, _, _ in self._spots(number) if name in homes[number]}) > 1:
                    return True
        # Checks of one file alone cannot show that nothing is mixed.
        return len(set().union(*homes.values())) == 1 or self._texts_mixed(program, repository)

    def _texts_in(self, other):
        """The texts of a source function, short ones too."""
        return {_unescaped(match[1]) for match in TOKEN.finditer("\n".join(self.record(other)[2]["text"])) if match[2]}

    def _texts_mixed(self, program, repository):
        """The same, by texts that only one source function has. Looks at a part of the program."""
        found = set()
        for text, in self._db.execute("SELECT id FROM record WHERE program = ? AND kind = 'string' ORDER BY digest LIMIT 600", (program,)).fetchall():
            for role, value in self._known(text):
                # From both sides at once: a function with this text, and another text of it from another file.
                if role != "string" or len(value) < 12 or " " not in value or len(home := self._sharing(
                        role, value, ("source_function", "source_macro", "source_variable"), repository) or ()) != 1:
                    continue
                path = self.record(home[0])[2]["path"]
                holders = self._sharing(role, value, ("function",), program) or ()
                for number in holders if len(holders) == 1 and not HEADER.search(path) else ():
                    for other, more in self._known(number):
                        if other == "string" and len(more) >= 12 and " " in more and more != value:
                            homes = self._sharing(other, more, ("source_function", "source_macro", "source_variable"), repository) or ()
                            # The linker lets a text be the end of another one, so "bell" can look like "no such bell".
                            if len(homes) == 1 and (there := self.record(homes[0])[2]["path"]) != path and not HEADER.search(there) and not any(
                                    more.endswith(text) for text in self._texts_in(home[0])):
                                # One can still be chance.
                                found.add(number)
                                break
            if len(found) > 2:
                return True
        return False

    def _own_copy(self, other):
        """Whether the compiler has to keep a function on its own, because another file can call it."""
        record = self.record(other)[2]
        return not re.search(r"\b(?:static|inline|__inline|__inline__)\b|INLINE", record.get("signature", "static")) and not HEADER.search(record["path"])

    def _around_it(self, other, program):
        """The functions that the compiler can have built this one into, up to three calls away, and whether that is all of them."""
        repository, _, record = self.record(other)
        # Without link-time optimization it does that only within one source file.
        together = None if HEADER.search(record["path"]) or self._mixed(program, repository) else self._together(other)
        if (other, together is None) not in self._around_of:
            found, level, whole = {}, [other], True
            for _ in range(3):
                above = {}
                for one in level:
                    users, files, all_ = self._users(one)
                    whole = whole and all_ and not (files if together is None else files.intersection(together))
                    above |= {user: None for user in users if user != other and user not in found and (
                        together is None or self.record(user)[2]["path"] in together)}
                level = list(above)[:max(0, MAX_USERS - len(found))]
                whole = whole and len(level) == len(above)
                found |= dict.fromkeys(level)
            self._around_of[other, together is None] = list(found), whole
        return self._around_of[other, together is None]

    def _elsewhere(self, number, other):
        """Whether the program has this source function in other functions than this one, as its own texts and checks show."""
        if (number, other) not in self._elsewheres:
            program, repository = self.record(number)[0], self.record(other)[0]
            holders, there = self._holders(other, program), False
            if holders:
                there = number not in holders and any(self._apart(number, holder) for holder in holders)
            else:
                for role, value in sorted(self._known(other)):
                    if role == "string" and len(value) >= 8 and ("string", value) not in self._known(number) and self._sharing(
                            "string", value, ("source_function", "source_macro", "source_variable"), repository) == [other] and any(
                            self._apart(number, holder) for holder in self._sharing("string", value, ("function",), program) or ()):
                        there = True
                        break
            self._elsewheres[number, other] = there
        return self._elsewheres[number, other]

    def _apart(self, number, holder):
        """Whether these are two functions, and not two parts of one: the compiler moves rare code behind a jump."""
        return not self._jumps(number, holder) and not self._jumps(holder, number) and self._begins(holder) and self._begins(number)

    def _begins(self, number):
        """Whether something calls this function, or it at least begins as one. Ghidra does not see every jump to rare code."""
        record = self.record(number)[2]
        first = next(iter(record.get("disassembly") or ()), {"text": ""})["text"]
        return bool(record.get("callers")) or re.match(r"(?i)(?:ENDBR64|PUSH|SUB [RE]SP,|stp |stmdb |paciasp|bti )", first) is not None

    def _jumps(self, start, target):
        """Whether a function goes to another one without a call, and nothing else does. A last call can be a jump too."""
        callers, address = self.record(target)[2].get("callers") or (), self.record(start)[2].get("address")
        sites = {row.get("call_site") for row in callers if row.get("function") == address}
        return bool(sites) and all(row.get("function") == address for row in callers) and not any(
            row["text"].startswith(("CALL", "call")) for row in self.record(start)[2].get("disassembly") or () if row["address"] in sites)

    def _held(self, *others):
        """The texts and calls of source functions."""
        found = set()
        for one in others:
            record = self.record(one)[2]
            found |= {fact for fact in self._known(one) if fact[0] in ("string", "call")}
            if "calls" not in record:
                found |= {("call", name) for name in CALLED.findall("\n".join(record["text"]))}
        return found

    def _rivals(self, number, other):
        """The callers of a source function that this function of a program can be instead, with that one built into them.

        Return ({caller: what speaks for it}, whether those are all).
        """
        callers, whole = self._around_it(other, self.record(number)[0])
        known = self._known(number)
        # What it calls can call it in turn, as in a parser. That is no part of it.
        mine = self._held(*(one for one in self._reach(other) if one not in callers))
        return {caller: self._held(caller) & known - mine for caller in callers if not self._elsewhere(number, caller)}, whole

    def _tops(self, number, repository):
        """Of the source functions whose checks are in a function of a program, those that no other one of them calls."""
        inside, _ = self._named_places(number, repository)
        return [one for one in inside if not any(
            one in self._reach(other) and other not in self._reach(one) for other in inside if other != one)]

    def _by_checks(self, number, repository):
        """What the checks in a function of a program say about its source: ({source: match}, whether that settles it)."""
        inside, exact = self._named_places(number, repository)
        tops = self._tops(number, repository)
        where = self._programs[repository][0]
        start = "the program has no name for it, so this rests on what both contain and on who calls it"
        if not tops:
            unclear = self._unclear[number, repository]
            return {one: ("possible", [start, f"a check in it, of {file} line {line}, has a text that is in {self.record(one)[2]['name']} in {where}, but it does not say its function"], "content")
                    for one, (file, line) in list(unclear.items())[:3]}, False

        def because(one):
            file, line = inside[one][0]
            name, path = self.record(one)[2]["name"], self.record(one)[2]["path"]
            if exact:
                return f"a check in it names {file} line {line}, which is in {name} in {where}"
            return f"a check in it names {name} in {file}, but line {line}, so {path} in {where} is another version of that file"

        if len(tops) > 1:
            return {one: ("possible", [start, because(one), f"checks of {len(tops)} functions are in it that do not call each other"], "content")
                    for one in tops[:3]}, False
        top, = tops
        reasons = [start, because(top), *self._agreement(number, top)[0]]
        sure, reason = self._itself(number, top)
        if self.record(top)[2]["name"].startswith("__attribute"):
            sure, reason = 0, "the name of that function was not understood"
        if sure:
            # The name or the text of the check and its line agree. In another version of the file only one of them does.
            certainty = "strong" if exact and sure == 2 else "likely"
            return {top: (certainty, [*reasons, *([reason] if reason else [])], "content")}, True
        found = {top: ("possible", [*reasons, reason], "content")}
        ahead = {one: facts for one, facts in self._rivals(number, top)[0].items() if facts}
        for one in sorted(ahead, key=lambda one: (-len(ahead[one]), one))[:2]:
            found[one] = "possible", [start, because(top), f"it can also be {self.record(one)[2]['name']}, which calls that function"], "content"
        return found, False

    def _itself(self, number, top, above=()):
        """Whether this is the source function that something in it is from, or another one that the compiler built that into.

        Return (2 for yes, 1 for probably, 0 if not known, the reason). `above` are source functions that are likely the callers.
        That nothing else in the program has the same thing is no proof: the linker can have removed the separate copy.
        """
        program, name, (rivals, whole) = self.record(number)[0], self.record(top)[2]["name"], self._rivals(number, top)
        if any(rivals.values()):
            best = min((one for one in rivals if rivals[one]), key=lambda one: (-len(rivals[one]), one))
            return 0, f"it contains more, which {self.record(best)[2]['name']} has, so {name} may be built into that one"
        if self._by_name(name, ("function",), program):
            # The program has that one under its name, so this is a copy of it or of a function that calls it.
            return 0, f"the program has another function with the name {name}"
        if whole and not rivals:
            return 2, None
        # A function that has its name in the program is another one, but this can still be a copy that the compiler made of it.
        if whole and all(self._by_name(self.record(one)[2]["name"], ("function",), program) for one in rivals):
            return 1, f"the functions that call {name} have their names in the program"
        vote = self._vote(number, top, rivals, above) if whole else None
        return (1, vote) if vote else (0, f"{name} may be built into a function that calls it")

    def _alone(self, number, other, repository):
        """A longer text that only this function of the program and only this source function have, or None."""
        program = self.record(number)[0]
        mine, theirs = self._known(number), self._known(other)
        texts = [value for role, value in theirs if role == "string"]
        same = [value for value in texts if ("string", value) in mine]
        if len(same) * 2 < len(texts) or len(same) * 2 < sum(role == "string" and len(value) >= 8 for role, value in mine):
            return None
        # Many projects say "out of memory". So the program has to be from this one.
        closest = max((self._close(program, place) or 0 for place in self._collections("repository")), default=0)
        if (self._close(program, repository) or 0) < max(0.1, closest / 2):
            return None
        for value in sorted(same, key=lambda value: (-len(value), value))[:20]:
            if len(value) >= 10 and re.search(r"[A-Za-z]{3}", value) and re.search(r"[\s%]", value) and self._sharing(
                    "string", value, ("source_function", "source_macro", "source_variable"), repository) == [other] and self._sharing(
                    "string", value, ("function",), program) == [number]:
                return value
        return None

    def _identity(self, number, repository):
        """The one source function that a function of a program is by its name, or has in it by its checks or texts, or None."""
        record = self.record(number)[2]
        if named(record["name"]):
            found = self._by_name(plain(record["name"]), ("source_function",), repository)
        else:
            found = self._tops(number, repository) or list({home[0]: None for role, value in sorted(self._known(number)) if role == "string" and len(
                value) >= 8 and len(home := self._sharing("string", value, ("source_function", "source_macro", "source_variable"), repository) or ()) == 1})
        return found[0] if len(found) == 1 and self.record(found[0])[2]["kind"] == "source_function" else None

    def _vote(self, number, top, rivals, above):
        """What the callers in the program say, if they call this source function and none of its rivals. Else None."""
        program, _, record = self.record(number)
        wanted, others, votes = self.record(top)[2]["name"], {self.record(one)[2]["name"] for one in rivals}, []
        rows = []
        for where, shown in list(dict.fromkeys((row["function"], row["name"]) for row in record.get("callers") or () if row.get("function")))[:MAX_AROUND]:
            for near, in self._db.execute("SELECT id FROM record WHERE +program = ? AND address = ? AND kind = 'function' LIMIT 1",
                                          (program, where.lower().zfill(16))).fetchall():
                caller = self._identity(near, self.record(top)[0]) if near != number else None
                if caller is None:
                    continue
                name = self.record(caller)[2]["name"]
                rows.append((caller, named(shown), name if name == plain(shown) else f"{shown}, which has the texts of {name}"))
        rows += [(caller, True, f"what is likely {self.record(caller)[2]['name']}") for caller in above]
        for caller, sure, shown in rows:
            calls = set(self.record(caller)[2]["calls"])
            if others & calls:
                return None
            # That caller can be built into another one in turn, which calls something else.
            if wanted in calls and (sure or not any((others - {self.record(caller)[2]["name"]}) & set(self.record(one)[2]["calls"]) for one in self._around_it(caller, program)[0])):
                votes.append(shown)
        return f"called by {', '.join(votes[:3])}, as in the source" if votes else None

    def _by_content(self, number, repository):
        """Source functions that contain the same rare things, or that the callers call where nothing else fits."""
        said, settled = self._by_checks(number, repository)
        if settled:
            return said
        if (number, repository) not in self._first_look:
            self._first_look[number, repository] = self._look(number, repository)
        found, around = {**said, **self._first_look[number, repository]}, {}
        if found and all(match[0] == "possible" for match in found.values()):
            around = self._around(number, repository, found)
            found = {**said, **self._look(number, repository, around)} if around else found
        if self._unrelated(self.record(number)[0], repository):
            # A number or a call to a library is in many programs, so there it is chance, however many there are.
            found = {other: match for other, match in found.items() if self._common(number, other, "string") or other in around or len(
                self._common(number, other, "number")) >= 3 or any(
                name not in self._library(number) for name in self._common(number, other, "call"))}
        return found

    def _around(self, number, repository, found):
        """What the functions around this one say about its possible sources: {source: [(weight, reason, the source function that calls it)]}.

        Only those count that have no name either and are likely by what they contain themselves.
        """
        program, _, record = self.record(number)
        around, counted, chance = {}, set(), self._unrelated(program, repository)
        for key_, field, called in (("callees", "target", True), ("callers", "function", False)):
            places = dict.fromkeys(row[field] for row in record.get(key_) or () if row.get(field) and not named(row["name"]))
            for where in list(places)[:MAX_AROUND]:
                for near, in self._db.execute("SELECT id FROM record WHERE +program = ? AND address = ? AND kind = 'function' LIMIT 1",
                                              (program, where.lower().zfill(16))).fetchall():
                    if near == number:
                        continue
                    if (near, repository) not in self._first_look:
                        plainly = self.record(near)[2]
                        self._first_look[near, repository] = {} if plainly.get("is_thunk") or plainly.get("is_external") else self._look(near, repository)
                    for source, match in self._first_look[near, repository].items():
                        if match[0] == "possible" or chance and not self._common(near, source, "string"):
                            continue
                        name = self.record(source)[2]["name"]
                        for other in found:
                            if other == source or not self._known(number) & self._known(other):
                                continue
                            upper, lower = (other, name) if called else (source, self.record(other)[2]["name"])
                            if lower in self.record(upper)[2].get("calls", ()):
                                weight = self._weight("call", lower, repository)[0]
                                if weight < 1 or (other, called, name) in counted:
                                    continue            # many functions call it, or the compiler made two of it
                                counted.add((other, called, name))
                                around.setdefault(other, []).append((weight, f"{'calls' if called else 'called by'} {self.record(near)[2]['name']}, which is likely {name}, as in the source", None if called else source))
        return around

    def _look(self, number, repository, around=None):
        program, _, record = self.record(number)
        weights, scores, called, siblings = {}, {}, {}, None
        for fact in self._known(number):
            weights[fact], others = self._weight(*fact, repository)
            for other in others:
                scores[other] = scores.get(other, 0) + weights[fact]
        for name in sorted({row["name"] for row in record.get("callers") or () if named(row["name"])})[:MAX_CALLERS]:
            for caller in self._by_name(plain(name), ("function",), program)[:1]:
                names, nameless = self._missing(caller, repository)
                if names:
                    siblings = nameless if siblings is None else siblings & nameless
                for other in names:
                    called.setdefault(other, []).append((ENOUGH / max(len(names), len(nameless), 1), name))
        for name, rows in called.items():
            others = self._by_name(name, ("source_function",), repository)
            for other in others:
                scores[other] = scores.get(other, 0) + sum(weight for weight, _ in rows) / len(others)
        for other, rows in (around or {}).items():
            scores[other] = scores.get(other, 0) + sum(weight for weight, *_ in rows)
        ranked = []
        for other, score in scores.items():
            # What the source has and the program does not speaks against it.
            missing = sum(role == "string" for role, _ in self._known(other) - self._known(number))
            ranked.append((score - min(1.5 * missing, 0.7 * score), other))
        ranked.sort(key=lambda row: (-row[0], row[1]))
        inside = {}
        if ranked and ranked[0][0] >= ENOUGH / 3:
            # The compiler can build a function into the one that calls it. Then the caller explains more.
            top, helper = ranked[0]
            for caller in self._sharing("call", self.record(helper)[2]["name"], ("source_function",), repository) or ():
                both = (self._known(caller) | self._known(helper)) & self._known(number)
                score = sum(weights[fact] for fact in both)
                missing = sum(role == "string" for role, _ in (self._known(caller) | self._known(helper)) - self._known(number))
                score -= min(1.5 * missing, 0.7 * score)
                if score > 1.15 * top:
                    ranked = [(score, caller), *(row for row in ranked if row[1] not in (caller, helper))]
                    inside, top = {caller: helper}, score
        # A function that the best one calls does not compete with it, for the same reason.
        helped = {name for role, name in self._known(ranked[0][1]) if role == "call"} if ranked else ()
        second = next((score for score, other in ranked[1:] if self.record(other)[2]["name"] not in helped), 0)
        found = {}
        for place, (score, other) in enumerate(ranked[:3]):
            if score < ENOUGH / 3:
                break
            enough = ENOUGH_AROUND if other in (around or {}) else ENOUGH
            clear = place == 0 and score > enough - 0.01 and score >= AHEAD * second
            if not self._known(number) & self._known(other):
                # Only the callers speak for it. Then no other function may have the same callers, and what this one
                # contains must not speak against it.
                clear = clear and len(siblings or ()) == 1 and not any(
                    role != "number" and self._sharing(role, value, ("source_function",), repository) for role, value in self._known(number))
            reasons = ["the program has no name for it, so this rests on what both contain and on who calls it", *self._agreement(number, other)[0]]
            above = [caller for _, _, caller in (around or {}).get(other, ()) if caller is not None]
            if clear and (against := self._against(number, other, repository, above, other in (around or {}))):
                clear, reasons = False, [*reasons, against]
            elif clear and other not in (around or {}) and self.record(other)[2]["name"] not in called and all(
                    self._only_numbers(number, one) for one in (other, inside.get(other)) if one is not None):
                clear, reasons = False, [*reasons, ONLY_NUMBERS]
            elif not clear and place == 0 and not self._against(number, other, repository, above, other in (around or {})) and self._alone(number, other, repository) and not any(
                    self._alone(number, rival, repository) for _, rival in ranked[1:4] if rival not in self._reach(other)):
                sure, reason = self._itself(number, other, above)
                if sure:
                    clear, reasons = True, [*reasons, "no other function in the program or the source has that text", *([reason] if reason and sure == 1 else [])]
            by = [name for _, name in called.get(self.record(other)[2]["name"], ())]
            if by:
                reasons.append(f"called by {', '.join(by[:3])}, whose source calls it")
            reasons += [reason for _, reason, _ in (around or {}).get(other, ())][:3]
            if other in inside:
                reasons.append(f"it seems to contain {self.record(inside[other])[2]['name']}, which this function calls in the source")
            found[other] = "likely" if clear else "possible", reasons, "content"
        return found

    def _against(self, number, other, repository, above=(), near=False):
        """What speaks against the best source of a function by its content, or None. `near`: a function next to it speaks for it."""
        record, shared = self.record(other)[2], self._known(number) & self._known(other)
        roles = {role for role, _ in shared}
        if roles == {"number"}:
            theirs = sum(role == "number" for role, _ in self._known(other))
            if len(shared) * 5 < theirs:
                return f"but {record['name']} has {theirs} unusual numbers, so some of them are in many functions"
        if not near and not any(role == "string" and len(value) >= 8 and " " in value for role, value in shared) and "call" not in roles and sum(
                role == "number" and not _mask(value) for role, value in shared) < 3 and self._unrelated(self.record(number)[0], repository):
            return "but the program is not from there, and what they share can be chance"
        if not shared and not self._own_copy(other):
            # Its callers have their names. So this is it, or something that it calls itself, with it built into them.
            hidden = [one for one in (*(self._rivals(number, other)[0] or (other,)), *self._reach(other)[1:]) if self.record(one)[2]["kind"] ==
                      "source_function" and not self._by_name(self.record(one)[2]["name"], ("function",), self.record(number)[0])]
            if hidden:
                return f"but {record['name']} can be built into the functions that call it"
        inside, _ = self._named_places(number, repository)
        inside = inside or self._unclear[number, repository]
        if inside and other not in inside and not any(one in self._reach(other) for one in inside):
            return "but the checks in it are from other functions"
        rivals, whole = self._rivals(number, other)
        ahead = [caller for caller, facts in rivals.items() if facts]
        if ahead:
            return f"but it contains more, which {self.record(ahead[0])[2]['name']} has, so {record['name']} may be built into that one"
        if (rivals or not whole) and shared and (
                # With link-time optimization, a function that has one caller is built into it, also from another file.
                not self._own_copy(other) or len(self._users(other)[0]) == 1 and self._mixed(self.record(number)[0], repository)) and not self._itself(number, other, above)[0]:
            return f"but {record['name']} may be built into a function that calls it"
        return None

    def _programs_of(self, number):
        """The functions of programs that a source function became."""
        repository, _, record = self.record(number)
        found, near = {}, {}
        for other in self._by_name(record["name"], ("function",), copies=True):
            near[other] = None
        # Beside the one with its name, a program can still have a copy that the compiler made. That one shares more than a few calls.
        done = {self.record(other)[0] for other in near if self._source_of(other, repository).get(number, ("",))[0] == "strong"}
        weights, programs = {}, self._collections("program")
        for program in programs:
            near |= {other: None for other in self._holders(number, program) if not named(self.record(other)[2]["name"])}
        for role, value in self._known(number):
            for program in programs:
                for other in self._sharing(role, value, ("function",), program) or ():
                    weights[other] = weights.get(other, 0) + {"string": 3, "number": 1.5, "call": 1}[role]
        # What is known only by its callers is found through them too, if the program does not have the name.
        without = [program for program in programs if not self._by_name(record["name"], ("function",), program, copies=True)]
        for caller in (self._sharing("call", record["name"], ("source_function",), repository) or ())[:MAX_CALLERS] if without else ():
            for program in without:
                for above in self._by_name(self.record(caller)[2]["name"], ("function",), program)[:1]:
                    for row in (self.record(above)[2].get("callees") or ())[:MAX_AROUND]:
                        if not named(row["name"]) and not row.get("is_external") and not row.get("is_thunk"):
                            near |= {other: None for other, in self._db.execute(
                                "SELECT id FROM record WHERE +program = ? AND address = ? AND kind = 'function' LIMIT 1",
                                (program, row["target"].lower().zfill(16)))}
        for other in sorted(weights, key=lambda other: (-weights[other], other))[:12]:
            if not named(self.record(other)[2]["name"]) and (weights[other] >= 4 or self.record(other)[0] not in done):
                near[other] = None
        for other in near:
            match = self._source_of(other, repository).get(number)
            if match:
                found[other] = self._ranked_below(other, number, match)
        return found

    def _type(self, number, other):
        """How a data type of a program fits a type in source."""
        mine = {row["name"] for part in ("members", "values") for row in self.record(number)[2].get(part) or () if row["name"]}
        theirs = set(self.record(other)[2].get("members") or ())
        same = mine & theirs
        # Of several definitions, only the one that fits better than the others can be sure.
        rivals = [set(self.record(rival)[2].get("members") or ()) for rival in self._by_name(
            self.record(other)[2]["name"], ("source_type",), self.record(other)[0]) if rival != other]
        if same and any(len(mine ^ rival) <= len(mine ^ theirs) for rival in rivals):
            return "possible", [f"{len(same)} of {len(mine)} members have the same name, and another definition fits as well"]
        if not mine or not theirs:
            return "likely", []
        if not same:
            return "possible", ["no member has the same name"]
        reason = f"{len(same)} of {len(mine)} members have the same name"
        return ("strong" if len(same) * 2 >= len(mine) else "likely"), [reason]

    def _twins(self, number):
        """Types and variables: the same name on the other side."""
        program, _, record = self.record(number)
        kind = record["kind"]
        other_kind = {"data_type": "source_type", "source_type": "data_type", "global": "source_variable", "source_variable": "global"}[kind]
        name, found = plain(record["name"]), {}
        if not named(name):
            return found
        groups = {}
        for other in self._by_name(name, (other_kind,)):
            groups.setdefault(self.record(other)[0], []).append(other)
        for place, others in groups.items():
            for other in others:
                ours, theirs = (number, other) if kind in PROGRAM else (other, number)
                certainty, reasons = self._type(ours, theirs) if "type" in kind else ("likely", [])
                source = self.record(theirs)[0]
                siblings = len(self._by_name(name, (self.record(theirs)[2]["kind"],), source))
                if siblings > 1 and certainty == "likely":
                    certainty = "possible"
                first = f"same name, and {'the only' if siblings == 1 else f'one of {siblings}'} definition{'s' * (siblings > 1)} in {self._programs[source][0]}"
                found[other] = certainty, [first, *reasons], "name"
        return found

    def _texts(self, number, kinds):
        """Records that hold the text of a string."""
        found, record = {}, self.record(number)[2]
        for role, value in self._known(number):
            if role != "string" or record["kind"] == "document" and " " not in value:
                continue
            groups = {}
            for other in self._sharing("string", value, kinds) or ():
                groups.setdefault((self.record(other)[0], self.record(other)[2]["kind"] == "document"), []).append(other)
            for (place, _), others in groups.items():
                certainty = "possible" if len(others) > 1 else "likely" if len(value) < 8 else "strong"
                shown = json.dumps(value[:80], ensure_ascii=False)
                for other in others:
                    found[other] = certainty, [f"the same text, {shown}, which {'only this record' if len(others) == 1 else f'{len(others)} records'} "
                                               f"in {self._programs[place][0]} ha{'s' if len(others) == 1 else 've'}"], "string"
        return found

    def _mention(self, document, number, name, alike):
        """How sure it is that a document means this record when it uses its name."""
        place, target = self.record(document)[0], self.record(number)[0]
        if not codelike(name) and ("written as a call", name) not in self._known(document):
            return "possible", [f"the text has {name} as code, but that is also an ordinary word"]
        reasons = [f"the text names {name}"]
        near = place == target or self._programs[target][1] == "program" and self._programs[place][1] == "repository" and (self._share(target, place) or 0) >= 0.3
        if near:
            reasons.append("both are in the same repository" if place == target else
                           f"{self._programs[place][0]} defines {self._share(target, place):.0%} of the named functions of this program")
        if alike > 1:
            reasons.append(f"{alike} records there have this name")
        elif self._programs[place][1] == "repository" and not near and self._by_name(name, ("source_function", "source_type", "source_macro", "source_variable"), place):
            return "possible", [*reasons, f"{self._programs[place][0]} has its own {name}"]
        return ("possible" if alike > 1 else "strong" if near else "likely"), reasons

    def _documents_of(self, number):
        program, _, record = self.record(number)
        name, found = plain(record["name"]), {}
        if record["kind"] != "string" and len(name) > 2:
            alike = max(1, len(self._by_name(name, (record["kind"],), program)))
            for other in self._sharing("mention", name, ("document",)) or self._first("mention", name):
                found[other] = *self._mention(other, number, name, alike), "name"
        if record["kind"] in PROGRAM and record.get("address"):
            where = record["address"].lower().removeprefix("0x").zfill(16)
            for other in self._sharing("address", where, ("document",)) or ():
                found.setdefault(other, ("likely" if len(self._collections("program")) == 1 else "possible",
                                         [f"the text has the address {record['address']}, without a program" ], "address"))
        return found

    def _first(self, role, value):
        """Some of the records with a common fact. For documents it still says something."""
        return [number for number, in self._db.execute(
            "SELECT r.id FROM term t JOIN record r ON r.id = t.record WHERE t.hash = ? AND r.kind = 'document' ORDER BY r.id LIMIT ?",
            (key(role, value), MAX_FOLLOWED))]

    def _named_by(self, number):
        """What a document talks about."""
        found = {}
        kinds = ("function", "data_type", "global", "source_function", "source_type", "source_variable", "source_macro")
        for role, value in sorted(self._known(number), key=lambda fact: (fact[0], str(fact[1])))[:MAX_FOLLOWED]:
            if role == "mention":
                groups = {}
                for other in self._by_name(value, kinds):
                    groups.setdefault((self.record(other)[0], self.record(other)[2]["kind"]), []).append(other)
                for others in groups.values():
                    for other in others:
                        found[other] = *self._mention(number, other, value, len(others)), "name"
            elif role == "address":
                for other, in self._db.execute("SELECT id FROM record WHERE address = ? AND kind IN ('function', 'global', 'string') LIMIT 20", (value,)):
                    found.setdefault(other, ("likely" if len(self._collections("program")) == 1 else "possible",
                                             [f"the text has the address 0x{value.lstrip('0')}, without a program"], "address"))
        return found

    # --- The answer ---

    def direct(self, number):
        """{record: (certainty, reasons, found by)} for all that this record connects to in one step."""
        kind, found = self.record(number)[2]["kind"], {}
        if kind == "function":
            found |= self._sources(number)
        elif kind == "source_function":
            found |= self._programs_of(number)
        elif kind in ("data_type", "source_type", "global", "source_variable"):
            found |= self._twins(number)
        if kind == "string":
            found |= self._texts(number, ("source_function", "source_variable", "source_macro", "document"))
        elif kind == "document":
            found |= self._texts(number, ("string",)) | self._named_by(number)
        elif kind != "source_text":
            found |= self._documents_of(number)
        found.pop(number, None)
        return found

    def of(self, number):
        """All links of one record, the surest first."""
        kind, found = self.record(number)[2]["kind"], {other: (*match, None) for other, match in self.direct(number).items()}
        # A function without a name reaches the documents through its source, and they reach it the same way.
        # The best source goes first, because that is the one that a document is explained through.
        middle = [other for other, match in found.items() if match[0] != "possible" and self.record(other)[2]["kind"] == "source_function"]
        # Among weak ones the closest repository says more than the function.
        close = {}
        for other, match in found.items() if kind == "function" else ():
            if self.record(other)[2]["kind"] == "source_function":
                fit = (0, 0) if match[0] == "possible" else self._fit(number, other)
                close[other] = -fit[0], -fit[1], -(self._close(self.record(number)[0], self.record(other)[0]) or 0)
        middle.sort(key=lambda other: (CERTAINTY.index(found[other][0]), close.get(other, ())))
        if kind == "function" and not named(self.record(number)[2]["name"]):
            for source in middle:
                for other, match in self._documents_of(source).items():
                    self._through(found, other, source, found[source], match)
        elif kind == "document":
            for source in middle[:20]:
                for other, match in self._programs_of(source).items():
                    if not named(self.record(other)[2]["name"]):
                        self._through(found, other, source, found[source], match)
        order = {"source_function": 0, "function": 0, "source_type": 1, "data_type": 1, "document": 2}
        # Those of one repository come with the best first.
        place = {other: at for at, other in enumerate(found)}
        rows = sorted(found.items(), key=lambda row: (
            CERTAINTY.index(row[1][0]), order.get(self.record(row[0])[2]["kind"], 3), row[1][3] is not None, close.get(row[0], ()), place[row[0]] if close else row[0]))
        return [self._shown(other, *match, number) for other, match in rows[:MAX_LINKS]]

    def _through(self, found, other, source, first, second):
        if other in found or "possible" in (first[0], second[0]):
            return
        # A chain is as sure as its weakest part.
        certainty = CERTAINTY[max(CERTAINTY.index(first[0]), CERTAINTY.index(second[0]))]
        found[other] = certainty, [*first[1], *second[1]], second[2], source

    def _line(self, document, number):
        """The line of a document that speaks of a record, by its name, text or address."""
        _, _, record = self.record(number)
        text = self.record(document)[2]
        wanted = [re.compile(rf"(?<!\w){re.escape(plain(record['name']))}(?!\w)")] if record["kind"] != "string" and record["name"] else []
        if record.get("address"):
            wanted.append(re.compile(rf"\b0x0*{re.escape(record['address'].lower().removeprefix('0x').lstrip('0') or '0')}\b", re.IGNORECASE))
        for pattern in wanted:
            for at, line in enumerate(text["text"]):
                if pattern.search(line):
                    return text["text_lines"][at] if "text_lines" in text else text["first"] + at
        value = _string(record.get("value") or "") if record["kind"] == "string" else ""
        for at, line in enumerate(text["text"]) if value else ():
            if value in _string(line):
                return text["text_lines"][at] if "text_lines" in text else text["first"] + at
        return None

    def _shown(self, number, certainty, reasons, by, through, asked):
        program, digest, record = self.record(number)
        name, _, details = self._programs[program]
        row = {"evidence": f"{name}#{digest.hex()[:16]}", "collection": name, "kind": record["kind"],
               "name": record.get("qualified_name") or record["name"] or record["id"], "where": place(record),
               "certainty": certainty, "found_by": by, "because": reasons}
        for field in ("commit", "revision"):
            if details.get(field) is not None:
                row[field] = details[field]
        if through is not None:
            _, _, source = self.record(through)
            row["through"] = f"{source['name']} at {place(source)}"
        if record["kind"] == "document":
            line = self._line(number, asked if through is None else through)
            if line is not None:
                row["where"] = f"{record['path']}:{line}"
        return row


def place(record):
    """Where a person finds it: file and line, or the address."""
    return f"{record['path']}:{record['line']}" if record.get("path") and "line" in record else record.get("address")
