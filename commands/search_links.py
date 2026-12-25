"""Find what a record connects to in the other collections, how sure that is, and why.

Links are worked out when they are asked for, from the names in the index and
from one table of terms: the strings, numbers and calls of code, and the names,
addresses and quotes in documents. So a link never outlives what it rests on.

strong    Two independent things agree, such as the name and a string, or a longer text is the same and nothing else has it.
likely    One thing says so, and nothing else fits as well.
possible  Other records fit as well, or something speaks against it.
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
ADDRESS = re.compile(r"\b0x([0-9a-fA-F]{5,16})\b")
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
# Weight of shared rare terms that a function without a name needs.
ENOUGH = 9.0
AHEAD = 1.6
# It may be a little less if a function next to it, also without a name, calls it or is called as in the source.
# Measured on Mosquitto and Redis: at 8 about one in seven more are found and no more are wrong, at 6 some more are wrong.
ENOUGH_AROUND = 8.0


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
        self._in_time()
        where, values = "", []
        if program is not None:
            where, values = " AND program = ?", [program]
        rows = self._db.execute(
            f"SELECT id, name FROM record WHERE folded = ? AND kind IN ({', '.join('?' * len(kinds))}){where} LIMIT 200",
            (name.lower(), *kinds, *values)).fetchall()
        if copies:
            rows += self._db.execute(
                f"SELECT id, name FROM record WHERE folded > ? AND folded < ? AND kind IN ({', '.join('?' * len(kinds))}){where} LIMIT 50",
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
                if match[0] != "possible" and (near or (theirs >= fit if ahead >= 0.02 else theirs > fit and same)) and (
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
            if len(source) == 1:
                names = [name for name in self.record(source[0])[2]["calls"]
                         if self._by_name(name, ("source_function",), repository) and not self._by_name(name, ("function",), program, copies=True)]
            self._gaps[caller, repository] = names, {row["target"] for row in record["callees"] if not named(row["name"])}
        return self._gaps[caller, repository]

    def _by_content(self, number, repository):
        """Source functions that contain the same rare things, or that the callers call where nothing else fits."""
        if (number, repository) not in self._first_look:
            self._first_look[number, repository] = self._look(number, repository)
        found, around = self._first_look[number, repository], {}
        if found and all(match[0] == "possible" for match in found.values()):
            around = self._around(number, repository, found)
            found = self._look(number, repository, around) if around else found
        if self._unrelated(self.record(number)[0], repository):
            # A number or a call to a library is in many programs, so there it is chance, however many there are.
            found = {other: match for other, match in found.items() if self._common(number, other, "string") or other in around or len(
                self._common(number, other, "number")) >= 3 or any(
                name not in self._library(number) for name in self._common(number, other, "call"))}
        return found

    def _around(self, number, repository, found):
        """What the functions around this one say about its possible sources: {source: [(weight, reason)]}.

        Only those count that have no name either and are likely by what they contain themselves.
        """
        program, _, record = self.record(number)
        around, counted, chance = {}, set(), self._unrelated(program, repository)
        for key_, field, called in (("callees", "target", True), ("callers", "function", False)):
            places = dict.fromkeys(row[field] for row in record[key_] if row.get(field) and not named(row["name"]))
            for where in list(places)[:MAX_AROUND]:
                for near, in self._db.execute("SELECT id FROM record WHERE program = ? AND address = ? AND kind = 'function' LIMIT 1",
                                              (program, where.lower().zfill(16))).fetchall():
                    if near == number:
                        continue
                    if (near, repository) not in self._first_look:
                        plainly = self.record(near)[2]
                        self._first_look[near, repository] = {} if plainly.get("is_thunk") or plainly.get("is_external") else self._look(near, repository)
                    for source, match in self._first_look[near, repository].items():
                        if match[0] != "likely" or chance and not self._common(near, source, "string"):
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
                                around.setdefault(other, []).append((weight, f"{'calls' if called else 'called by'} {self.record(near)[2]['name']}, which is likely {name}, as in the source"))
        return around

    def _look(self, number, repository, around=None):
        program, _, record = self.record(number)
        weights, scores, called, siblings = {}, {}, {}, None
        for fact in self._known(number):
            weights[fact], others = self._weight(*fact, repository)
            for other in others:
                scores[other] = scores.get(other, 0) + weights[fact]
        for name in sorted({row["name"] for row in record["callers"] if named(row["name"])})[:MAX_CALLERS]:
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
            scores[other] = scores.get(other, 0) + sum(weight for weight, _ in rows)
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
            by = [name for _, name in called.get(self.record(other)[2]["name"], ())]
            if by:
                reasons.append(f"called by {', '.join(by[:3])}, whose source calls it")
            reasons += [reason for _, reason in (around or {}).get(other, ())][:3]
            if other in inside:
                reasons.append(f"it seems to contain {self.record(inside[other])[2]['name']}, which this function calls in the source")
            found[other] = "likely" if clear else "possible", reasons, "content"
        return found

    def _programs_of(self, number):
        """The functions of programs that a source function became."""
        repository, _, record = self.record(number)
        found, near = {}, {}
        for other in self._by_name(record["name"], ("function",), copies=True):
            near[other] = None
        weights = {}
        for role, value in self._known(number):
            for program in self._collections("program"):
                for other in self._sharing(role, value, ("function",), program) or ():
                    weights[other] = weights.get(other, 0) + {"string": 3, "number": 1.5, "call": 1}[role]
        for other in sorted(weights, key=lambda other: (-weights[other], other))[:12]:
            if not named(self.record(other)[2]["name"]):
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
