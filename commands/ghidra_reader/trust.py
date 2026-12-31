"""Whether the C of an exported function can be trusted.

Ghidra can return C for a function that it did not understand: an empty body, a call to halt_baddata(), or only the part
before a jump that it could not follow. It reports no error then. This module looks at a finished function record, at
Ghidra's own warnings in the C and at how the C compares with the instructions, and says what is wrong with it.

It reads nothing but the record and imports nothing of SPT, so it also works on records of older exports.
"""

from __future__ import annotations

import re
from typing import NamedTuple


GOOD, PARTIAL, UNUSABLE, NONE = GRADES = ("good", "partial", "unusable", "none")

# What each reason means, for a person.
REASONS = {
    "no_c": "Ghidra gave no C",
    "no_instructions": "Ghidra has a function here, but no instructions",
    "blank": "the C is blank, but the function has code",
    "bad_instructions": "Ghidra met bytes that it could not read as instructions and stopped there",
    "unimplemented_instructions": "Ghidra does not know what some instructions do and stopped there",
    "flow_cut": "Ghidra stopped following the code",
    "removed_code": "Ghidra left out code that it takes for code that never runs",
    "kept_code": "the C only has all code because the export told Ghidra to keep what it takes for code that never runs, so a "
                 "condition such as if (true) can be wrong",
    "unreached_code": "the start of the function never leads to some of its code, so the C leaves that out",
    "lost_calls": "calls that the instructions have are missing in the C",
    "lost_switch": "Ghidra could not follow a switch, so the code of its cases is missing",
    "wrong_switch": "a switch is not in the C with all of its cases, or a case has the wrong number",
    "lost_jump": "Ghidra does not know where a jump goes, so the code behind it can be missing",
    "overlapping_code": "instructions overlap, so some of them are read wrongly",
    "stack_unclear": "Ghidra lost track of the stack, so variables can be wrong",
    "system_call": "the C shows a system call without its arguments and its result",
    "removed_little": "Ghidra left out a little code that it takes for code that never runs",
    "unproved_switch": "nothing proves that Ghidra has all cases of a switch",
    "no_memory_uses": "its reads and writes of memory could not be found",
    "no_types": "Ghidra gave this C only without the function's types, so names of fields and types are missing in it. Its reads and "
                "writes of memory don't say which struct they belong to, and some can be missing",
}
# The C can have everything, but the record lacks what it reads and writes.
NO_USES = "no_memory_uses"
# Ghidra gave the C only without the types of the function.
NO_TYPES = "no_types"
# With these, the C has all of the code. Something else is missing.
ALL_CODE = frozenset({NO_USES, NO_TYPES})
_USES = ("accesses", "addresses", "open_arguments", "open_result", "tables", "unknown_bases")
# Reasons that alone don't make the C worse: a tail call through a pointer looks the same as a lost jump.
NOTES = frozenset({"lost_jump", "stack_unclear", "overlapping_code", "system_call", "removed_little", "unproved_switch"})

# A shorter function can have nothing to say in C.
BLANK_INSTRUCTIONS = 12
# From this share of lost instructions on, what is left says little about the function.
MOST = 0.5
# Less than the first share, or fewer than FEW instructions and less than the second share, is only a note. More than MUCH
# instructions never are.
LITTLE, SOME, FEW, MUCH = 0.01, 0.1, 8, 100
# Every program of GCC has two functions of this size that can jump to something that is not there, such as
# register_tm_clones. Ghidra is right to leave that jump out.
SMALL = 16
# So many instructions must come to something, whatever they do.
LONG = 40

_TOKENS = re.compile(r'"(?:\\.|[^"\\\n])*"' r"|'(?:\\.|[^'\\\n])*'" r"|/\*.*?\*/", re.DOTALL)
_WARNING = re.compile(r"/\*\s*WARNING(?: \(jumptable\))?:(.*)\*/", re.DOTALL)
_ADDRESS = re.compile(r"\(?\w+,\s*0x([0-9a-fA-F]+)\)")
# What never goes on with the next instruction, on x86 and ARM. Every jump of x86 starts with a J.
_ENDS = frozenset({"RET", "RETF", "RETN", "JMP", "HLT", "UD2", "B", "BR", "BX"})
# Ghidra has code of its own in place of some small helpers of the compiler, and says so.
_REPLACED = re.compile(r"Function: (\S+) replaced with injection")
# These have branches of their own inside. If the program can't reach a part of one, Ghidra also reports a removed block.
_INNER = re.compile(r"V?PS[LR]LDQ|V?PCLMUL\w*|CMOV\w+|CPUID")
# These do nothing, so Ghidra gives the address behind them for a block that starts with one.
_IDLE = re.compile(r"_?NOP\w*|ENDBR\w*|PAUSE|PREFETCH\w*|[LMS]FENCE|F?WAIT")
# The jumps of x86, ARM, MIPS and PowerPC. A call goes on behind it, so it ends no block. A word that is not here ends none
# either, which can only make too much count as left out: beql is a jump on MIPS and a call on PowerPC.
_JUMPS = re.compile(r"J(?!AL|IALC|SR|ARL)\w*|LOOP\w*|B|BC|CBN?Z|TBN?Z|BDN?Z|BSO|BNS"
                    r"|B\.?(?:EQ|NE|CS|CC|HS|LO|MI|PL|VS|VC|HI|LS|GE|LT|GT|LE)(?:U|C|UC|ZL?|ZC)?(?:\.[NW])?[+-]?|B\.(?:AL|N|W)")
_AT = re.compile(r"0x([0-9a-fA-F]+)")
_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_TRIVIAL = re.compile(r"do|while\s*\(\s*true\s*\)|return\b[\s()\w-]*|halt(?:_\w+)?\s*\(\s*\)|")
_WARNINGS = (
    ("removed_code", ("Removing unreachable block",)),
    ("bad_instructions", ("Bad instruction - Truncating", "Control flow encountered bad instruction")),
    ("unimplemented_instructions", ("Unimplemented instruction - Truncating", "Control flow encountered unimplemented",
                                    "Control flow ignored unimplemented")),
    ("flow_cut", ("Too many instructions", "Exceeded maximum allowable instructions", "Function flows out of bounds",
                  "Function flow out of bounds")),
    ("lost_jump", ("Could not recover jumptable", "Treating indirect jump as", "Could not emulate address calculation",
                   "Sanity check requires truncation of jumptable", "Second-stage recovery error",
                   "Recovered jumptable eliminated as dead code")),
    ("overlapping_code", ("Instruction at",)),
    ("stack_unclear", ("Unable to track spacebase", "Stack frame is not setup normally",
                       "This function may have set the stack pointer")),
)
# A jump to a place that is in a register or in memory, and how compilers get that place from the table of a switch.
_JUMP = re.compile(r"(?:NOTRACK )?(?:JMP|BR|JR)\s+(?!0x)", re.IGNORECASE)
# A jump of x86 to a place that is not in its text, and a register that only x86 has.
_ANYWHERE = re.compile(r"(?:NOTRACK )?J\w*\s+(?!0x)")
_PUSHED = re.compile(r"PUSH\b|MOV \w+ ptr \[[ER]SP\]")
_X86 = re.compile(r"\b[ER](?:AX|BX|CX|DX|SI|DI|SP|BP)\b")
_INDEXED = re.compile(r"\*(?:0x)?[48]\b")
_TABLE = re.compile(r"MOVSXD?\b.*\*(?:0x)?4\b", re.IGNORECASE)
_HALTS = {"halt_baddata": "bad_instructions", "halt_unimplemented": "unimplemented_instructions", "halt_missing": "flow_cut"}


class Trust(NamedTuple):
    """The grade, the reasons for it with the worst first, and the share of the instructions that the C leaves out, if known."""

    grade: str
    reasons: tuple[str, ...]
    lost: float | None = None

    @property
    def ok(self) -> bool:
        return self.grade == GOOD


def check(record: dict) -> Trust | None:
    """Judge the C of a complete function record. None where there is no code to judge: a function of another library."""
    if record["is_external"] or not record["disassembly"] and record["thunk_target"] is not None:
        return None
    text = record["decompiled"]["c"]
    if text is None or not text.strip():
        return Trust(NONE, ("no_c",), 1.0)
    if not record["disassembly"]:
        return Trust(UNUSABLE, ("no_instructions",), 1.0)
    code, warnings = _split(text, record["comments"]["listing"])
    reasons, removed = set(), set()
    if record["decompiled"].get("way") == "keep_unreachable":
        reasons.add("kept_code")
    if record["decompiled"].get("way") == NO_TYPES:
        reasons.add(NO_TYPES)
    # The export compared the C with where the instructions say that each switch goes.
    if record["decompiled"].get("wrong_switches"):
        reasons.add("wrong_switch")
    if record["decompiled"].get("unproved_switches"):
        reasons.add("unproved_switch")
    replaced = {match[1] for match in map(_REPLACED.match, warnings) if match}
    for warning in warnings:
        for reason, starts in _WARNINGS:
            if warning.startswith(starts) and (reason != "overlapping_code" or "overlaps instruction" in warning):
                reasons.add(reason)
                if reason == "removed_code":
                    removed.update(int(at, 16) for at in _ADDRESS.findall(warning))
    # Without the first line: the name of the function itself is no call.
    body = code[max(0, code.find("\n{")):]
    names = set(_NAME.findall(body))
    reasons.update(reason for halt, reason in _HALTS.items() if halt in names)

    lines = record["disassembly"]
    dropped = _blocks(lines, removed, record.get("entry")) if removed else set()
    lost = len(dropped) / len(lines) if lines else 0.0
    texts = {line["address"]: line["text"] for line in lines}
    # A call through a pointer has the name of the pointer in the C, so only the others can be looked for.
    direct = [call for call in record["callees"]
              if call["name"] not in replaced and _number(call["target"]) in _numbers(texts.get(call["call_site"], ""))]
    called = [call["name"] for call in direct if call["name"]]
    lost_calls = any(not _named(name, names, body) for name in called)
    # Ghidra gives no warning for this. A few instructions are most often what follows a call that never returns.
    unreached, leaves = _unreached(record)
    unreached -= dropped
    if len(unreached) <= MUCH and (len(unreached) < FEW or len(unreached) < LITTLE * len(lines)):
        unreached = set()
    silent = False
    if unreached and leaves:
        # The way can go through code outside of the function and come back. So only calls that the C lacks count.
        has = {name: _named(name, names, body) for name in set(called)}
        if any(call["name"] and not has[call["name"]] and _number(call["call_site"]) in unreached for call in direct):
            reasons.add("unreached_code")
            silent = sum(not has[name] for name in called) >= MOST * len(called)
        unreached = set()
    elif unreached:
        reasons.add("unreached_code")
    if lost_calls:
        reasons.add("lost_calls")
    elif removed and len(lines) <= SMALL and any(_JUMP.match(texts[line["address"]]) for line in lines
                                                 if _number(line["address"]) in dropped):
        reasons.discard("removed_code")
        lost = 0.0
    elif removed and len(dropped) <= MUCH and (lost < LITTLE or len(dropped) < FEW and lost < SOME):
        # Also where the code is not in the listing, so that nobody can say how much it is.
        reasons.discard("removed_code")
        # Where _blocks found only a part of what one instruction does, such as a shift, the C has everything. But a
        # conditional move that Ghidra left out is a value that the C does not have.
        inner = {_number(line["address"]) for line in lines if not line["text"].upper().startswith("CMOV")}
        if dropped or not removed <= inner:
            reasons.add("removed_little")
    if "lost_jump" in reasons and any(_is_switch(lines, set(_numbers(warning))) for warning in warnings):
        reasons.add("lost_switch")
    if record.get("memory", {}).get("status") in ("error", "no_syntax_tree") or _uses_lost(record):
        reasons.add(NO_USES)
    if "syscall" in names and any(line["text"] == "SYSCALL" for line in lines):
        reasons.add("system_call")
    if len(lines) >= BLANK_INSTRUCTIONS and not _says_something(code) and (
            # What the code does and the C does not say. Code that only reads can really come to nothing.
            direct or record["strings"] or len(lines) >= LONG or lost >= MOST or reasons & set(_HALTS.values())
            or any("WRITE" in use["type"] and not use["to"].startswith("Stack[") for use in record["data_references"])):
        reasons.add("blank")

    if lines:
        lost += len(unreached) / len(lines)
    if "blank" in reasons or lost >= MOST or silent:
        grade = UNUSABLE
    else:
        grade = PARTIAL if reasons - NOTES else GOOD
    return Trust(grade, tuple(reason for reason in REASONS if reason in reasons), round(lost, 4))


def usable_c(record: dict) -> bool:
    """Whether a function record has C that somebody can work with. It can still be partial."""
    if record["kind"] != "function" or record["status"] != "complete" or not (record.get("decompiled") or {}).get("c"):
        return False
    try:
        judged = check(record)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False
    return judged is None or judged.grade not in (UNUSABLE, NONE)


def returns(record: dict) -> bool | None:
    """Whether the C has a way back to the caller. None without C."""
    text = record["decompiled"]["c"]
    return None if text is None else bool(re.search(r"\breturn\b", _split(text, record["comments"]["listing"])[0]))


def _uses_lost(record: dict) -> bool:
    """Whether the record calls its uses of memory complete and has none, although the C goes through a pointer to a struct.

    SPT before 2.0 wrote that for functions that use a pointer to a bit field of a union.
    """
    uses, text = record.get("memory", {}), record["decompiled"]["c"]
    return bool(uses.get("status") == "complete" and not any(uses.get(name) for name in _USES)
                and text and "->" in _TOKENS.sub("", text))


def _split(text: str, comments: list[dict]) -> tuple[str, list[str]]:
    """The C without comments and texts, and Ghidra's warnings in it. A comment that a person wrote can look like a warning."""
    own = {" ".join(comment["text"].split()) for comment in comments}
    warnings = []

    def token(match):
        if not match[0].startswith("/*"):
            return '""'
        if (warning := _WARNING.match(match[0])) and " ".join(match[0][2:-2].split()) not in own:
            warnings.append(" ".join(warning[1].split()))
        # Not empty: an empty line ends the declarations.
        return "\x01"

    return _TOKENS.sub(token, text), warnings


def _says_something(code: str) -> bool:
    """Whether the body has more than declarations and a plain return."""
    start = code.find("\n{")
    body = code[start + 2:code.rfind("}")] if start >= 0 else code
    lines = body.rstrip().split("\n")
    # Ghidra writes the declarations first and an empty line after them.
    for number, line in enumerate(lines[1:], 1):
        if not line.strip():
            lines = lines[number + 1:]
            break
    body = "\n".join(lines).replace("\x01", " ")
    return any(not _TRIVIAL.fullmatch(part.strip()) for part in re.split("[;{}]", body))


def _is_switch(lines: list[dict], places: set[int]) -> bool:
    """Whether one of the jumps at these places reads a table of distances, which only a switch has."""
    return any(_JUMP.match(line["text"]) and _number(line["address"]) in places
               and any(_TABLE.match(before["text"]) for before in lines[max(0, number - 7):number]) for number, line in enumerate(lines))


def has_table_jump(record: dict) -> bool:
    """Whether a jump that Ghidra could not follow can come from a table, of a switch or of functions.

    Nobody can tell which, so it stays a doubt, as does a warning that names no place. "Treating indirect jump as call" only
    follows another one.
    """
    lines, starts = record["disassembly"], next(starts for reason, starts in _WARNINGS if reason == "lost_jump")
    places = [_numbers(warning) for warning in _split(record["decompiled"]["c"], record["comments"]["listing"])[1]
              if warning.startswith(starts) and not warning.startswith("Treating indirect jump")]
    named = {place for found in places for place in found}
    return not all(places) or any(_number(line["address"]) in named and _JUMP.match(line["text"]) and any(_INDEXED.search(near["text"]) for near in lines[max(0, number - 7):number + 1])
               for number, line in enumerate(lines))


def _named(name: str, names: set[str], body: str) -> bool:
    """Whether the C has this name. Ghidra writes an underscore for some characters that C allows in no name, and keeps
    others: operator_delete, ~B, push<std::string>, apply<main::_lambda(int)_1_>."""
    if name in names or name.replace("_", "a").isalnum():
        return name in names
    spelled = "".join(char if char.isalnum() or char == "_" else f"[{re.escape(char)}_]" for char in name)
    return bool(re.search(rf"(?<![\w$~]){spelled}(?![\w$])", body))


def _blocks(lines: list[dict], starts: set[int], entry: str | None = None) -> set[int]:
    """The instructions of the basic blocks at these addresses. A branch has its target as a number in its text.

    Ghidra also removes parts of what a single instruction does, such as a shift by more than the width of its register.
    Nothing is lost then. Only what is surely such a case is left out here: another start of a block may look the same.
    """
    places = [_number(line["address"]) for line in lines]
    words = [line["text"].split(" ", 1)[0].upper() for line in lines]
    known, leaders = set(places), set(places[:1])
    for number, line in enumerate(lines):
        word = words[number]
        if (word in _ENDS or word.startswith("J") and _JUMPS.fullmatch(word)) and number + 1 < len(places):
            leaders.add(places[number + 1])
        for target in _numbers(line["text"]) if _JUMPS.fullmatch(word) else ():
            if target in known:
                leaders.add(target)
                if number + 1 < len(places):
                    leaders.add(places[number + 1])
    found, inside = set(), False
    # The start of the function always runs. It need not have the lowest address.
    start = _number(entry) if entry else places[0]
    leaders.add(start)
    named = -1
    for number, place in enumerate(places):
        if place in leaders:
            named = number
            while named + 1 < len(places) and _IDLE.fullmatch(words[named]) and places[named + 1] not in leaders:
                named += 1
            inside = place != start and any(at in starts for at in places[number:named + 1])
        elif place in starts and number > named:
            before = number - 1
            while before and _IDLE.fullmatch(words[before]):
                before -= 1
            # A call that does not return also ends a block, and only Ghidra knows which one does.
            inside |= not _INNER.fullmatch(words[number]) or words[before].startswith("CALL")
        if inside:
            found.add(place)
    return found


def _unreached(record: dict) -> tuple[set[int], bool]:
    """The instructions that no way from the start of the function comes to, for x86, and whether a way leaves the function.

    Ghidra can make code a part of a function that only others jump to. Its C begins at the start, and has none of that. Any
    address in an instruction counts as a way there, and after a jump through a register nobody can say. So this finds too
    little rather than too much."""
    lines, start = record["disassembly"], record.get("entry") or ""
    numbers = [_number(line["address"]) for line in lines]
    places = {place: number for number, place in enumerate(numbers)}
    # With segments, the number in a jump is not the address. Other processors have jumps and returns that this can't tell apart.
    if _number(start) not in places or ":" in start or not any(_X86.search(line["text"]) for line in lines):
        return set(), False
    sites = {_number(call["call_site"]) for call in record["callees"]}
    todo, seen, leaves = [places[_number(start)]], set(), False
    while todo:
        number = todo.pop()
        if number in seen:
            continue
        seen.add(number)
        text, place = lines[number]["text"], numbers[number]
        word, targets = text.split(" ", 1)[0], _numbers(text)
        # A return can be a jump too, to what was put on the stack before it.
        if _ANYWHERE.match(text) or word.startswith("RET") and number and _PUSHED.match(lines[number - 1]["text"]):
            return set(), False
        todo += [places[at] for at in targets if at in places]
        # Of two jumps to the same function, Ghidra can take one for a call and follow the other.
        leaves |= word.startswith(("J", "LOOP")) and place not in sites and any(at not in places for at in targets)
        if word not in _ENDS and number + 1 < len(lines):
            todo.append(number + 1)
        if word not in _ENDS and not word.startswith("CALL"):
            # Without its next instruction the function goes on in code that is not a part of it. A call may never return.
            leaves |= place + len(lines[number].get("bytes", "")) // 2 not in places
    # What only fills a gap is no code.
    return {numbers[number] for number, line in enumerate(lines) if number not in seen and line["text"] != "INT3"
            and not _IDLE.fullmatch(line["text"].split(" ", 1)[0])}, leaves


def _numbers(text: str) -> list[int]:
    return [int(number, 16) for number in _AT.findall(text)]


def _number(address: str) -> int:
    """The number of an address, without the name of its space."""
    try:
        return int(address.rsplit(":", 1)[-1], 16)
    except ValueError:
        return -1


# With fewer bytes than this, a function can have nothing to say in C. GCC's register_tm_clones has 57.
BLANK_BYTES = 64


def in_text(text: str | None, size: int, comments: list[dict]) -> str | None:
    """What the C alone shows, for whoever reads one function from Ghidra without a record: one sentence, or None."""
    if not (text or "").strip():
        return "Ghidra gave no C for this function. That does not mean that it is empty: read its disassembly."
    code, warnings = _split(text, comments)
    names = set(_NAME.findall(code))
    reasons = {reason for halt, reason in _HALTS.items() if halt in names}
    reasons.update(reason for warning in warnings for reason, starts in _WARNINGS if reason in ("bad_instructions", "flow_cut")
                   and warning.startswith(starts))
    if size >= BLANK_BYTES and not _says_something(code):
        reasons.add("blank")
    if not reasons:
        return None
    return f"Don't rely on this C alone: {'; '.join(REASONS[name] for name in REASONS if name in reasons)}. Read the disassembly too."


# What a record has besides the C, and what to call it.
OTHERS = {"disassembly": "instructions", "callees": "calls", "callers": "callers", "strings": "strings", "constants": "constants",
          "data_references": "data references"}


def told(record: dict, found: dict | None = None, *, notes: bool = False) -> dict | None:
    """What to tell whoever asks about this function: why its C can't be trusted, what is still of use, and what to do.

    found is what a check of the whole export said about it, {grade, reasons, ...}. None if nothing speaks against the C.
    notes asks for what Ghidra only had a doubt about too, where no such check looked whether that means something.
    """
    if record["kind"] != "function":
        return None
    if record["status"] != "complete":
        late = record["status"] == "timed_out"
        limit = f" after {record['limit_seconds']:g} s" if late and record.get("limit_seconds") else ""
        return {"grade": record["status"], "reasons": [record["status"]], "still_usable": [],
                "text": ("Ghidra's time for this function ran out" + limit if late else "The export of this function failed")
                + ", so nothing of it is here but its name. This does not mean that the function is empty.",
                "try_again": _AGAIN}
    if found is None:
        judged = check(record)
        if judged is None or judged.ok and not (notes and judged.reasons):
            return None
        found = {"grade": judged.grade, "reasons": list(judged.reasons), "lost": judged.lost}
    elif unsaid := [reason for reason, held in ((NO_TYPES, record["decompiled"].get("way") == NO_TYPES), (NO_USES, _uses_lost(record)))
                    if held and reason not in found["reasons"]]:
        # An SPT that did not see this yet made that check. Two of its reasons only stood for a function without any.
        found = {**found, "reasons": [*(reason for reason in found["reasons"] if reason not in _ALONE), *unsaid],
                 "grade": PARTIAL if found["grade"] == GOOD else found["grade"]}
    reasons = sorted(found["reasons"], key=NOTES.__contains__)
    said = "; ".join({**REASONS, **WHOLE}.get(reason, reason) for reason in reasons)
    share = f" About {found['lost']:.0%} of its instructions are not in the C." if 0.01 <= (found.get("lost") or 0) < 1 else ""
    if found.get("missing_bytes"):
        share += f" {found['missing_bytes']:,} bytes from {found['missing_from']} on are missing."
    start = {NONE: "This function has no C", UNUSABLE: "Don't rely on this C"}.get(found["grade"], "This C is not the whole function")
    if found["grade"] == GOOD:
        start = "The C seems whole, but look out"
    elif found["grade"] == PARTIAL and set(reasons) - NOTES <= {"kept_code", NO_USES, NO_TYPES}:
        start = "Check the conditions in this C" if "kept_code" in reasons else "The C is here, but not all that belongs to it"
    if held := found.get("holds"):
        share += f" The functions at {', '.join(held[:10])}{' and others' if len(held) > 10 else ''} have no record of their own."
    if found.get("behind_calls"):
        share += (f" Ghidra did not read {found['behind_calls']:,} bytes after calls that seem never to return"
                  + (f", the first at {found['behind_from']}" if found.get("behind_from") else "") + ". "
                  "They probably never run, but nobody can prove it.")
    if found.get("caught_bytes"):
        share += (f" Ghidra did not read {found['caught_bytes']:,} bytes that seem to run only after an exception, such as a catch, the first at "
                  f"{found['caught_from']}.")
    usable = [name for name in OTHERS if record.get(name)]
    return {"grade": found["grade"], "reasons": list(found["reasons"]), "text": f"{start}: {said}.{share}", "still_usable": usable,
            "try_again": _again(found, reasons, record)}


def _again(found: dict, reasons: list[str], record: dict) -> str:
    # --fill-gaps goes by the record alone, so what only a check of the whole export finds does not count here.
    if NO_TYPES in reasons:
        others = [reason for reason in reasons if reason != NO_TYPES]
        if set(others) <= NOTES | _ALONE:
            return _WITHOUT_TYPES
        mild = set(others) <= NOTES | _ALONE | {"holds_another", "goes_on_elsewhere", "slightly_short"}
        return f"{_again({**found, 'grade': GOOD if mild else found['grade']}, others, record)} {_WITHOUT_TYPES}"
    own, decompiled = check(record), record["decompiled"]
    poor = own is not None and (own.grade in (NONE, UNUSABLE) or NO_USES in own.reasons)
    if own is not None and own.grade == PARTIAL and NO_USES in own.reasons and record["memory"]["status"] == "complete":
        return ("An SPT before 2.0 lost the reads and writes of memory of some functions. If one made this export, export the "
                "program again.")
    if poor and ("limit_seconds" in decompiled or "out_of_memory" in decompiled) or decompiled["c"] is None and "tried" not in decompiled:
        return _AGAIN
    if found.get("after_call_of"):
        return (f"In Ghidra, take No Return off the function {found['after_call_of']} if it can return, disassemble from "
                f"{found['missing_from']} on and create this function again.")
    if "holds_another" in reasons and found["grade"] == GOOD:
        return "Create the other functions at their addresses in Ghidra, if you need a record of their own."
    if "goes_on_elsewhere" in reasons and found["grade"] == GOOD:
        return f"In Ghidra, disassemble and create a function at {found['goes_to']}."
    if reasons == ["after_exception"]:
        return f"If it matters, disassemble what runs after an exception in Ghidra, the first at {found['caught_from']}."
    if reasons == ["after_no_return"]:
        return f"If it matters, disassemble what follows such calls in Ghidra, the first at {found['behind_from']}."
    if found.get("missing_from"):
        return f"In Ghidra, disassemble from {found['missing_from']} on and create this function again."
    if poor and "tried" in decompiled:
        return "The export already tried other ways, and none gave better C. Look at the function in Ghidra."
    if own is not None and "removed_code" in own.reasons and "unreached_code" not in own.reasons and own.lost >= MOST and own.lost * len(record["disassembly"]) >= FEW:
        return "This export did not try to keep the code that Ghidra left out, as a newer SPT does. Export the program again."
    if found["grade"] == GOOD:
        return "Compare it with the instructions where it matters."
    return "Another export gives the same C. Read the instructions, or look at the function in Ghidra."


_AGAIN = ("Run export-verbose --output EXPORT --fill-gaps on the export, with a longer --function-timeout if the time ran out, or "
          "a larger --heap-mb if the memory did. It needs the project folder that the export kept.")
_WITHOUT_TYPES = ("Most names can be found without Ghidra. If you have the source, read the function there. If not, the parameters and variables "
                  "of this record still have their types: take the offset from the C, such as 0x18 in param_1 + 0x18, or from memory, and look "
                  "for it in the members of that struct in the export. The instructions and calls are the same as with types.")
# A check of the whole export gives one of these to a function that has no other reason.
_ALONE = frozenset({"after_exception", "after_no_return"})
# What only a look at the whole export shows. export_check.py finds these.
WHOLE = {
    "cut_short": "the function goes on after the place where Ghidra ended it",
    "cut_after_call": "Ghidra takes a call for one that never returns, and left out all that follows it",
    "listing_cut": "the C seems to have the whole function, but the instructions, calls and strings of its record stop earlier",
    "part_cut": "a part of the function that the compiler moved away ends too early",
    "goes_on_elsewhere": "it jumps to code that is in no function, so its record lacks the instructions, calls and strings there",
    "after_exception": "what runs after an exception is not in it",
    "after_no_return": "some code after calls was not read",
    "slightly_short": "the function goes on for a few bytes after the place where Ghidra ended it",
    "holds_another": "Ghidra made other functions a part of this one",
}
