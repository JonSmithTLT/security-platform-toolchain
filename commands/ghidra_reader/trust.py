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
    "lost_calls": "calls that the instructions have are missing in the C",
    "lost_jump": "Ghidra does not know where a jump goes, so the code behind it can be missing",
    "overlapping_code": "instructions overlap, so some of them are read wrongly",
    "stack_unclear": "Ghidra lost track of the stack, so variables can be wrong",
}
# Reasons that alone don't make the C worse: a tail call through a pointer looks the same as a lost jump.
NOTES = frozenset({"lost_jump", "stack_unclear", "overlapping_code"})

# A shorter function can have nothing to say in C.
BLANK_INSTRUCTIONS = 12
# From this share of lost instructions on, what is left says little about the function.
MOST = 0.5
# Less than this share, or fewer instructions, is a check that the compiler left in. Every program of GCC has such a
# function, register_tm_clones: it calls something that is not there.
LITTLE, FEW = 0.01, 8
# So many instructions must come to something, whatever they do.
LONG = 40

_TOKENS = re.compile(r'"(?:\\.|[^"\\\n])*"' r"|'(?:\\.|[^'\\\n])*'" r"|/\*.*?\*/", re.DOTALL)
_WARNING = re.compile(r"/\*\s*WARNING(?: \(jumptable\))?:\s*(.*?)\s*\*/", re.DOTALL)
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
_TRIVIAL = re.compile(r"\s*(?:return\b[\s()\w-]*|halt(?:_\w+)?\s*\(\s*\)|)\s*")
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
    code, warnings = _split(text, record)
    reasons, removed = set(), set()
    if record["decompiled"].get("way") == "keep_unreachable":
        reasons.add("kept_code")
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
    direct = [call for call in record["callees"] if _number(call["target"]) in _numbers(texts.get(call["call_site"], ""))]
    if any(call["name"] and call["name"] not in replaced and not _named(call["name"], names, body) for call in direct):
        reasons.add("lost_calls")
    elif len(dropped) < FEW or lost < LITTLE:
        reasons.discard("removed_code")
        lost = 0.0
    if len(lines) >= BLANK_INSTRUCTIONS and not _says_something(code) and (
            # What the code does and the C does not say. Code that only reads can really come to nothing.
            direct or record["strings"] or len(lines) >= LONG or lost >= MOST or reasons & set(_HALTS.values())
            or any("WRITE" in use["type"] and not use["to"].startswith("Stack[") for use in record["data_references"])):
        reasons.add("blank")

    if "blank" in reasons or lost >= MOST:
        grade = UNUSABLE
    else:
        grade = PARTIAL if reasons - NOTES else GOOD
    return Trust(grade, tuple(reason for reason in REASONS if reason in reasons), round(lost, 4))


def _split(text: str, record: dict) -> tuple[str, list[str]]:
    """The C without comments and texts, and Ghidra's warnings in it. A text of the program can look like a warning."""
    own = {" ".join(comment["text"].split()) for comment in record["comments"]["listing"]}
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
    return any(not _TRIVIAL.fullmatch(part) for part in re.split("[;{}]", body))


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


def _numbers(text: str) -> list[int]:
    return [int(number, 16) for number in _AT.findall(text)]


def _number(address: str) -> int:
    """The number of an address, without the name of its space."""
    try:
        return int(address.rsplit(":", 1)[-1], 16)
    except ValueError:
        return -1
