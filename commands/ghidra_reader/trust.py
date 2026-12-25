"""Whether the C of an exported function can be trusted.

Ghidra can return C for a function that it did not understand: an empty body, a call to halt_baddata(), or only the part
before a jump that it could not follow. It reports no error then. This module looks at a finished function record, at
Ghidra's own warnings in the C and at how the C compares with the instructions, and says what is wrong with it.

It reads nothing but the record and imports nothing of SPT, so the export, the check of a finished export and the search
use the same test, also for exports that exist already.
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
    "lost_calls": "calls that the instructions have are missing in the C",
    "lost_switch": "Ghidra could not follow a switch, so the code of its cases is missing",
    "lost_jump": "Ghidra does not know where a jump goes, so the code behind it can be missing",
    "overlapping_code": "instructions overlap, so some of them are read wrongly",
    "stack_unclear": "Ghidra lost track of the stack, so variables can be wrong",
    "system_call": "the C shows a system call without its arguments and its result",
    "removed_little": "Ghidra left out a little code that it takes for code that never runs",
}
# Reasons that alone don't make the C worse: a tail call through a pointer looks the same as a lost jump.
NOTES = frozenset({"lost_jump", "stack_unclear", "overlapping_code", "system_call", "removed_little"})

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
_AT = re.compile(r"0x([0-9a-fA-F]+)")
_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_TRIVIAL = re.compile(r"do|while\s*\(\s*true\s*\)|return\b[\s()\w-]*|halt(?:_\w+)?\s*\(\s*\)|")
# Ghidra puts what these helpers of the compiler do in the place of the call.
_REPLACED = re.compile(r"Function: (\S+) replaced with injection")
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


def problems(record: dict) -> list[str]:
    """The reasons why this C can't be trusted in full. Empty if nothing speaks against it."""
    found = check(record)
    return [] if found.ok else [reason for reason in found.reasons if reason not in NOTES or len(found.reasons) == 1]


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
    for warning in warnings:
        for reason, starts in _WARNINGS:
            if warning.startswith(starts) and (reason != "overlapping_code" or "overlaps instruction" in warning):
                reasons.add(reason)
                if reason == "removed_code":
                    removed.update(int(at, 16) for at in _ADDRESS.findall(warning))
    names = set(_NAME.findall(code))
    reasons.update(reason for halt, reason in _HALTS.items() if halt in names)

    lines = record["disassembly"]
    dropped = _blocks(lines, removed) if removed else set()
    lost = len(dropped) / len(lines) if lines else 0.0
    texts = {line["address"]: line["text"] for line in lines}
    # A call through a pointer has the name of the pointer in the C, so only the others can be looked for.
    replaced = {found[1] for warning in warnings if (found := _REPLACED.match(warning))}
    direct = [call for call in record["callees"] if call["name"] not in replaced and _number(call["target"]) in _numbers(texts.get(call["call_site"], ""))]
    if any(call["name"] and not _named(call["name"], names, code) for call in direct):
        reasons.add("lost_calls")
    elif removed and len(lines) <= SMALL and any(_JUMP.match(texts[line["address"]]) for line in lines
                                                 if _number(line["address"]) in dropped):
        reasons.discard("removed_code")
        lost = 0.0
    elif removed and len(dropped) <= MUCH and (lost < LITTLE or len(dropped) < FEW and lost < SOME):
        # Also where the code is not in the listing, so that nobody can say how much it is.
        reasons.discard("removed_code")
        reasons.add("removed_little")
    if "lost_jump" in reasons and any(_is_switch(lines, set(_numbers(warning))) for warning in warnings):
        reasons.add("lost_switch")
    if "syscall" in names and any(line["text"] == "SYSCALL" for line in lines):
        reasons.add("system_call")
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


def returns(record: dict) -> bool | None:
    """Whether the C has a way back to the caller. None without C."""
    text = record["decompiled"]["c"]
    return None if text is None else bool(re.search(r"\breturn\b", _split(text, record["comments"]["listing"])[0]))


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


def _named(name: str, names: set[str], code: str) -> bool:
    last = name.rsplit("::", 1)[-1]
    return last in names or (not _NAME.fullmatch(last) and last in code)


def _blocks(lines: list[dict], starts: set[int]) -> set[int]:
    """The instructions of the basic blocks at these addresses. A branch has its target as a number in its text."""
    places = [_number(line["address"]) for line in lines]
    known, leaders = set(places), set(starts)
    for number, line in enumerate(lines):
        for target in _numbers(line["text"]):
            if target in known:
                leaders.add(target)
                if number + 1 < len(places):
                    leaders.add(places[number + 1])
    found, inside = set(), False
    for place in places:
        if place in leaders:
            inside = place in starts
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
    reasons = sorted(found["reasons"], key=NOTES.__contains__)
    said = "; ".join({**REASONS, **WHOLE}.get(reason, reason) for reason in reasons)
    share = f" About {found['lost']:.0%} of its instructions are not in the C." if 0.01 <= (found.get("lost") or 0) < 1 else ""
    if found.get("missing_bytes"):
        share += f" {found['missing_bytes']:,} bytes from {found['missing_from']} on are missing."
    start = {NONE: "This function has no C", UNUSABLE: "Don't rely on this C"}.get(found["grade"], "This C is not the whole function")
    if found["grade"] == GOOD:
        start = "The C seems whole, but look out"
    if held := found.get("holds"):
        share += f" The functions at {', '.join(held[:10])}{' and others' if len(held) > 10 else ''} have no record of their own."
    if found.get("behind_calls"):
        share += (f" Ghidra did not read {found['behind_calls']:,} bytes after calls that seem never to return"
                  + (f", the first at {found['behind_from']}" if found.get("behind_from") else "") + ". "
                  "They probably never run, but nobody can prove it.")
    usable = [name for name in OTHERS if record.get(name)]
    return {"grade": found["grade"], "reasons": list(found["reasons"]), "text": f"{start}: {said}.{share}", "still_usable": usable,
            "try_again": _again(found, reasons, record["decompiled"].get("tried"))}


def _again(found: dict, reasons: list[str], tried: list[str] | None) -> str:
    if found.get("after_call_of"):
        return (f"In Ghidra, take No Return off the function {found['after_call_of']} if it can return, disassemble from "
                f"{found['missing_from']} on and create this function again.")
    if tried and found["grade"] in (NONE, UNUSABLE):
        return "The export already tried other ways, and none gave better C. Look at the function in Ghidra."
    if "no_c" in reasons:
        return _AGAIN  # --fill-gaps takes these, as it takes what ran out of time or failed.
    if "holds_another" in reasons and found["grade"] == GOOD:
        return "Create the other functions at their addresses in Ghidra, if you need a record of their own."
    if "goes_on_elsewhere" in reasons and found["grade"] == GOOD:
        return f"In Ghidra, disassemble and create a function at {found['goes_to']}."
    if reasons == ["after_no_return"]:
        return f"If it matters, disassemble what follows such calls in Ghidra, the first at {found['behind_from']}."
    if found.get("missing_from"):
        return f"In Ghidra, disassemble from {found['missing_from']} on and create this function again."
    if found["grade"] == GOOD:
        return "Compare it with the instructions where it matters."
    return "Another export gives the same C. Read the instructions, or look at the function in Ghidra."


_AGAIN = ("Run export-verbose --output EXPORT --fill-gaps on the export, with a longer --function-timeout if the time ran out. "
          "It needs the project folder that the export kept.")
# What only a look at the whole export shows. export_check.py finds these.
WHOLE = {
    "cut_short": "the function goes on after the place where Ghidra ended it",
    "cut_after_call": "Ghidra takes a call for one that never returns, and left out all that follows it",
    "listing_cut": "the C seems to have the whole function, but the instructions, calls and strings of its record stop earlier",
    "part_cut": "a part of the function that the compiler moved away ends too early",
    "goes_on_elsewhere": "it jumps to code that is in no function, so its record lacks the instructions, calls and strings there",
    "after_no_return": "some code after calls was not read",
    "slightly_short": "the function goes on for a few bytes after the place where Ghidra ended it",
    "holds_another": "Ghidra made other functions a part of this one",
}
