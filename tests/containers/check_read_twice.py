"""Compare the C of an exported read_twice.c with the cases of its source.

    check_read_twice.py SYMBOLS RECORDS

SYMBOLS is what `nm` says about the program before it was stripped, and RECORDS a part of the export with its functions.
"""

import json
import re
import sys

# Where Ghidra puts a program that can be anywhere.
BASE = 0x100000
SAYS = {
    "plain": [0, 1, 2, 4, 5, 7, 8, 9, 12, 14],
    # The second switch comes on top of the first. Case 6 of the first says nothing by itself.
    "nested": sorted([3, 4, 5, 7, 9, 10] + [0, 1, 3, 5, 6, 11]),
    "shorter": [0, 1, 2, 3, 4, 5],
}
# Here the C has the right cases, or the record says that it hasn't. Ghidra alone can get neither.
HARD = {"two_ways": range(7), "from_two": range(2, 7), "asks": range(6), "open_way": range(6), "either": range(8), "hidden_way": range(6), "left_alone": range(6), "sole": range(5)}
TOKEN = re.compile(r"\b(switch)\b|\bcase (0x[0-9a-f]+|\d+):|\((0x[0-9a-f]+|\d+)\)")


def says(c: str) -> list[tuple[int, int]]:
    """Each case of the C with the number that it hands to say(). Not those that lead to the default, which says 999."""
    found, open_cases = [], []
    for switch, case, number in TOKEN.findall(c):
        if switch:
            open_cases = []
        elif case:
            open_cases.append(int(case, 0))
        elif 999 <= int(number, 0) < 1100:
            found += [(case, int(number, 0)) for case in open_cases if int(number, 0) != 999]
            open_cases = []
    return sorted(found)


def main() -> None:
    with open(sys.argv[1], encoding="ascii") as file:
        symbols = {row[2]: int(row[0], 16) for row in map(str.split, file) if len(row) == 3}
    base = 0 if symbols["plain"] >= BASE else BASE
    with open(sys.argv[2], encoding="utf-8") as file:
        records = {int(row["entry"], 16): row for row in map(json.loads, file) if not row["is_external"]}
    wrong = []
    for name, cases in SAYS.items():
        row = records[symbols[name] + base]
        # 12 and 14 share their code.
        expected = [(case, 1012 if case == 14 else 1000 + case) for case in cases]
        if says(row["decompiled"]["c"]) != expected:
            wrong.append(f"{name} has {says(row['decompiled']['c'])}, not {expected}")
        # Nothing proves that the table of `shorter` ends where it does.
        unproved = len(row["decompiled"].get("unproved_switches", []))
        if "wrong_switches" in row["decompiled"] or unproved != (name == "shorter") or ("switch-repaired" in row["tags"]) != (name != "shorter"):
            wrong.append(f"{name} has the tags {row['tags']} and {({**row['decompiled'], 'c': None})}")
    for name, cases in HARD.items():
        c = records[symbols[name] + base]["decompiled"]
        found = says(c["c"])
        if found != [(case, 1000 + case) for case in cases] and not (c.get("wrong_switches") or c.get("unproved_switches")):
            wrong.append(f"{name} has {found}, and nothing says that this is wrong")
    for name in ("open_way", "hidden_way", "left_alone", "sole"):
        if not records[symbols[name] + base]["decompiled"].get("unproved_switches"):
            wrong.append(f"{name} counts as proved, although code of it is missing")
    for name in ("two_ways", "either"):
        if [number for _, number in says(records[symbols[name] + base]["decompiled"]["c"])] != [1000 + case for case in HARD[name]]:
            wrong.append(f"{name} lacks the cases of one of its ways")
    row = records[symbols["earlier"] + base]["decompiled"]
    # Ghidra can write one of the cases as the default, because no other number is left.
    if [one for one in says(row["c"]) if one != (2, 1002)] != [(case, 1000 + case) for case in range(3, 10)] or "wrong_switches" in row:
        wrong.append(f"earlier has {says(row['c'])} and {({**row, 'c': None})}")
    row = records[symbols["one_way"] + base]["decompiled"]
    # Only one of the five entries is ever used, so the others may not be in the C.
    if re.findall(r"\((1000|0x3e[89abc])\)", row["c"]) != ["1000"] or "switch" in row["c"] or row.keys() & {"wrong_switches", "unproved_switches"}:
        wrong.append(f"one_way is {row}")
    if "switch-repaired" in records[symbols["checked_call"] + base]["tags"]:
        wrong.append("checked_call got the functions of its table as cases")
    if wrong:
        raise SystemExit("\n".join(wrong))


if __name__ == "__main__":
    main()
