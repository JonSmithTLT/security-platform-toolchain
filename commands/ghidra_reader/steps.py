"""The steps of a Ghidra run: what a person sees, and what a site reads. One table, so that both say the same.

A step is named after the work that takes its time. "Save" and "write" mean only that. The guide has this table too, and
tests/test_reader_steps.py compares them.
"""

from typing import NamedTuple


class Step(NamedTuple):
    # The line on the screen. None: it belongs to the step before it.
    screen: str | None
    # The text for heartbeat.json. Some steps get a longer one, see verbose_export.Watch.
    text: str


MISSED = "Add what the analysis missed"
# By the name in heartbeat.json, which never changes. Functions are decompiled one by one and saved at once, so "records" is two kinds of work.
STEPS = {
    "connect": Step("Connect to the server", "Ghidra starts and connects to the server"),
    "take": Step("Read the project", "reading the project"),
    "unpack": Step("Unpack the program", "Ghidra starts and unpacks the program"),
    "copy": Step("Copy the program", "copying the program"),
    "import": Step("Load the program into Ghidra", "Ghidra starts and loads the program"),
    "again": Step("Take up the stopped analysis", "copying the stopped analysis, so that nothing can damage it"),
    "analyze": Step("Analyze the program", "Ghidra analyzes the program"),
    "save": Step("Save Ghidra's analysis", "Ghidra saves what it has"),
    "room": Step(None, "waiting for room on the disk"),
    "script": Step("Add missed functions", "Ghidra runs the scripts after its analysis"),
    "duplicate": Step(MISSED, "copying the saved analysis, so that nothing that is added can damage it"),
    "added": Step(MISSED, "Ghidra opens the copy and adds functions that its analysis missed"),
    "switches": Step(MISSED, "asking Ghidra's decompiler about switches that the analysis did not follow"),
    "open": Step("Open the saved analysis", "Ghidra opens the saved program and looks for functions that its analysis missed"),
    "list": Step("Count what to export", "counting what to export"),
    "records": Step("Save memory, types, strings, globals", "saving memory, types, strings and globals"),
    "records:function": Step("Decompile the functions", "decompiling the functions"),
    "close": Step(None, "closing the program"),
    "check": Step("Check the saved files for damage", "checking the saved files for damage"),
    "global_access": Step("Work out who uses each global", "working out who uses each global"),
    "pointer_access": Step("Work out who uses what they point to", "working out who uses the memory that globals point to"),
    "verdict": Step("Look for missing or bad code", "looking for code that no function has, and for C that can't be trusted"),
    "sqlite": Step("Write the SQLite file", "writing export.sqlite"),
}
# What the steps of a program that was not analyzed here are called: nothing has added its missed functions yet.
OPEN_AND_ADD = "Open it and add missed functions"
# Steps of Ghidra's own analysis that decompile functions, without a word of it in their names.
DECOMPILING = {"Call Convention ID", "Objective-C Message Analyzer", "Variadic Function Signature Override"}

# What is done for a function that takes long.
WORK = {
    "read": "SPT reads its instructions",
    "decompile": "Ghidra decompiles it",
    "copy": "SPT copies the program for another try",
    "result": "SPT works on the result",
    "memory": "SPT looks for the memory that it uses",
}
# The kinds of tries, and why there is another one.
TRIES = {
    "first": "first try",
    "first_large": "first try, with larger limits because of its size",
    "larger_limits": "with larger limits, because the result was too large",
    "whole_union_fields": "without bit fields in unions, because Ghidra failed at one",
    "no_syntax_tree": "for the C alone, because there was no result",
    "switches": "with all cases of a switch, because some were lost",
    "no_types": "without types, because there was no C",
    "keep_unreachable": "with the code that Ghidra calls unreachable, because most of the function was missing",
}


def names() -> set[str]:
    """The names that heartbeat.json can have."""
    return {key.partition(":")[0] for key in STEPS}


def key(name: str, detail: str | None) -> str:
    """The row of a step. `detail` is the kind of record."""
    return "records:function" if (name, detail) == ("records", "function") else name


def analysis(name: str) -> str:
    """What a step of Ghidra's analysis is called. The name can come from any plugin, so it is made harmless elsewhere."""
    return name + (", which decompiles functions" if name.removesuffix(" - One Time") in DECOMPILING else "")


def size(count: int) -> str:
    """Bytes for a person."""
    for unit, name in ((1 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")):
        if count >= unit:
            return f"{count / unit:,.1f} {name}"
    return f"{count:,} byte{'' if count == 1 else 's'}"


def work(item: dict) -> str:
    """What is done now for an item of the progress."""
    return WORK.get(item["doing"], "SPT works on it")


def way(item: dict) -> str:
    """Which try is at work, and why there is another one. Empty if the decompiler is not at work."""
    if item["doing"] != "decompile":
        return ""
    said, count = TRIES.get(item["try"], ""), item["tries"]
    return said if count == 1 and said else f"try {count}" + (f", {said}" if said else "")
