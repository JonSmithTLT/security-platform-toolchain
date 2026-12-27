"""The command check-export: what a verbose export really contains, as a page for a person or JSON for a program.

It also runs without the image and without Ghidra: python3 -m commands.ghidra_reader.check_page FOLDER
"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap
from contextlib import suppress
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for folder in ("common", "commands"):
    if str(ROOT / folder) not in sys.path:
        sys.path.append(str(ROOT / folder))

from result_screen import band, cut, fact, note, out, paint, rest, sign, title, width  # noqa: E402

from . import export_check, job_answers, trust  # noqa: E402

BANDS = {"damaged": ("bad", "DAMAGED"), "unfinished": ("warn", "NOT FINISHED"), "gaps": ("bad", "HAS GAPS"),
         "doubts": ("warn", "PARTS CAN'T BE TRUSTED"), "nothing_found": ("good", "NO GAP FOUND")}
GRADES = {"good": ("good", "C seems whole"), "partial": ("warn", "C lacks something or can be wrong in a place"),
          "unusable": ("bad", "C blank or mostly missing"), "none": ("bad", "no C at all"),
          "timed_out": ("bad", "ran out of time"), "error": ("bad", "failed")}
KINDS = {"memory": "memory", "data_type": "types", "string": "strings", "global": "globals", "global_fields": "fields of globals",
         "function": "functions"}
SHOWN = 8
# The states of a field that a person should know about. The JSON has all of them.
STATES = {"failed": "failed", "null_without_reason": "empty, and the export does not say why", "not_exported": "not in the export"}


def arguments(commands) -> None:
    parser = commands.add_parser(
        "check-export", help="say what a verbose export really contains: what is missing, and which C can't be trusted")
    options(parser)


def options(parser) -> None:
    parser.add_argument("folder", type=Path, help="the folder that export-verbose wrote, finished or not, or its export.sqlite alone")
    # For the exporter: the SQLite file is written after this check, so until then it has the export before.
    parser.add_argument("--json-only", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--program", type=Path,
                        help="the exported program, to compare the export with its symbol table too")


def execute(args) -> dict:
    return export_check.check(args.folder, args.program, json_only=args.json_only)


def size(count: int | None) -> str:
    return "size unknown" if count is None else f"{count:,} bytes"


def why(entry: dict) -> str:
    """The reasons of one function in words."""
    if entry["grade"] == "timed_out":
        return f"the time ran out after {entry['limit_seconds']:g} s" if entry.get("limit_seconds") else "the time ran out"
    if entry["grade"] == "error":
        return f"the export of it failed: {entry['error']}"
    reasons = [name for name in entry["reasons"] if name not in trust.NOTES] or entry["reasons"]
    text = "; ".join({**trust.REASONS, **trust.WHOLE}.get(name, name) for name in reasons)
    if entry.get("holds"):
        text += f": {', '.join(entry['holds'][:5])}{' and others' if len(entry['holds']) > 5 else ''}"
    if entry.get("missing_bytes"):
        text += f" ({entry['missing_bytes']:,} bytes from {entry['missing_from']} on"
        text += f", after the call of {entry['after_call_of']})" if entry.get("after_call_of") else ")"
    elif entry.get("lost", 0) >= 0.01 and entry["grade"] in ("partial", "unusable"):
        text += f" (about {entry['lost']:.0%} of its instructions)"
    return text


def line(text: str = "", indent: int = 4, *roles) -> None:
    room = max(width() - indent - 2, 20)
    text = cut(text, 4000)  # Without control codes, because names come from the program.
    for part in textwrap.wrap(text, room, break_long_words=False, break_on_hyphens=False) or [""]:
        out(" " * indent + (paint(part, *roles) if roles else part))


def head(text: str, about: str = "") -> None:
    out()
    out(f"  {paint(text, 'bold', 'accent')}" + (f"  {paint(cut(about, max(width() - len(text) - 6, 1)), 'dim')}" if about else ""))


def bar(share: float, role: str, room: int = 20) -> str:
    # The smallest share still shows, and a part never fills the whole bar.
    full = room if share >= 1 else min(room - 1, max(1, round(share * room))) if share > 0 else 0
    return paint(sign("line") * full, role) + " " * (room - full)


def page(report: dict) -> None:
    """The report for a person, on stderr. What matters most comes first."""
    title("Export Check", report["program"]["file_name"] or "")
    role, words = BANDS[report["verdict"]]
    code = report["code"]
    good = code and code["by_grade"]["good"]["percent_of_code"]
    band(role, words, f"{good:g}% of the code has C that seems whole" if good is not None and good < 100 else "")
    for item in report["findings"]:
        level = "bad" if item["level"] in ("damaged", "gaps") else "warn"
        note(level, item["text"])
    if not report["findings"]:
        note("good", report["headline"])
    if code and code["functions"]:
        functions(code)
    fields(report)
    kinds = [f"{sum(count.values()):,} {KINDS[kind]}" for kind, count in report["records"].items()]
    out()
    fact("Read", ", ".join(kinds) + (f", and {code['of_other_libraries']:,} functions of other libraries, which have no code here"
                                     if code and code["of_other_libraries"] else ""))
    if report["cannot_know"]:
        head("What this check can't see")
        for text in report["cannot_know"]:
            note("dim", text)
    if report["next"]:
        head("What you can do")
        for step in report["next"]:
            out(f"  {paint(sign('point'), 'accent')} {step['text']}")
            for part in command(report, step):
                out(f"      {paint(part, 'accent')}")
    out()


def command(report: dict, step: dict) -> list[str]:
    """The whole command for this step, with the folder as the host calls it where that is known."""
    if not step["arguments"]:
        return []
    from . import gaps  # It is there, because it made the arguments.

    lines, remark = gaps.command(Path(report["folder"]), step["arguments"])
    return [*lines, *(("", remark) if remark else ())]


def functions(code: dict) -> None:
    head("Functions by how far their C can be trusted", "share of the code, not of the number")
    for grade, (role, text) in {**GRADES, "not_found": ("bad", "not found by Ghidra")}.items():
        count = code["not_found"] if grade == "not_found" else code["by_grade"][grade]
        if not count["functions"]:
            continue
        share = count["percent_of_code"]
        shown = "?" if share is None else "<0.1%" if 0 == share and count["bytes"] else f"{share:g}%"
        out(f"    {bar((share or 0) / 100, role)} {shown:>6}  {count['functions']:>7,}  {cut(text, max(width() - 45, 8))}")
    thrown = code["found_by_table"]["after_exceptions"]
    if thrown["count"]:
        share = thrown["percent_of_code"]
        shown = "?" if share is None else f"{share:g}%" if share else "<0.1%"
        out(f"    {bar((share or 0) / 100, 'warn')} {shown:>6}  {'':>7}  {cut('run after an exception, in no C', max(width() - 45, 8))}")
    stray = code["loose"]
    if stray and stray["in_no_function"]:
        share = stray["percent_of_code"]
        shown = "?" if share is None else f"{share:g}%" if share else "<0.1%"
        out(f"    {bar((share or 0) / 100, 'warn')} {shown:>6}  {'':>7}  {cut('in no function: code or data', max(width() - 45, 8))}")
    bad = code["largest_with_problems"]
    if not bad:
        return
    total = code["with_problems"]
    head("Functions with something to know", "the ones that lost the most code first")
    for entry in bad[:SHOWN]:
        role = "warn" if entry["grade"] == trust.GOOD else GRADES[entry["grade"]][0]
        address = entry["id"].split(":", 1)[1]
        out(f"  {paint(sign(role), role)} {paint(cut(entry['name'], max(width() - 40, 12)), 'bold')}  "
            f"{paint(f'{address}, ' + size(entry['bytes']), 'dim')}")
        line(why(entry), 6)
    rest(total - min(SHOWN, len(bad)), "functions")
    line("Still of use: the instructions, calls and strings that the record of each of them has.",
         4, "dim")


def fields(report: dict) -> None:
    """Fields with an empty value that nothing explains, or that are absent. The rest is in the JSON."""
    rows = []
    for kind, names in report["fields"].items():
        for name, states in names.items():
            total = sum(states.values())
            for state, text in STATES.items():
                if states[state] and (state != "failed" or name.startswith("decompiled")):
                    rows.append((states[state] / total, states[state], total, f"{KINDS[kind]}: {name}", text))
    head("Fields", "empty ones that can't be explained")
    if not rows:
        line("None. Every empty field is empty for a known reason.")
        return
    for _, count, total, name, text in sorted(rows, reverse=True)[:SHOWN]:
        line(f"{name}: {count:,} of {total:,} {text}")
    rest(len(rows) - SHOWN, "fields")


def main() -> int:
    parser = job_answers.Parser(prog="check-export", description=__doc__.splitlines()[0])
    options(parser)
    parser.add_argument("--report", action="store_true", help=argparse.SUPPRESS)  # For the export, which keeps it as check.json.
    args = parser.parse_args()
    if args.report:
        try:
            print(json.dumps(execute(args), allow_nan=False), flush=True)
        except (export_check.CheckError, OSError, KeyboardInterrupt):
            return 1
        return 0
    return run(args)


def run(args) -> int:
    """JSON on stdout for a program and the page on stderr. In a terminal only the page."""
    try:
        report = execute(args)
    except (export_check.CheckError, OSError, KeyboardInterrupt) as exc:
        code, message = getattr(exc, "code", "EXPORT_UNREADABLE"), getattr(exc, "message", "the export cannot be read")
        if isinstance(exc, KeyboardInterrupt):
            code, message = "STOPPED", "The check was stopped. It only reads, so nothing changed."
        if sys.stdout.isatty():
            note("bad", f"{message} ({code})")
        else:
            print(json.dumps(job_answers.failed("check-export", code, message)))
        return 1
    if not sys.stdout.isatty():
        with suppress(BrokenPipeError):
            print(json.dumps(job_answers.checked(report), allow_nan=False), flush=True)
    try:
        page(report)
    except (Exception, KeyboardInterrupt):
        # A program has its answer already. A second one would only confuse it.
        if sys.stdout.isatty():
            raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
