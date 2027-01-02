"""Join everything SPT knows about one bug into a record, a verdict and a report a person can paste.

A finding record (`spt.finding/1`) holds the triage, two scores, a haste verdict, the reachability,
the versions, the proof and the honest gaps. This module builds the record from a crash report,
scores the part SPT can work out, and renders a plain-text report whose short sections each make
sense copied on their own. The reachability-check and version-fix threads fill their own blocks.

    python3 finding_report.py build  CRASH_FINDING.json [--where product|library|harness|environment]
                                      [--found-by fuzzing|sanitizer-test|valgrind|protocol-fuzzing|scan]
                                      [--committed-bytes N] [--measured-on TEXT]
                                      [--input FILE] [--replay-command TEXT] [--replay-program TEXT]
                                      [--fix-check REPLAY.json]                    -> the record (scored)
    python3 finding_report.py render RECORD.json          -> the report (Markdown, plain-text friendly)
    python3 finding_report.py answer RECORD.json          -> the record wrapped as spt.answer/1

Only the standard library is used. The record is served on the wire as `data` inside spt.answer/1;
its `not_known` items travel as the answer's gaps, so no reader mistakes a gap for safety.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import command_help  # noqa: E402
from answer import Parser  # noqa: E402
from spt_settings import seconds_text  # noqa: E402

# A crash frame as crash_report writes it, e.g. "#3 <addr> in handle_record lib/example.c:57".
# The function can hold spaces (a C++ signature such as "put_item(int, int)"), so match it non-greedily
# up to the trailing " file:line", which is anchored at the end of the frame.
_FRAME_RE = re.compile(r"#\d+\s+\S+\s+in\s+(?P<func>.+?)\s+(?P<file>[^\s:]+):(?P<line>\d+)(?::\d+)?\s*$")
_CALLERS_SHOWN = 12
# In these kinds the program stops at the place, if the record does not say whether it did. For the others a tool only reported it there.
_CRASH_KINDS = {"memory-safety", "abort", "assertion-failure", "arithmetic", "stack-exhaustion", "illegal-instruction"}
_NEVER_A_CRASH = {"memory-leak", "data-race", "lock-order"}

SCHEMA = "spt.finding/1"

# CWEs that mean a memory-safety fault, not a mere size request.
MEMORY_SAFETY_CWE = {"CWE-119", "CWE-125", "CWE-416", "CWE-476", "CWE-787", "CWE-824", "CWE-908"}
HUGE_ALLOC_CWE = "CWE-789"
# crash_report's normalized kinds (its KINDS table) that are a wild read/write, not an arithmetic or logic slip.
# Kept as exact values so "overflow" does not sweep in integer-overflow or pointer-overflow.
MEMORY_SAFETY_KINDS = {"out-of-bounds", "use-after-free", "use-after-poison", "bad-free", "invalid-access", "bad-access",
                       "null-pointer"}
# uninitialized (MSan) and misaligned (UBSan) are not wild reads/writes; _bad gives each its own rule, so
# they are kept out of the memory-safety family and routed by their kind even when a broad CWE is attached.
OWN_RULE_KINDS = {"uninitialized", "misaligned"}
HUGE_ALLOC_KINDS = {"huge-allocation"}
HANG_KINDS = {"timeout"}
# Kinds _bad() scores with a reason of their own. Anything else is the unclassified "unknown".
CLASSIFIED_KINDS = {"arithmetic", "assertion-failure", "abort", "stack-exhaustion", "memory-safety",
                    "huge-allocation", "hang", "data-race", "lock-order", "memory-leak", "integer-overflow",
                    "pointer-overflow", "bad-shift", "float-cast", "function-type", "index",
                    "illegal-instruction", "uninitialized", "misaligned"}
# Over this many committed bytes, an allocation bug is a real memory bite (medium), not a reserve (low).
COMMIT_MEDIUM = 512 * 1024 * 1024

HASTE_WORDS = {
    "emergency": "Report and patch now.",
    "soon": "Fix this cycle.",
    "normal": "Backlog it.",
    "none": "Note it and move on.",
}


def _plain(text: Any) -> str:
    """A text from outside, such as a commit's title, on one line and as Markdown shows it. `_` stays, for names of functions."""
    line = "".join(one if unicodedata.category(one) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else " " if one in "\t\n\r" else "\ufffd" for one in str(text))
    return re.sub(r"([\\`*\[\]<>])", r"\\\1", line)


def _scale(score: int, why: str, basis: str) -> dict[str, Any]:
    return {"score": score, "why": why, "basis": basis}


# --------------------------------------------------------------------------- build

def build_record(
    finding: dict[str, Any],
    *,
    where: str = "unknown",
    found_by: str = "fuzzing",
    committed_bytes: int | None = None,
    measured_on: str | None = None,
    inputs: list[dict[str, Any]] | None = None,
    logs: list[dict[str, Any]] | None = None,
    replay: dict[str, Any] | None = None,
    stack_frames: list[str] | None = None,
    source: str | None = None,
    source_root: str | None = None,
    source_context: int = 3,
    source_files: set[str] | None = None,
    reachability: dict[str, Any] | None = None,
    versions: dict[str, Any] | None = None,
    own_fix: dict[str, Any] | None = None,
    program: dict[str, Any] | None = None,
    access_bytes: int | None = None,
) -> dict[str, Any]:
    """A finding record from a crash_report finding. Blocks that other threads own start as unknown/empty.

    stack_frames is crash_report's report["frames"]; with it, the place of the crash (of a huge allocation:
    where the program asked for it) and its callers are named with file and line."""
    cwe = list(finding.get("cwe", []))
    kind = _kind(finding, cwe)
    requested = _requested_bytes(finding)
    memory = None
    if requested is not None or committed_bytes is not None:
        memory = {"requested_bytes": requested, "committed_bytes": committed_bytes, "measured_on": measured_on}
    crash_key = None
    fp = finding.get("partial_fingerprints")
    if fp:
        version, value = next(iter(fp.items()))
        crash_key = {"version": version, "value": value}
    stack = _crash_stack(finding, stack_frames)
    # The innermost program frame: where the crash fired, or where a huge allocation was requested.
    site = {**stack[0], "function": _primary_funcs(finding)[0]} if stack else _crash_site(finding, stack_frames)
    function = site["function"] if site else None
    location = {"file": site["file"], "line_start": site["line_start"]} if site and site["file"] else finding.get("location")
    # A huge allocation's size is chosen at the request site or by one of its callers; the stack cannot say
    # which, so offer the callers rather than name one as the fix.
    size_choosers = _size_choosers(finding, stack_frames) if kind == "huge-allocation" else []
    snippet = source if source is not None else _read_source(source_root, location, source_context, source_files)
    record = {
        "schema": SCHEMA,
        "key": finding.get("id", "finding-unknown"),
        "triage": {
            "what": {"where": where, "kind": kind, "component": None, "basis": "asked" if where != "unknown" else "guess"},
            "found_by": found_by,
        },
        "what": {
            "title": _title(finding.get("title", "Program error"), location, function),
            "kind": kind,
            "message": finding.get("message", ""),
            "input_time": finding.get("input_time"),
            "cwe": cwe,
            "location": location,
            "function": function,
            "size_choosers": size_choosers,
            # Without the stack the crash key has the first names, but not their files and lines.
            "callers": [] if kind == "huge-allocation" else stack[1:] or [
                {"function": func, "file": None, "line_start": None} for func in _primary_funcs(finding)[1:]],
            "callers_from": "stack" if stack else "crash_key",
            "crash_key": crash_key,
            "memory": memory,
            "severity": finding.get("severity", "medium"),
            "access": (finding.get("raw") or {}).get("access"),
            "access_bytes": access_bytes,
            "null_deref": bool((finding.get("raw") or {}).get("null_deref")),
            "fatal": (finding.get("raw") or {}).get("fatal"),
            "also_writes": bool((finding.get("raw") or {}).get("also_writes")),
            # The crash_report kind before _kind() folds the memory-safety family into one label, so the
            # score can tell a use-after-free from an out-of-bounds; and the faulting address and pc, which
            # separate a null dereference, a wild access, a shadow-region fault and a jump to a wild address.
            "detail_kind": ((finding.get("raw") or {}).get("kind") or finding.get("kind") or "").strip().lower(),
            "fault_address": (finding.get("raw") or {}).get("fault_address"),
            "pc": (finding.get("raw") or {}).get("pc"),
            "bp": (finding.get("raw") or {}).get("bp"),
            "sp": (finding.get("raw") or {}).get("sp"),
            "abort_cause": (finding.get("raw") or {}).get("abort_cause"),
            "stack_recursion": (finding.get("raw") or {}).get("stack_recursion"),
            "source": snippet,
        },
        "scores": {},  # filled by score()
        "so_what": {},  # filled by score()
        "reachability": reachability or {"verdict": "unknown", "consumer_stack": [], "library_function": None,
                         "paths": [], "reader_coverage": None, "tried": [], "not_known": []},
        "versions": versions or {"verdict": "unknown", "newest": "unknown", "commit": None,
                     "affected": [], "releases": [], "not_known": [], "source": None},
        "known_as": {"cve": [], "note": None},
        "proof": {
            "inputs": inputs or [],
            "logs": logs or ([{"tool": _tool(finding), "file": finding["evidence"]["file"]}]
                             if (finding.get("evidence") or {}).get("file") else []),
            "replay": {**replay, "expect": _expected(finding, crash_key)} if replay else None,
        },
        "not_known": [],
    }
    if record["what"]["callers"] and not record["what"]["callers"][0].get("source"):
        # The mistake is often in the first caller.
        caller = record["what"]["callers"][0]
        record["what"]["callers"][0] = {**caller, "source": _read_source(source_root, caller, source_context, source_files)}
    if program is not None:
        record["program"] = program
    if own_fix is not None:
        record["own_fix"] = own_fix
    return score(record)


def reachability_from_answer(answer: dict[str, Any], crash_key_value: str | None) -> dict[str, Any] | None:
    """Pull this bug's per-bug reachability block out of a spt.reachability answer (schema /1 or /2). The
    answer covers a whole run, one entry per replayed input; match the inputs for this bug and keep the
    strongest verdict, preferring a proven path. The check's own caveats (the answer's gaps, e.g. run-time
    loading not covered, a different crash, a crash not compared) ride along as not_known. Returns None when
    nothing in the answer matches, so the caller keeps the record's "unknown".

    In a /2 answer `reached` is given only when the product's crash matched the ORIGINAL report; match on
    `original.crash_key` (not the observed key, which is absent for no_path_found / not_in_build and differs
    for a different crash). The new verdicts `different_crash` and `crash_unconfirmed` mean the product
    crashed but it was NOT confirmed to be this bug: they are never read as proof and never reassure. A /1
    answer has no `original` and its `reached` was never compared, so it is read as `crash_unconfirmed`."""
    data = (answer or {}).get("data") or {}
    findings = data.get("findings") or []
    schema = (answer or {}).get("data_schema") or ""
    is_v2 = schema.endswith("/2") or any(f.get("original") for f in findings)

    def match_key(f: dict[str, Any]) -> str | None:
        if is_v2:
            return ((f.get("original") or {}).get("crash_key") or {}).get("value")
        return (f.get("crash_key") or {}).get("value")

    matches = [f for f in findings if crash_key_value and match_key(f) == crash_key_value]
    if not matches and not crash_key_value:
        # Only guess the lone entry when there was nothing to match on. If a crash key was given and did not
        # match, the bug is simply not in this run: keep "unknown", never attach another bug's reachability.
        values = {match_key(f) for f in findings if match_key(f)}
        if len(values) <= 1 and findings:
            matches = findings
    if not matches:
        return None

    def verdict_of(f: dict[str, Any]) -> str | None:
        v = (f.get("reachability") or {}).get("verdict")
        if not is_v2 and v == "reached":
            return "crash_unconfirmed"  # a /1 "reached" was never compared with the original crash
        return v

    # Prefer a confirmed reach; then a crash that could not be confirmed (it at least ran and crashed);
    # then the negative verdicts. A proven path breaks ties.
    rank = {"reached": 3, "different_crash": 2, "crash_unconfirmed": 2, "no_path_found": 1, "not_in_build": 1}
    def strength(f: dict[str, Any]) -> tuple[int, bool]:
        r = f.get("reachability") or {}
        return rank.get(verdict_of(f), 0), any(p.get("proven") for p in r.get("paths", []))
    chosen = max(matches, key=strength)
    best = dict(chosen.get("reachability") or {})
    best["verdict"] = verdict_of(chosen) or "unknown"
    for empty in ("consumer_stack", "paths", "tried"):
        best.setdefault(empty, [])
    for none in ("library_function", "reader_coverage"):
        best.setdefault(none, None)
    # library_function is only what the stack showed; fall back to a typed name for display, not as proof.
    if not best.get("library_function") and best.get("stated_function"):
        best["library_function"] = best["stated_function"]
    best["not_known"] = list(answer.get("gaps") or [])
    return best


def versions_from_answer(answer: dict[str, Any], *, bug_id: str | None = None, function: str | None = None,
                         finding: dict[str, Any] | None = None, chosen: str | None = None,
                         inputs: list[str] | None = None) -> dict[str, Any] | None:
    """Pull this bug's version block out of a spt.find-fix/1 answer and map it to the record's versions block.

    A find-fix run numbers its bugs itself (`bug-N`), so the bug is found by what crashed: the same crash key,
    or, if one of the two has no key, the same kind and the same functions in it. Two bugs can crash in one
    function on different ways to it, and each has its own fix, so the function alone never decides. If several
    bugs still fit, the one with the finding's input is taken. If that does not decide it either, or if only the
    function is the same, the verdict stays "unknown" and `candidates` lists them: another bug's fix would read
    as a false "already fixed". `chosen` is the bug that a person named. None if no bug crashes there.

    A crash key is a hint: it has the innermost functions only, and not the place that freed the memory. So
    `input_tried` says whether find-fix is seen to have tried an input of this finding, by its name. Without that,
    the fix does not count as sure. `inputs` has the names that a person gave beside those of the finding: a
    replay names its inputs in `raw_source`, but a fuzzing campaign has the log or a hash there."""
    data = answer.get("data") if isinstance(answer, dict) else None
    bugs = data.get("bugs") if isinstance(data, dict) else None
    if not isinstance(bugs, list) or not all(isinstance(one, dict) for one in bugs):
        raise ValueError("the file of --find-fix is no answer of `spt find-fix --json`: it has no list of bugs in `data`")
    if chosen is not None:
        bug = next((one for one in bugs if one.get("id") == chosen), None)
        if bug is None:
            raise ValueError(f"the find-fix answer has no bug {chosen}. It has: "
                             + (", ".join(str(one.get("id")) for one in bugs) or "none"))
        return {**_version_block(bug), "matched_by": "asked"}
    bug = next((one for one in bugs if bug_id is not None and one.get("id") == bug_id), None)
    if bug is not None:
        return {**_version_block(bug), "matched_by": "id"}
    finding = finding or {}
    stack = _primary_funcs(finding) or ([function] if function else [])
    raw = finding.get("raw") or {}
    key = raw.get("crash_key") or {}
    value, kind = key.get("value"), key.get("kind") or raw.get("kind")
    fits, how = [one for one in bugs if value and one.get("crash_key") == value], "crash_key"
    near = [one for one in bugs if stack and (one.get("functions") or []) and _same_function(stack[0], one["functions"][0])]
    if not fits:
        how = "call_stack"
        fits = [one for one in near if not (value and one.get("crash_key"))
                and (not kind or not one.get("kind") or one["kind"] == kind)
                and len(one["functions"]) == len(stack) and all(map(_same_function, stack, one["functions"]))]
    names = {os.path.basename(str(name)) for name in [finding.get("raw_source"), *(finding.get("raw_sources") or []), *(inputs or [])] if name}

    def tried(one: dict[str, Any]) -> bool:
        return any(isinstance(name, str) and os.path.basename(name) in names for name in one.get("inputs") or [])

    if len(fits) > 1:
        with_input = [one for one in fits if tried(one)]
        if len(with_input) == 1:
            fits, how = with_input, "input"
    if len(fits) == 1:
        return {**_version_block(fits[0]), "matched_by": how, "input_tried": tried(fits[0])}
    if not (fits or near):
        return None
    return {**_version_block({}), "candidates": [
        {"id": one.get("id"), "functions": one.get("functions") or [], **_version_block(one)} for one in fits or near]}


def _version_block(bug: dict[str, Any]) -> dict[str, Any]:
    """What a record keeps of a bug of find-fix. Of an empty one: nothing is known."""
    return {
        "verdict": bug.get("verdict", "unknown"),
        "newest": bug.get("newest", "unknown"),
        "commit": bug.get("commit"),
        "checks": bug.get("checks") or [],
        "affected": bug.get("affected", []),
        "releases": bug.get("releases", []),
        "not_known": bug.get("not_known", []),
        "source": None,   # find-fix's answer has no repository field; the record keeps this slot for later
    }


# --------------------------------------------------------------------------- proof

def input_facts(path: str) -> dict[str, Any]:
    """The name, size and SHA-256 of an input that crashes. Only the name, because a folder says nothing to a colleague."""
    digest, size = hashlib.sha256(), 0
    try:
        with open(path, "rb") as handle:
            while part := handle.read(1 << 20):
                digest.update(part)
                size += len(part)
    except OSError as exc:
        raise ValueError(f"cannot read the input {path}: {exc.strerror or exc}")
    return {"file": os.path.basename(path), "sha256": digest.hexdigest(), "bytes": size}


_ACCESS = re.compile(r"\b(READ|WRITE|[Rr]ead|[Ww]rite) of size (\d{1,12})\b")


def log_facts(path: str, finding: dict[str, Any]) -> dict[str, Any]:
    """What the log of the crash says beyond the finding: the whole stack, and how many bytes were read or written at once."""
    import crash_report

    try:
        raw_log = crash_report.read_log(Path(path))[0].replace(b"\x00", b"?")
        report, lines = crash_report.parse_log(raw_log), raw_log.decode("utf-8", "replace").split("\n")
    except OSError as exc:
        raise ValueError(f"cannot read the log {path}: {exc.strerror or exc}")
    raw = finding.get("raw") or {}
    event = next((one for one in report["events"] if (one["crash_key"] or {}).get("value") and one["crash_key"]["value"] == (raw.get("crash_key") or {}).get("value")), None)
    if event is None:
        return {"frames": report["frames"], "access_bytes": None}
    # The line with the size follows the headline, before the first frame.
    size = None
    for line in lines[event["line"] - 1: event["line"] + 4]:
        if line.lstrip().startswith("#"):
            break
        if found := _ACCESS.search(line):
            size = int(found[2])
            break
    return {"frames": report["frames"][event["frame_start"]: event["frame_start"] + event["frame_count"]], "access_bytes": size}


def _expected(finding: dict[str, Any], crash_key: dict[str, Any] | None) -> str | None:
    """What a colleague sees if the replay is right."""
    stack = _primary_funcs(finding)
    if not stack:
        return None
    text = f"a crash in {stack[0]}" + (f", called by {', '.join(stack[1:4])}" if stack[1:] else "")
    return text + (f". Its crash key is {crash_key['value']} ({crash_key['version']}, a checksum of the kind of crash and its first functions)" if crash_key else "")


def _missing_for_replay(proof: dict[str, Any]) -> list[str]:
    """What someone else would still need to see the crash."""
    replay = proof.get("replay") or {}
    return [name for name, there in (("the input", proof.get("inputs")), ("the replay command", replay.get("spt_command")),
                                     ("where to get the program", replay.get("program"))) if not there]


# --------------------------------------------------------------------------- your own fix

def own_fix_from_replay(replay: dict[str, Any], crash_key_value: str | None) -> dict[str, Any]:
    """What `qa-native replay --baseline` said about this bug on a changed build, from its replay-result.json or its answer.

    The bug is found by its crash key only. Raise ValueError if the file has no comparison with a baseline."""
    data = replay if isinstance(replay, dict) else {}
    data = data.get("data") if isinstance(data.get("data"), dict) else data
    data = data.get("replay") if isinstance(data.get("replay"), dict) else data
    check = data.get("fix_check")
    counts = ("input_count", "no_longer_crash", "still_crash", "crash_elsewhere", "unclear", "not_run")
    if not isinstance(check, dict) or not isinstance(check.get("bugs"), list) or not isinstance(check.get("change") or {}, dict):
        raise ValueError("the file of --fix-check has no `fix_check`. Give the replay-result.json of a replay of the changed program with --baseline")
    if not all(isinstance(one, dict) and isinstance(one.get("verdict"), str) and all(isinstance(one.get(name), int) for name in counts)
               for one in check["bugs"]):
        raise ValueError("the `fix_check` in the file of --fix-check is not in the form that `qa-native replay` writes")
    bug = next((one for one in check["bugs"] if crash_key_value and one.get("crash_key") == crash_key_value), None)
    lines = (bug or {}).get("changed_lines") or {}
    return {
        "verdict": bug["verdict"] if bug else "unknown",
        "why": "" if bug else "is not in the baseline of the replay of your change" if crash_key_value else "has no crash key, so it cannot be looked up in the replay of your change",
        **{name: bug[name] if bug else 0 for name in counts},
        "elsewhere": bug.get("elsewhere") or [] if bug else [],
        "changed_lines": {"answer": lines.get("answer"), "why": lines.get("why") or ""} if lines else None,
        "change": {name: check["change"].get(name) for name in ("file", "sha256")} if check.get("change") else None,
        "control": check.get("control"),
        "new_crash_count": len(check.get("new_crashes") or []),
    }


def _files(count: int) -> str:
    return f"{count:,} input" + ("" if count == 1 else "s")


def _own_fix_doubts(own: dict[str, Any]) -> list[str]:
    """Why the answer about your own fix is not sure."""
    verdict = own["verdict"]
    if verdict == "unknown":
        return [f"This bug {own['why']}, so it is not known whether the change helped"]
    if verdict == "not_run":
        return ["No input of this bug was replayed on the changed program, so it is not known whether the change helped"]
    doubts = []
    if own["unclear"]:
        doubts.append(f"{_files(own['unclear'])} gave no clear answer on the changed program")
    if own["not_run"]:
        doubts.append(f"{_files(own['not_run'])} of this bug {'was' if own['not_run'] == 1 else 'were'} not replayed on the changed program")
    if own["no_longer_crash"] and not own["control"]:
        doubts.append("No good file was run beside them. A program that refuses every file looks like a fix")
    ran = (own["changed_lines"] or {}).get("answer")
    if verdict in ("still", "elsewhere") and ran == "did_not_run":
        doubts.append("The changed lines did not run with these inputs, so the change is in another place than the crash")
    elif verdict in ("stopped", "elsewhere"):
        if ran == "did_not_run":
            doubts.append("The changed lines did not run with these inputs, so something else stopped the crash")
        elif ran == "ran_with_some":
            doubts.append("The changed lines ran only with some of the inputs that were tried")
        elif ran != "ran":
            why = (own["changed_lines"] or {}).get("why")
            doubts.append("It is not known whether the changed lines ran" + (f": {why}" if why else ""))
    return doubts


def _own_fix_lines(own: dict[str, Any]) -> list[str]:
    """The section on your own fix."""
    change = own.get("change")
    head = f"- The change: {_plain(change['file'])} (SHA-256 {change['sha256']})" if change else "- The change: not named"
    total, gone, still, moved = (own[name] for name in ("input_count", "no_longer_crash", "still_crash", "crash_elsewhere"))
    # It helped only if nothing speaks against that: a good file still works, and the changed lines ran.
    doubts = _own_fix_doubts(own)
    others = f". {_files(gone)} no longer crash{'es' if gone == 1 else ''}" if gone else ""
    names = ", ".join(f"{_plain(one['name'])} ({one['input_count']:,})" for one in own["elsewhere"][:3])
    said = {
        "stopped": f"{'The' if doubts else 'It helped: the'} program no longer crashes with {gone:,} of {_files(total)} of this bug",
        "partly": f"It is not enough: {still:,} of {_files(total)} still crash{'es' if still == 1 else ''} this way{others}",
        "still": f"It did not help: {still:,} of {_files(total)} still crash{'es' if still == 1 else ''} this way",
        "elsewhere": f"This crash is gone, but {moved:,} of {_files(total)} now crash{'es' if moved == 1 else ''} in another place: {names}{others}",
    }.get(own["verdict"], "Not known")
    lines = [head, f"- {said}."]
    if own["verdict"] in ("stopped", "elsewhere") and (own["changed_lines"] or {}).get("answer") == "ran":
        lines.append("- The changed lines ran with the inputs that were tried.")
    lines += [f"- {doubt}." for doubt in doubts]
    if own["new_crash_count"]:
        lines.append(f"- {_files(own['new_crash_count'])} without a crash before crash{'es' if own['new_crash_count'] == 1 else ''} on the changed program.")
    if own["verdict"] == "stopped":
        lines.append("- This is no proof that the bug is gone: other inputs can still reach it.")
    return lines


def _kind(finding: dict[str, Any], cwe: list[str]) -> str:
    # Prefer crash_report's normalized kind (its KINDS table), on the finding or in its raw event.
    raw_event = finding.get("raw") or {}
    normalized = (finding.get("kind") or raw_event.get("kind") or "").strip().lower()
    # uninitialized and misaligned have their own rule, so a broad CWE (e.g. CWE-908) does not fold them in.
    if normalized in OWN_RULE_KINDS:
        return normalized
    if HUGE_ALLOC_CWE in cwe:
        return "huge-allocation"
    if MEMORY_SAFETY_CWE.intersection(cwe):
        return "memory-safety"
    if normalized in HUGE_ALLOC_KINDS:
        return "huge-allocation"
    if normalized in MEMORY_SAFETY_KINDS:
        return "memory-safety"
    if normalized in HANG_KINDS:
        return "hang"
    if normalized:
        return normalized
    if str(finding.get("rule_id") or "").endswith(("-hang", "-timeout")):   # It has no report of a tool.
        return "hang"
    # Fall back to the raw crash_type text only for unambiguous wild read/write phrases (never bare "overflow").
    text = str(raw_event.get("crash_type") or "").lower()
    if any(word in text for word in ("segv", "sigsegv", "use-after", "double-free", "heap-buffer-overflow",
                                     "stack-buffer-overflow", "invalid read", "invalid write",
                                     "invalid-read", "invalid-write")):
        return "memory-safety"
    if "huge allocation" in text or "allocation size" in text:
        return "huge-allocation"
    if "timeout" in text or "hang" in text:
        return "hang"
    return "unknown"


def _requested_bytes(finding: dict[str, Any]) -> int | None:
    raw = finding.get("raw") or {}
    for key in ("requested_bytes", "size", "requested", "bytes"):
        if isinstance(raw.get(key), int):
            return raw[key]
    return None


def _tool(finding: dict[str, Any]) -> str:
    raw = finding.get("raw") or {}
    return raw.get("tool") or "sanitizer"


def _strip_signature(name: str) -> str:
    """Drop a C++ argument list and any template parameters (either can hold "::" or "<>"). An operator's
    own "()", "[]" or "<" are part of its name, so they are kept: only a trailing call-argument list goes."""
    # The arguments begin at the first "(" that is not the "()" of operator().
    name = name.replace("(anonymous namespace)::", "")
    search = 0
    while True:
        cut = name.find("(", search)
        if cut == -1:
            break
        if name[:cut].rstrip().endswith("operator"):  # this "(" belongs to operator(); skip past its ")"
            search = name.find(")", cut) + 1 or len(name)
            continue
        name = name[:cut]
        break
    return re.sub(r"<.*>", "", name).strip()


def _norm(name: str) -> str:
    """The function's whole name for matching, without its argument list or template parameters but WITH
    its namespace, so Big::read and Small::read do not compare equal."""
    return _strip_signature(name)


def _short(name: str) -> str:
    """The bare function name for display: the whole name without arguments or templates, then the part
    after the last namespace "::". So "shop::put_item(char*, std::string)" becomes "put_item"."""
    return _strip_signature(name).rsplit("::", 1)[-1]


def _same_function(a: str, b: str) -> bool:
    """Whether two function names name the same function, tolerant of a C++ signature/template on one side.
    Exact or whole-name-without-arguments (namespace kept, so gui::put_item != shop::put_item) always count.
    The bare name after "::" matches ONLY when at least one side carries no namespace at all (find-fix held
    an unqualified "put_item"); two different namespaces never collide on the bare name."""
    na, nb = _norm(a), _norm(b)
    if a == b or na == nb:
        return True
    if "::" in na and "::" in nb:
        return False
    return _short(a) == _short(b)


def _primary_funcs(finding: dict[str, Any]) -> list[str]:
    """The primary (first) significant stack of the crash key, innermost (the crash/request site) first.
    Flattening every stack would mix in the frames of a second stack (for a huge allocation, the one that
    allocated or freed)."""
    raw = finding.get("raw") or {}
    stacks = (raw.get("crash_key") or {}).get("stacks", [])
    funcs = list(stacks[0]) if stacks else []
    if not funcs:
        funcs = [loc.get("fully_qualified_name") or loc.get("name") for loc in finding.get("logical_locations", [])]
    return [f for f in funcs if f]


def _resolve(func: str, frames: list[str]) -> dict[str, Any] | None:
    """The file and line of `func` from the crash frames, matched by its whole name (namespace kept, so a
    same-named method of another class is not mistaken for it). None if not found."""
    target = _norm(func)
    for frame in frames:
        match = _FRAME_RE.match(frame.strip())
        if match and _norm(match["func"]) == target:
            return {"file": match["file"], "line_start": int(match["line"]), "function": func}
    return None


def _crash_site(finding: dict[str, Any], frames: list[str] | None) -> dict[str, Any] | None:
    """Where the crash fired (a huge allocation: where the request was made): the innermost program frame
    of the crash key, with its own file and line from the frames. None if it can't be found. Used if no stack
    has all functions of the key, see _crash_stack.

    The stack alone does not say which frame has the mistake, or chose a huge size. So this is not the place
    to fix: the callers are offered beside it, see _crash_stack and _size_choosers."""
    if not frames:
        return None
    funcs = _primary_funcs(finding)
    return _resolve(funcs[0], frames) if funcs else None


def _size_choosers(finding: dict[str, Any], frames: list[str] | None) -> list[dict[str, Any]]:
    """For a huge allocation, the callers above the request site (innermost first), each resolved to its
    file and line. One of these, or the request site itself, chose the size; the stack cannot say which."""
    if not frames:
        return []
    funcs = _primary_funcs(finding)
    resolved = [_resolve(func, frames) for func in funcs[1:]]
    return [site for site in resolved if site]


def _crash_stack(finding: dict[str, Any], frames: list[str] | None) -> list[dict[str, Any]]:
    """The program's own functions from the crash site up to main, innermost first, with file and line if known.
    The frames can hold many stacks. The right one has the functions of the crash key, in their order. Empty if
    there is none, because the callers of another stack would be wrong."""
    funcs = [_norm(func) for func in _primary_funcs(finding)]
    if not funcs or not frames:
        return []
    import crash_report

    stack: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    stacks, ended = [stack], False
    for text in frames:
        text = text.strip()
        if crash_report.FRAME_ZERO_RE.match(text) or (ended and not text.startswith("#")):     # Valgrind's frames have no numbers
            stack, seen, ended = [], set(), False
            stacks.append(stack)
        if ended or len(stack) >= crash_report.MAX_FRAMES:
            continue
        frame = crash_report.read_frame(text[:crash_report.MAX_LINE])
        if crash_report._is_start(frame):
            ended = True
        elif frame.name and not (crash_report._is_runtime(frame) or crash_report._is_c_library(frame)):
            place = re.fullmatch(r"(.+?):(\d+)(?::\d+)?", frame.place)
            one = (frame.name, place[1] if place else None, int(place[2]) if place else None)
            if one not in seen:               # a recursion has the same place many times
                seen.add(one)
                stack.append(dict(zip(("function", "file", "line_start"), one)))
            ended = frame.name in crash_report._ENTRY_NAMES
    for stack in stacks:
        for start, one in enumerate(stack):
            if _norm(one["function"]) == funcs[0] and list(dict.fromkeys(_norm(each["function"]) for each in stack[start:]))[:len(funcs)] == funcs:
                return stack[start:]
    return []


_SOURCE_FILES = {".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".h++", ".inc", ".inl", ".ipp", ".tcc", ".tpp", ".def", ".s", ".asm", ".y", ".yy", ".l", ".ll", ".m", ".mm",
                 ".rs", ".go", ".py", ".java", ".f", ".f90"}


def _read_source(root: str | None, location: dict[str, Any] | None, context: int, allowed: set[str] | None = None) -> str | None:
    """A few lines around the crash site, numbered, with the line itself marked. None if root or file is missing, or if it is not one of `allowed`."""
    if not root or not location or not location.get("file"):
        return None
    line = location.get("line", location.get("line_start"))
    if not line:
        return None
    rel = location["file"]
    candidates = [rel, rel[4:] if rel.startswith("src/") else None]
    path = next((Path(root) / c for c in candidates if c and (Path(root) / c).is_file()), None)
    # A program writes its own log, and the report goes to other people. So no name in it may bring in another file than source code of this tree.
    if path is None or path.suffix.lower() not in _SOURCE_FILES or not path.resolve().is_relative_to(Path(root).resolve()):
        return None
    if allowed is not None and str(path.resolve().relative_to(Path(root).resolve())) not in allowed:
        return None
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    lo, hi = max(1, line - context), min(len(lines), line + context)
    width = len(str(hi))
    return "\n".join(f"{'>' if n == line else ' '} {n:>{width}}  {lines[n - 1]}" for n in range(lo, hi + 1))


def _title(base: str, location: dict[str, Any] | None, function: str | None) -> str:
    """Name the place, so two reports can be told apart."""
    where = function and _short(function)
    if not where and location and location.get("file"):
        where = location["file"].rsplit("/", 1)[-1]
    return f"{base} in {where}" if where else base


# --------------------------------------------------------------------------- score

def score(record: dict[str, Any]) -> dict[str, Any]:
    """Fill scores and the haste verdict from what the record holds. Every value says its basis."""
    record["scores"] = {"bad": _bad(record), "easy": _easy(record)}
    record["so_what"] = _haste(record)
    record["not_known"] = _gaps(record)
    return record


# A low "how bad" stated as CERTAIN (computed) needs positive proof from this short list; anything else is
# rated high, or as a guess with a gap, never low-and-certain. The zero page: a fault below this is a
# null-pointer dereference (a field of a null struct), not an address a program could be steered to.
# AddressSanitizer's shadow region on x86-64; a fault inside it is the sanitizer's own shadow lookup for a
# wild pointer, so the read/write it prints is not reliable. A single stack frame that moves the stack
# pointer more than this has jumped far enough to clear the guard page, not run away by recursion.
_NEAR_NULL = 0x10000
_SHADOW_LOW = 0x7FFF8000
_SHADOW_HIGH = 0x10007FFF8000
_STACK_JUMP = 0x100000  # 1 MiB

# A caught corruption is a stopped overflow, so it is treated as one, not as a clean abort.
_CORRUPTION_ABORTS = {
    "fortify": "a buffer overflow the compiler's FORTIFY_SOURCE check caught and halted",
    "stack-protector": "a stack-buffer overflow the stack protector caught and halted",
    "heap-corruption": "heap corruption the allocator's own check caught and halted",
}


def _bad_stack(what: dict[str, Any]) -> dict[str, Any]:
    """A stack overflow is proven low (1) only on positive proof of runaway recursion: the same function
    repeats in the crash stack. That proof is read from the frames, so it holds whatever the build does
    with the frame pointer. A single huge frame (an input-sized local array) does not repeat and can leap
    the guard page into other memory \u2014 a possible wild write, scored high as a guess. When neither is
    proven, the overflow is not assumed harmless: it is a guess, never a certain low."""
    bp, sp = what.get("bp"), what.get("sp")
    if what.get("stack_recursion") is True:
        return _scale(1, "the stack looks exhausted by runaway recursion (a deep repeating stack); the guard page "
                      "would stop it, a reliable crash \u2014 but confirm the frames do not grow (one large "
                      "input-sized frame can clear the guard page); the base and stack pointers should be close",
                      "guess")
    if bp is not None and sp is not None and bp - sp > _STACK_JUMP:
        return _scale(3, f"a single stack frame moves the stack pointer far (about {_mib(bp - sp)} in one frame) "
                      "\u2014 far enough to jump over the guard page into other memory, a possible wild write; "
                      "not plain recursion", "guess")
    return _scale(2, "a stack overflow SPT could not prove is plain recursion; a frame large enough to jump the "
                  "guard page into other memory cannot be ruled out", "guess")


def _bad_memory_safety(what: dict[str, Any]) -> dict[str, Any]:
    """How bad a memory-safety fault is, with a low score given only on positive proof. Proven: an ASan
    buffer overflow (the sanitizer named the overflow and the direction) \u2014 write 3, read 2; a null call
    (pc is zero) and a null dereference at a small fixed offset \u2014 reliable crashes, 1 (a null write 2).
    Everything the sanitizer did not pin down is NOT low-and-certain: a use-after-free or a bad free, a
    wild write, a jump (pc == the address), a shadow-region fault, an unknown or high address, or an
    exactly-zero address (a true null and a crafted non-canonical address look the same without si_code)
    are scored high or mid as a guess with a gap."""
    access = (what.get("access") or "").lower()
    addr, pc, dk = what.get("fault_address"), what.get("pc"), what.get("detail_kind")
    # Proven serious: the sanitizer named the fault.
    if dk == "use-after-free":
        return _scale(3, "a use-after-free; freed memory can be reallocated under attacker control, so even a "
                      "read can be turned into worse", "guess")
    if dk == "bad-free":
        return _scale(3, "a bad or double free corrupts the allocator's own data, which can be turned into worse", "guess")
    if access == "read" and what.get("also_writes"):
        return _scale(3, "the first error is a wild read, and a write of the same error, or to the same memory after it, "
                      "was seen too. What a program does after its first error can differ without the sanitizer", "guess")
    if dk == "use-after-poison":
        if access == "read":
            return _scale(2, "a read of memory that the program had marked as not to be used, most often past the end of the "
                          "input; if it is freed memory of the program's own pool instead, it is as bad as a use-after-free (3)", "guess")
        return _scale(3, "a write to memory that the program had marked as not to be used can corrupt memory" if access == "write" else
                      "memory that the program had marked as not to be used; the tool gave no direction, so the worst is assumed", "guess")
    if dk in ("out-of-bounds", "invalid-access"):
        if access == "write":
            seen = "to memory that is not the program's" if dk == "invalid-access" else "past a buffer (the tool flagged it out of bounds)"
            return _scale(3, f"a write {seen} can corrupt memory and "
                          "may be turned into worse", "computed")
        if access == "read":
            return _scale(2, "a read past a buffer (the tool flagged it out of bounds); this is only the first "
                          "error \u2014 a read can precede a write on the same input, so confirm with a replay that "
                          "kept going and saw no write, else treat it as a possible write (3)", "guess")
        return _scale(3, "a buffer overflow the tool gave no direction for; the worst is assumed", "guess")
    # A fault whose address equals the program counter is a jump that landed where the program is now
    # executing. Only a jump to exactly zero is a reliable null function-pointer call (a crash, not
    # corruption); a jump to any other address, however small, is a control transfer the input may steer.
    if pc is not None and addr is not None and pc == addr:
        if addr == 0:
            return _scale(1, "execution reached address zero (both the faulting address and the program counter "
                          "are zero): most likely a call through a null function pointer, a reliable crash \u2014 but "
                          "a code pointer overwritten with zero bytes looks the same; a replay or the signal code "
                          "would tell them apart", "guess")
        return _scale(3, "the program is executing at the faulting address (the program counter equals it): a jump "
                      "to an address the input may steer, a likely control-flow hijack", "guess")
    # A small non-zero faulting address is NOT proof of a harmless crash: it can be a field of a null struct
    # OR a null pointer plus an attacker-chosen index that happens to be small on this input. The log cannot
    # tell them apart, so it is a guess with a gap, never a certain low.
    if addr is not None and 0 < addr < _NEAR_NULL:
        if access == "write":
            return _scale(2, "a write at a small address off zero: a null-pointer write at a fixed offset, or a null "
                          "pointer plus an index the input chose \u2014 the log cannot tell them apart, so a worse "
                          "address on another input is not ruled out", "guess")
        return _scale(1, "a read at a small address off zero: most likely a field of a null struct (a reliable "
                      "crash), but an input-chosen index off null cannot be ruled out from the log", "guess")
    # Not pinned down: never low-and-certain.
    if access == "write":
        return _scale(3, "a wild write the sanitizer did not pin to a buffer; it can corrupt memory and may be "
                      "turned into worse", "guess")
    if addr is None:
        return _scale(3, "a wild access the sanitizer could not give an address for (for example a high or "
                      "non-canonical address); read or write is not reliable, so the worst is assumed", "guess")
    if _SHADOW_LOW <= addr < _SHADOW_HIGH:
        return _scale(3, "the fault is in the sanitizer's shadow region, so the read/write label is not reliable; "
                      "the worst is assumed", "guess")
    if addr == 0:
        return _scale(2, "the faulting address is exactly zero: a null-pointer dereference, or a crafted address "
                      "the sanitizer reported as the zero page \u2014 only the signal code (si_code), which was not "
                      "recorded, tells them apart", "guess")
    return _scale(2, "a wild read the sanitizer did not pin to a buffer; it can crash or leak memory, but its "
                  "direction and extent are not certain", "guess")


def _bad(record: dict[str, Any]) -> dict[str, Any]:
    what = record["what"]
    kind = what["kind"]
    # No low rating is certain from a crash log alone. A divide-by-zero and the program's own assertion look
    # like reliable stops, but earlier memory damage INSIDE an object (an overrun that zeroed a divisor, or
    # tripped a guard the assert then caught) can lead to either, and no log can show that. So the score
    # stays 1 but the basis is a guess with that reason. What stays computed rests on a measurement, not on
    # reading a crash: a measured huge allocation, and a write past a buffer (a 3).
    if kind == "arithmetic":
        return _scale(1, "a divide-by-zero / floating-point exception: the crash itself is a reliable stop, not "
                      "memory corruption \u2014 but whether earlier damage inside an object set the divisor to zero "
                      "cannot be seen in a log", "guess")
    if kind == "assertion-failure":
        return _scale(1, "an assertion the sanitizer named; a deliberate stop, but whether earlier damage inside "
                      "an object tripped it cannot be seen in a log", "guess")
    if kind == "abort":
        cause = what.get("abort_cause")
        if cause == "assert":
            return _scale(1, "the program's own assertion failed (__assert_fail in the stack): a deliberate stop "
                          "\u2014 but whether earlier damage inside an object tripped it cannot be seen in a log", "guess")
        if cause in _CORRUPTION_ABORTS:
            return _scale(3, f"{_CORRUPTION_ABORTS[cause]}: a stopped memory corruption, treated as one", "guess")
        return _scale(2, "the program aborted; the log does not show whether it was the program's own check or a "
                      "stopped corruption, so this is not assumed harmless", "guess")
    if kind == "stack-exhaustion":
        return _bad_stack(what)
    if kind == "memory-safety":
        return _bad_memory_safety(what)
    if kind == "huge-allocation":
        mem = what.get("memory") or {}
        committed = mem.get("committed_bytes")
        if committed is not None:
            if committed > COMMIT_MEDIUM:
                return _scale(2, f"{_mib(committed)} really committed per file, a real memory bite", "computed")
            return _scale(1, "the memory is only reserved, never touched; the program returns a clean error", "computed")
        return _scale(1, "an allocation request; whether it is really committed was not measured (reserve-only is low)", "guess")
    if kind == "hang":
        return _scale(2, "it takes too long; the real cost depends on timeouts and restarts", "guess")
    # Kinds a sanitizer names but that are not a wild read/write: give each its own reason instead of the
    # generic fallback. None is ever low-and-certain (no low rating is computed from a crash log); each is a
    # guess with a reason that says when it turns into a memory bug.
    if kind == "data-race":
        return _scale(2, "a data race the tool found: two threads touch the same memory without "
                      "synchronisation. It can corrupt shared state or tear a value, or be benign on this run \u2014 "
                      "the effect depends on the object, so it is not assumed harmless", "guess")
    if kind == "lock-order":
        return _scale(1, "a lock-order inversion (two locks taken in opposite orders on different threads): a "
                      "possible deadlock. The cost is a hang, not memory corruption", "guess")
    if kind == "memory-leak":
        return _scale(1, "a memory leak: memory is not freed. No direct corruption; the risk is growth over a "
                      "long run, worse where an attacker can drive the leak", "guess")
    if kind == "integer-overflow":
        return _scale(2, "an integer overflow (undefined behaviour): often just a wrong value, but worse where the "
                      "result feeds an allocation size or an array index, where it becomes a memory bug", "guess")
    if kind == "pointer-overflow":
        return _scale(2, "pointer arithmetic went out of bounds: the pointer is now invalid, a likely precursor to "
                      "an out-of-bounds read or write", "guess")
    if kind == "bad-shift":
        return _scale(1, "a shift past the width of the type (undefined behaviour): usually a wrong value, worse "
                      "only where it feeds a size or an index", "guess")
    if kind == "float-cast":
        return _scale(1, "a float-to-integer cast outside the integer's range (undefined behaviour): usually a "
                      "wrong number, rarely a safety bug on its own", "guess")
    if kind == "function-type":
        return _scale(3, "a call through a function pointer of the wrong type (a control-flow integrity "
                      "violation): the pointer is not the function it should be \u2014 a type confusion or a hijacked "
                      "call", "guess")
    if kind == "index":
        return _scale(2, "an array index out of bounds (the tool flagged the index itself): a read or write past "
                      "the array is likely, worse where it is a write", "guess")
    if kind == "illegal-instruction":
        return _scale(2, "an illegal instruction or trap: often a compiler-inserted check firing on purpose, but a "
                      "corrupted code pointer landing on non-code cannot be ruled out from the log", "guess")
    if kind == "uninitialized":
        return _scale(2, "an uninitialized read (a value used before it was set): it can leak stale or secret "
                      "memory, or make behaviour depend on garbage; worse where the value steers a pointer, a size "
                      "or an index", "guess")
    if kind == "misaligned":
        return _scale(1, "a misaligned access (undefined behaviour): usually harmless on x86-64, but a sign the "
                      "pointer may be wrong; a safety bug only if the pointer itself is bad", "guess")
    # Point 2: a useful "unknown". Name the kind, pass on what the tool said, say the worst is not ruled out,
    # and leave the rating open for a person (the report marks a person-set value). The upstream severity
    # label (a fuzzer calling every crash "high") is deliberately not used; a RATING_NOT_CLASSIFIED gap and
    # the BAD_IS_A_GUESS gap carry the uncertainty.
    said = (what.get("message") or "").strip()
    heard = f' The tool said: "{said[:160]}".' if said else ""
    return _scale(2, f"a crash of a kind SPT does not classify ({kind or 'unknown'}).{heard} It could be a memory "
                  "bug or a benign stop \u2014 memory corruption is not ruled out. Read the raw log and the stack; "
                  "if you can tell what it is, set the rating yourself", "guess")


# "Not in the build" only covers what the program links at load time. A program that loads code at
# run time (a plugin, dlopen) could still pull the reader in, and a static or sanitizer check can't
# see that, so the reachability check flags it. When it does, "not in the build" is a judgement, not
# a proof, and must not read as a flat "does not apply".
_RUNTIME_LOAD_NOT_COVERED = "RUNTIME_LOAD_NOT_COVERED"
# The product crashed but it was not confirmed to be this bug. Never read as proof, never reassuring.
_UNCONFIRMED_VERDICTS = frozenset({"different_crash", "crash_unconfirmed"})


def _runtime_load_caveat(reach: dict[str, Any]) -> bool:
    return any(gap.get("code") == _RUNTIME_LOAD_NOT_COVERED for gap in reach.get("not_known", []))


def _easy(record: dict[str, Any]) -> dict[str, Any]:
    reach = record["reachability"]
    verdict = reach["verdict"]
    if verdict == "not_in_build":
        if _runtime_load_caveat(reach):
            return _scale(0, "the code is not linked into this build (run-time loading not covered)", "guess")
        return _scale(0, "the vulnerable code is not compiled into the build", "computed")
    if verdict == "no_path_found":
        return _scale(0, "no path from untrusted input was found (not proof of safety)", "computed")
    if verdict == "reached":
        proven = any(path.get("proven") for path in record["reachability"].get("paths", []))
        why = "fires when the program opens a stranger's file" + (" (replay reached it)" if proven else " (static path)")
        return _scale(2, why + "; remote vs local exposure needs your environment", "guess")
    if verdict in _UNCONFIRMED_VERDICTS:
        # The product crashed but it was not confirmed to be this bug (a different crash, or one that could
        # not be compared). That is no proof this bug is reachable, and it must not reassure.
        return _scale(1, "the product crashed, but it was not confirmed to be this bug, so whether this bug is "
                      "reachable is not known", "guess")
    return _scale(1, "nobody checked whether input from outside gets there", "guess")


def _advice(haste: str, versions: dict[str, Any], sure: bool) -> str:
    """What to do. If a version is out in which the crash stops, that comes before a patch of one's own."""
    releases = _fixed_releases(versions)[:4]
    if haste not in ("emergency", "soon") or not releases or not sure or versions.get("newest") in ("same", "unclear", "other"):
        return HASTE_WORDS[haste]
    when = "Report it and update now" if haste == "emergency" else "Update this cycle"
    return f"{when}: the crash stops at {', '.join(map(_plain, releases))}" + ("." if versions.get("verdict") == "fixed" else ", though the fix is not confirmed.")


def _haste(record: dict[str, Any]) -> dict[str, Any]:
    what, versions, reach = record["what"], record["versions"], record["reachability"]
    title = what.get("title", "This")
    # Fixed only counts as "no haste" when the newest version is clear of it too.
    # So does the fix of a bug with the same crash key, if nobody tried an input of this crash.
    sure = versions.get("input_tried") is not False
    if versions.get("verdict") == "fixed" and versions.get("newest") == "gone" and sure:
        rels = ", ".join(_fixed_releases(versions)[:4]) or "a later version"
        return {"haste": "none", "line": f"{title}: already fixed ({rels}). No action for an up-to-date build.", "basis": "computed"}
    if versions.get("verdict") == "gone" and sure:
        return {"haste": "none", "line": f"{title}: no longer reproduces in the versions tested (no fixing commit found). Not proven safe \u2014 worth confirming, no rush.", "basis": "guess"}
    if reach["verdict"] == "not_in_build":
        if _runtime_load_caveat(reach):
            return {"haste": "none", "basis": "guess",
                    "line": f"{title}: the code is not linked into this build. A program that loads code at run time "
                            "(a plugin) could still pull it in, and a sanitizer build can hide that \u2014 worth confirming, no rush."}
        return {"haste": "none", "line": f"{title}: the code is not in this build. Does not apply.", "basis": "computed"}
    if reach["verdict"] == "no_path_found":
        return {"haste": "none", "line": f"{title}: no path found from untrusted input. Not proven safe \u2014 worth a look, no rush.", "basis": "guess"}
    # Reachability not checked: how easy it is to abuse is unknown. A verdict must never reassure on
    # missing information, so a bug that can corrupt or crash badly (how bad >= 2) errs toward "soon",
    # and the line says plainly that how easy it is has not been worked out rather than showing a score.
    if reach.get("verdict") in ("unknown", None) or reach.get("verdict") in _UNCONFIRMED_VERDICTS:
        bad = record["scores"]["bad"]["score"]
        haste = "soon" if bad >= 2 else "normal"
        if reach.get("verdict") in _UNCONFIRMED_VERDICTS:
            known = "how easy not known (the product crashed, but not confirmed to be this bug)"
        else:
            known = "how easy not yet known (nobody checked whether input from outside gets there)"
        line = (f"{_consequence(record)} How bad {bad}/3, {known} \u2014 "
                f"{haste.capitalize()}. {_advice(haste, versions, sure)}")
        return {"haste": haste, "line": line, "basis": "guess"}
    bad, easy = record["scores"]["bad"]["score"], record["scores"]["easy"]["score"]
    if bad >= 3 and easy >= 2:
        haste = "emergency"
    elif bad == 2 and easy >= 2:
        haste = "soon"
    else:
        haste = "normal"
    basis = "computed" if record["scores"]["bad"]["basis"] == "computed" and record["scores"]["easy"]["basis"] == "computed" else "guess"
    # The plain consequence first, then the scores and the verdict.
    line = f"{_consequence(record)} How bad {bad}/3, how easy {easy}/3 \u2014 {haste.capitalize()}. {_advice(haste, versions, sure)}"
    return {"haste": haste, "line": line, "basis": basis}


def _input_bytes(record: dict[str, Any]) -> int | None:
    for item in (record.get("proof") or {}).get("inputs") or []:
        if isinstance(item.get("bytes"), int):
            return item["bytes"]
    return None


def _confidence(record: dict[str, Any], reach: dict[str, Any]) -> str:
    """How sure the 'how bad' rating is, in plain words, for the page. The level itself is never measured."""
    if record["scores"]["bad"]["basis"] == "computed":
        what = record["what"]
        measured = ("The memory that the program really took" if what["kind"] == "huge-allocation" else
                    "A write to memory that is not the program's" if what.get("detail_kind") == "invalid-access" else "The write past a buffer")
        line = f"{measured} was measured. What can come of it, and so how bad it is, comes from a fixed rule of SPT and was not measured."
    else:
        line = ("The severity is a cautious estimate, not certain \u2014 where SPT could not be sure from the log it "
                "assumes the worse case.")
    if reach.get("verdict") in ("unknown", None):
        line += " How easy it is to abuse has not been checked yet."
    elif reach.get("verdict") in _UNCONFIRMED_VERDICTS:
        line += " The product crashed, but it was not confirmed to be this bug, so how easy it is to abuse is not known."
    return line


def _consequence(record: dict[str, Any]) -> str:
    """One plain sentence on what the bug does to the program, no scores."""
    what = record["what"]
    kind = what["kind"]
    mem = what.get("memory") or {}
    insize = _input_bytes(record)
    frm = f"A file of {_mib(insize)}" if insize else "A crafted input"
    if kind == "huge-allocation":
        committed = mem.get("committed_bytes")
        if committed is not None and committed > COMMIT_MEDIUM:
            return (f"{frm} makes the program really take {_mib(committed)} of memory, so it can be killed or "
                    "starve others where memory is limited.")
        if committed is not None:
            return (f"{frm} makes the program ask for a large buffer, but it is only reserved, not touched, so the "
                    "program returns a clean error.")
        return f"{frm} makes the program request a very large buffer; whether it really takes that memory was not measured."
    if kind in ("arithmetic", "assertion-failure"):
        return f"{frm} makes the program crash on a bad value (most likely a denial of service), though earlier damage inside an object could have led to it."
    if kind == "abort":
        cause = what.get("abort_cause")
        if cause == "assert":
            return f"{frm} trips the program's own assertion and it stops (most likely a denial of service), though earlier damage inside an object could have tripped it."
        if cause in _CORRUPTION_ABORTS:
            return f"{frm} overflows a buffer; a run-time check catches it and halts the program. The overflow is real, only stopped here."
        return f"{frm} makes the program abort; the log does not show whether it was its own check or a stopped corruption."
    if kind == "stack-exhaustion":
        bp, sp = what.get("bp"), what.get("sp")
        if what.get("stack_recursion") is True:
            return f"{frm} makes the program recurse until the stack is exhausted and it crashes (most likely a denial of service); confirm the frames do not grow, since one large frame could reach past the guard page."
        if bp is not None and sp is not None and bp - sp > _STACK_JUMP:
            return f"{frm} makes the program grab a huge amount of stack in one call, which can jump over the guard page into other memory \u2014 a possible wild write."
        return f"{frm} exhausts the stack, but the log does not show whether it was plain recursion or one frame large enough to jump the guard page into other memory."
    if kind == "memory-safety":
        access = (what.get("access") or "").lower()
        addr, pc, dk = what.get("fault_address"), what.get("pc"), what.get("detail_kind")
        if dk == "use-after-free":
            return f"{frm} makes the program use memory after it was freed, which can be turned into worse once that memory is reallocated."
        if dk == "bad-free":
            return f"{frm} makes the program free a bad or already-freed pointer, which corrupts the allocator and can be turned into worse."
        if access == "read" and what.get("also_writes"):
            return f"{frm} makes the program read memory that is not its own and then write there too, which can corrupt memory and may be turned into worse."
        if dk == "use-after-poison":
            doing = access if access in ("read", "write") else "use"
            return (f"{frm} makes the program {doing} memory that was marked as not to be used: most often memory past the end of the input, "
                    "in the fuzz harness or in the code it calls, or else freed memory of the program's own pool.")
        if dk == "out-of-bounds":
            if access == "write":
                return f"{frm} makes the program write outside a buffer, which can corrupt memory and may be turned into worse."
            if access == "read":
                return f"{frm} makes the program read outside a buffer, which can crash it or leak memory; a read can also be the first step before a write, so a write is not ruled out."
            return f"{frm} makes the program read or write outside a buffer, which can crash it or corrupt memory."
        if pc is not None and addr is not None and pc == addr:
            if addr == 0:
                return f"{frm} makes the program reach address zero and crash: most likely a call through a null function pointer, but a code pointer overwritten with zero bytes would look the same."
            return f"{frm} makes the program jump to the faulting address and execute there, an address the input may steer, which may let an attacker control execution."
        if addr is not None and 0 < addr < _NEAR_NULL:
            if access == "write":
                return f"{frm} makes the program write at a small address off zero: a null-pointer write at a fixed offset, or a null pointer plus an index the input chose \u2014 the log cannot tell them apart, so a worse address on another input is not ruled out."
            return f"{frm} makes the program read at a small address off zero: most likely a field of a null struct and a reliable crash, but an input-chosen index off null cannot be ruled out from the log."
        if access == "write":
            return f"{frm} makes the program write to a wild address the sanitizer did not pin to a buffer, which can corrupt memory and may be turned into worse."
        if addr is None:
            return f"{frm} makes the program fault on a wild pointer the sanitizer could not give an address for; read or write is not certain, so the worst is assumed."
        if _SHADOW_LOW <= addr < _SHADOW_HIGH:
            return f"{frm} makes the program fault on a wild pointer; the sanitizer cannot say reliably whether it was a read or a write, so the worst is assumed."
        if addr == 0:
            return f"{frm} makes the program fault at address zero: a null-pointer dereference, or a crafted address the sanitizer reported as the zero page \u2014 the two cannot be told apart from this log alone."
        return f"{frm} makes the program read from a wild address the sanitizer did not pin to a buffer; it can crash it or leak memory."
    if kind == "hang":
        allowed = (what.get("input_time") or {}).get("allowed_seconds")
        return f"{frm} made the program take {f'longer than {seconds_text(allowed)}' if allowed else 'too long'}."
    return f"{frm} makes the program fail ({kind})."


def _gaps(record: dict[str, Any]) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []
    if record["what"]["kind"] not in CLASSIFIED_KINDS:
        gaps.append({"code": "RATING_NOT_CLASSIFIED",
                     "message": f"SPT does not classify this kind ({record['what']['kind']}); the rating is a "
                                "guess, left open for a person to set after reading the raw log"})
    mem = (record["what"].get("memory") or {})
    if mem.get("requested_bytes") is not None and mem.get("committed_bytes") is None:
        gaps.append({"code": "MEMORY_NOT_MEASURED", "message": "reserved vs really-used memory was not measured; the request alone can read as worse than it is"})
    reach = record["reachability"]
    if reach["verdict"] == "unknown":
        gaps.append({"code": "REACHABILITY_UNKNOWN", "message": "whether untrusted input can reach this was not checked"})
    if reach["verdict"] == "no_path_found":
        gaps.append({"code": "NO_PATH_FOUND", "message": "no path found from a real program that uses this code; this is not a proof of safety"})
    if reach["verdict"] in _UNCONFIRMED_VERDICTS:
        gaps.append({"code": "REACHABILITY_UNCONFIRMED",
                     "message": "the product crashed on replay but it was not confirmed to be this bug; whether this "
                                "bug is reachable is not known, and the other crash is worth its own look"})
    # Carry the reachability check's own caveats (e.g. RUNTIME_LOAD_NOT_COVERED, DIFFERENT_CRASH) onto the envelope.
    seen = {gap["code"] for gap in gaps}
    for gap in reach.get("not_known", []):
        if gap.get("code") and gap["code"] not in seen:
            gaps.append({"code": gap["code"], "message": gap.get("message", "")})
            seen.add(gap["code"])
    versions = record["versions"]
    if versions.get("verdict") in ("unknown", None):
        gaps.append({"code": "VERSIONS_UNKNOWN", "message": "affected and fixed versions were not worked out"})
    if versions.get("verdict") == "fixed" and versions.get("newest") == "same":
        gaps.append({"code": "FIXED_BUT_STILL_IN_NEWEST", "message": "fixed on an old line, but the newest version still crashes the same way"})
    if versions.get("verdict") == "fixed" and versions.get("newest") in ("unknown", "unclear", "other", None):
        gaps.append({"code": "FIXED_NEWEST_UNCHECKED", "message": "fixed on an old line, but whether the newest version is clear was not determined"})
    if versions.get("verdict") == "gone":
        gaps.append({"code": "GONE_WITHOUT_COMMIT", "message": "no longer reproduces in the versions tested, but no fixing commit was found; the real fix is unknown"})
    if candidates := versions.get("candidates"):
        gaps.append({"code": "FIX_MATCH_AMBIGUOUS",
                     "message": f"which bug of the find-fix run this is was not decided, so its fix is not named; it can be {', '.join(str(one['id']) for one in candidates)}"})
    if versions.get("input_tried") is False:
        gaps.append({"code": "FIX_NOT_TRIED_WITH_INPUT",
                     "message": "it was not seen that find-fix tried an input of this crash; the versions are those of a crash with the same crash key or functions, which can be another bug"})
    for item in versions.get("not_known", []):
        rel = item.get("release", "a release") if isinstance(item, dict) else str(item)
        gaps.append({"code": "VERSION_NOT_KNOWN", "message": f"version not checked: {rel} (a missing release is not 'not affected')"})
    if missing := _missing_for_replay(record["proof"]):
        gaps.append({"code": "REPLAY_INCOMPLETE", "message": f"nobody can replay the crash from this record alone; it lacks {', '.join(missing)}"})
    if doubts := _own_fix_doubts(record["own_fix"]) if record.get("own_fix") else []:
        gaps.append({"code": "OWN_FIX_NOT_SURE", "message": ". ".join(doubts)})
    if not record["known_as"]["cve"]:
        gaps.append({"code": "NO_CVE_MATCH", "message": "no CVE matched; first-party code has none, so the store is the registry"})
    easy_unknown = reach.get("verdict") in ("unknown", None)
    for name in ("bad", "easy"):
        scale = record["scores"][name]
        if scale["basis"] == "guess":
            label = {"bad": "how bad", "easy": "how easy"}[name]
            # When reachability is unchecked, "how easy" is not known, not a confident score.
            shown = "not yet known" if (name == "easy" and easy_unknown) else f"{scale['score']}/3"
            gaps.append({"code": f"{name.upper()}_IS_A_GUESS",
                         "message": f"{label} {shown} is a guess: {scale['why']}"})
    return gaps


# --------------------------------------------------------------------------- render

def render(record: dict[str, Any]) -> str:
    """The report, in short plain-text-friendly sections. So what first, triage right after."""
    what, scores, reach, versions = record["what"], record["scores"], record["reachability"], record["versions"]
    triage = record["triage"]
    out: list[str] = []
    out.append(f"# {what['title']}")
    out.append("")
    out.append("## So what")
    out.append(record["so_what"]["line"])
    out.append("")
    if record.get("project"):
        out.append("## Project rule")
        out.extend(_project_lines(record["project"], record["so_what"]))
        out.append("")
    out.append("## Triage")
    where = triage["what"]["where"]
    # The fuzzer doesn't know whether an input never ends or is only slow.
    kind_text = {"hang": "hang or slowness"}.get(triage["what"]["kind"], triage["what"]["kind"])
    out.extend(_program_lines(record))
    article = "an" if kind_text[:1].lower() in "aeiou" else "a"
    out.append(f"- What it is: {article} {kind_text} bug in {where} code"
               + (f" ({triage['what']['component']})" if triage["what"].get("component") else ""))
    out.append(f"- How it was found: {triage['found_by']}")
    out.append("")
    out.append("## How bad and how easy")
    out.append(f"- How bad: {scores['bad']['score']}/3 \u2014 {scores['bad']['why']}" + _mark(scores["bad"]))
    # When reachability has not been checked, show "not yet known" rather than a confident score.
    easy_shown = "not yet known" if reach.get("verdict") in ("unknown", None) else f"{scores['easy']['score']}/3"
    out.append(f"- How easy: {easy_shown} \u2014 {scores['easy']['why']}" + _mark(scores["easy"]))
    out.append(f"- How sure: {_confidence(record, reach)}")
    out.append("")
    out.append("## What")
    out.extend(_what_lines(what))
    out.append("")
    out.append("## Where")
    out.extend(_where_lines(what, reach, next((one.get("tool", "") for one in record["proof"].get("logs") or []), "")))
    out.append("")
    out.append("## Versions")
    out.append(_versions_line(versions))
    if (versions.get("fix_match_fits") or 0) > 1:      # a record of an SPT that looked at the crashing function only
        out.append(f"This may be another bug: {versions['fix_match_fits']} bugs of the find-fix run crash in this function. Build the record again.")
    if versions.get("input_tried") is False:
        out.append("This may be another bug: it has the same crash key or functions, but SPT does not see that find-fix tried an input of this crash. "
                   "Build the record again with --input and the input of this crash. If find-fix did not try that one, run it again with it. "
                   "Or name the bug with --find-fix-bug if you know that it is the same.")
    out.append("")
    if record.get("own_fix"):
        out.append("## A fix that was tried")
        out.append("The author of this report tried a change of their own. It is in no release. An input is a file with which the program crashed in this way.")
        out.extend(_own_fix_lines(record["own_fix"]))
        out.append("")
    out.append("## Known as")
    out.append(_known_as(record["known_as"]))
    out.append("")
    out.append("## Not known")
    shown = _not_known_for_reader(record)
    out.extend(f"- {message}" for message in shown) if shown else out.append("- Nothing beyond the sections above.")
    out.append("")
    out.append("## Proof")
    out.extend(_proof_lines(record["proof"], what))
    return "\n".join(out).rstrip() + "\n"


def _mark(scale: dict[str, Any]) -> str:
    return {"guess": " [guess]", "asked": " [you set this]"}.get(scale["basis"], "")


_REASON_PHRASE = {
    "intentional": "Intentional",
    "environment": "Environment (the test rig cannot reach this)",
    "test-stand-in": "Caused by the test's stand-in (the rig feeds wrong data) \u2014 not a false alarm",
}


def _project_lines(project: dict[str, Any], so_what: dict[str, Any]) -> list[str]:
    """The Project rule section: the project's name and reason for this pattern, who set it and when, its
    own rating alongside SPT's, and whether it is accepted and quiet. SPT's own verdict always stays above."""
    lines: list[str] = []
    names = project.get("names") or [project["name"]]
    others = [n for n in names if n != project["name"]]
    head = f'- Named "{project["name"]}"' + (f' (also: {", ".join(others)})' if others else "") + " by a project rule"
    if project.get("ticket"):
        head += f" ({project['ticket']})"
    lines.append(head)
    lines.append(f"- {_REASON_PHRASE.get(project['reason_kind'], project['reason_kind'])}: {project['reason']}")
    when = f"- By {project['who']}, since {project['since']}"
    if project.get("until"):
        when += f", until {project['until']}"
    lines.append(when)
    if project.get("rating"):
        lines.append(f"- Project rating: {project['rating']}  (SPT's own: {so_what['haste']})")
    if project.get("accepted"):
        wide = " This is a wide rule (a whole kind, no function/file/program)." if project.get("wide") else ""
        lines.append(f"- Accepted and quiet: kept and replayable, not counted as new.{wide}")
        if project.get("not_production"):
            lines.append("  The function is not exercised as it would be in production, so this is not a clean bill of health.")
    elif project.get("shown_despite_accept"):
        why = project.get("shown_reason") or "it is worse than what the rule accepts"
        lines.append(f"- Shown despite the accept: {why}, so it is rated by SPT, not accepted.")
    elif project.get("accept_expired"):
        lines.append("- The accept on this rule has expired, so the finding is shown again.")
    if project.get("leaned_on_log"):
        lines.append("- This match used log text, which an input can influence.")
    if project.get("tainted"):
        lines.append("- The run was kept going past the crash, so treat everything after it as tainted \u2014 even where it passed.")
    return lines


def _mib(n: int) -> str:
    """One unit family (binary) everywhere, so a size is never shown three ways."""
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.0f} MiB"
    if n >= 1024:
        return f"{n / 1024:.0f} KiB"
    return f"{n} byte{'' if n == 1 else 's'}"


def _loc_text(loc: dict[str, Any] | None) -> str | None:
    if not loc or not loc.get("file"):
        return None
    line = loc.get("line", loc.get("line_start"))
    return f"{loc['file']}:{line}" if line else loc["file"]


_TOOL_NAMES = {"asan": "AddressSanitizer", "ubsan": "UndefinedBehaviorSanitizer", "msan": "MemorySanitizer", "tsan": "ThreadSanitizer", "lsan": "LeakSanitizer",
               "valgrind": "Valgrind", "gdb": "GDB"}


def _program_lines(record: dict[str, Any]) -> list[str]:
    """Which program it is, and how it was built: a check in the build can be all that stops it."""
    program = record.get("program") or {}
    lines = []
    if program.get("name"):
        lines.append(f"- Program: {_plain(program['name'])}" + (f", {_plain(program['version'])}" if program.get("version") else ". Its version is not in this report"))
    if program.get("repository"):
        lines.append(f"- Source: {_plain(program['repository'])}")
    tool = next((one.get("tool", "") for one in record["proof"].get("logs") or []), "")
    if tool in ("asan", "ubsan", "msan", "tsan"):
        lines.append(f"- Build: a test build with {_TOOL_NAMES[tool]}, a check in the program that reports the error where it happens. "
                     "A normal build was not tried: it can go on as if nothing was wrong, with the same error in it")
    return lines


def _what_lines(what: dict[str, Any]) -> list[str]:
    mem = what.get("memory") or {}
    lines: list[str] = []
    if what["kind"] == "huge-allocation" and mem.get("requested_bytes") is not None:
        # Our own sentence in one unit, rather than the tool's prose (which gives the size a second way).
        func = what.get("function")
        at = f" in {_short(func)}" if func else ""
        here = _loc_text(what.get("location"))
        at += f" ({here})" if here else ""
        lines.append(f"The program is asked for {_mib(mem['requested_bytes'])} of memory in one call{at}.")
        if mem.get("committed_bytes") is not None:
            on = mem.get("measured_on") or "the build measured"
            lines.append(f"On {on}, {_mib(mem['committed_bytes'])} is really committed per file.")
        else:
            lines.append("Whether that memory is really committed was not measured.")
    else:
        lines.append(what.get("message") or what["title"])
        if what.get("access") in ("read", "write") and what.get("access_bytes"):
            size = what["access_bytes"]
            lines.append(f"The program {'wrote' if what['access'] == 'write' else 'read'} {size} byte{'' if size == 1 else 's'} at once there.")
    if what.get("cwe"):
        lines.append(f"Kind: {what['kind']} ({', '.join(what['cwe'])}).")
    return lines


def _where_lines(what: dict[str, Any], reach: dict[str, Any], tool: str = "") -> list[str]:
    here = _loc_text(what.get("location")) or reach.get("library_function")
    func = what.get("function")
    is_alloc = what.get("kind") == "huge-allocation"
    kind, stopped = what.get("kind"), what.get("fatal")
    if stopped is None:
        stopped = kind in _CRASH_KINDS and tool != "valgrind"
    shows = "The program was stopped" if kind == "hang" else "The program crashes" if stopped and kind not in _NEVER_A_CRASH else "The error was reported"
    if func:
        site = f"{_short(func)} ({here})" if here else f"{_short(func)} (file and line not recorded)"
        fix = f"The request is made in {site}" if is_alloc else f"{shows} in {site}"
    elif here:
        fix = f"The request is made at {here}" if is_alloc else f"{shows} at {here}"
    else:
        fix = ("Where the allocation is made is not recorded in the report" if is_alloc else "Where the program was then is not recorded in the report" if kind == "hang"
               else "Where the crash happened is not recorded in the report")
    verdict = reach["verdict"]
    if verdict == "reached":
        proven = any(p.get("proven") for p in reach.get("paths", []))
        first = fix + (". A real program reaches it" + (" with this input (tried)." if proven else " on a way that was read from the source (possible, not tried)."))
    elif verdict == "no_path_found":
        tried = "; ".join(reach.get("tried", [])) or "the usual open paths"
        first = fix + f". No path from untrusted input was found (tried: {tried}). Not proven safe."
    elif verdict == "not_in_build":
        if _runtime_load_caveat(reach):
            first = (fix + ", and that code is not linked into this build. But run-time loading (a plugin, dlopen) "
                     "could still pull it in, and a static or sanitizer check can't see that \u2014 a replay is the real proof.")
        else:
            first = fix + ", but that code is not compiled into this build."
    elif verdict in _UNCONFIRMED_VERDICTS:
        first = fix + (". The product crashed on replay, but it was not confirmed to be this bug (a different "
                       "crash, or one that could not be compared), so whether this bug is reachable is not "
                       "known \u2014 the other crash is worth its own look.")
    else:
        first = fix + ". Whether input from outside gets there was not checked."
    lines = [first]
    if is_alloc and func:
        choosers = what.get("size_choosers") or []
        callers = ", ".join(f"{_short(c['function'])} ({c['file']}:{c['line_start']})" for c in choosers)
        if callers:
            lines.append(f"The size was chosen in {_short(func)} or in one of its callers: {callers}.")
        else:
            lines.append(f"The size was chosen in {_short(func)} or in one of its callers; "
                         "the stack does not say which.")
    if what.get("source"):
        lines.append("")
        lines.append("```")
        lines.append(what["source"].rstrip("\n"))
        lines.append("```")
    elif (what.get("location") or {}).get("file"):
        lines.append("(No source or decompilation attached; see the file and line above.)")
    if not is_alloc and (kind != "hang" or what.get("callers")):   # Without a report, a hang has no stack.
        lines.extend(_caller_lines(what.get("callers") or [], whole=what.get("callers_from") == "stack"))
    return lines


def _caller_lines(callers: list[dict[str, Any]], *, whole: bool) -> list[str]:
    """That the mistake can be in another place, with the functions that led to the crash."""
    said = "The stack doesn't say where the mistake is. It can be at that place or in another one, such as a caller"
    if not callers:
        return ["", f"{said}. No caller is recorded{'' if whole else ' here, but the log can have them'}."]
    shown = [f"- {_plain(_short(one['function']))} ({_plain(_loc_text(one) or 'file and line not recorded')})" for one in callers[:_CALLERS_SHOWN]]
    if more := len(callers) - len(shown):
        shown.append(f"- and {more} more, up to {_plain(_short(callers[-1]['function']))}")
    if callers[0].get("source"):
        shown += ["", f"The call in {_plain(_short(callers[0]['function']))}:", "", "```", callers[0]["source"].rstrip("\n"), "```"]
    if not whole:
        return ["", f"{said}. These are only the first callers, from the crash outwards. The stack in the log has the others:", *shown]
    return ["", f"{said}. The callers, from the crash outwards:", *shown]


def _known_as(known_as: dict[str, Any]) -> str:
    if known_as.get("cve"):
        return ", ".join(known_as["cve"])
    return known_as.get("note") or "Nobody looked for a CVE of it. SPT doesn't do that."


# Gaps already spoken for by a dedicated section; not repeated under "Not known" in the human report.
_GAPS_SHOWN_ELSEWHERE = {"NO_CVE_MATCH", "REACHABILITY_UNKNOWN", "NO_PATH_FOUND", "VERSIONS_UNKNOWN",
                         "VERSION_NOT_KNOWN", "FIXED_BUT_STILL_IN_NEWEST", "FIXED_NEWEST_UNCHECKED",
                         "GONE_WITHOUT_COMMIT", "RUNTIME_LOAD_NOT_COVERED", "FIX_MATCH_AMBIGUOUS",
                         "FIX_NOT_TRIED_WITH_INPUT", "BAD_IS_A_GUESS", "EASY_IS_A_GUESS", "REPLAY_INCOMPLETE", "OWN_FIX_NOT_SURE"}


def _not_known_for_reader(record: dict[str, Any]) -> list[str]:
    return [gap["message"] for gap in record["not_known"] if gap["code"] not in _GAPS_SHOWN_ELSEWHERE]


def _fixed_releases(versions: dict[str, Any]) -> list[str]:
    """Release lines where the fix first shipped, from the find-fix `releases` list."""
    return [r["first_release"] for r in versions.get("releases", [])
            if isinstance(r, dict) and r.get("first_release")]


def _commit_id(versions: dict[str, Any]) -> str | None:
    commit = versions.get("commit")
    return commit.get("commit") if isinstance(commit, dict) else None


def _commit_text(versions: dict[str, Any]) -> str:
    """`commit ID, "title"`, or "" if there is none."""
    cid = _commit_id(versions)
    title = versions["commit"].get("title") if cid else None
    return (f"commit {cid}" + (f', "{_plain(title)}"' if title else "")) if cid else ""


def _failed_checks(versions: dict[str, Any]) -> str:
    """What find-fix could not confirm about the commit."""
    checks = versions.get("checks") or []
    # Adding the commit and taking it out prove the same, so one of them is enough.
    passed = {check.get("check") for check in checks if check.get("passed") is True}
    proved = {"added", "removed"} if {"added", "removed"} & passed else set()
    texts = [_plain(check["text"]) for check in checks if check.get("check") not in passed | proved and check.get("text")]
    return f" What was not confirmed: {'. '.join(texts)}." if texts else ""


def _versions_line(versions: dict[str, Any]) -> str:
    verdict = versions.get("verdict", "unknown")
    affected = [a["release"] for a in versions.get("affected", [])
                if isinstance(a, dict) and a.get("release")]
    if verdict == "fixed":
        fixed = ", ".join(_fixed_releases(versions)) or "a later version"
        line = f"Fixed in {fixed}"
        commit = _commit_text(versions)
        line += f" ({commit})" if commit else ""
        if lists := sorted({name for check in versions.get("checks") or [] for name in check.get("left_out") or []}):
            line += f", tried without its part for {', '.join(map(_plain, lists))}"
        if versions.get("newest") == "same":
            line += ". Note: the newest version still crashes the same way."
        elif versions.get("newest") in ("unknown", "unclear", "other", None):
            line += ". Note: whether the newest version is clear was not checked."
        elif affected:
            line += f". Still affected: {', '.join(affected)}."
        else:
            line += "."
        return line
    if verdict == "stopped":
        fixed = ", ".join(_fixed_releases(versions)) or "a later version"
        commit = _commit_text(versions)
        line = (f"The crash stops at {fixed}" + (f", from {commit}, on" if commit else "") + ", but the fix was not confirmed (a check failed). "
                "Not shown to be the fix." + _failed_checks(versions))
        line += " The newest version still crashes the same way." if versions.get("newest") == "same" else ""
        return line + (f" Still affected: {', '.join(affected)}." if affected else "")
    if verdict in ("still_there", "changed", "between", "not_found"):
        rels = ", ".join(affected) or "the versions tested"
        word = {"still_there": "Still present in", "changed": "Crashes differently in",
                "between": "Present in some of", "not_found": "Not reproduced on"}[verdict]
        commit = _commit_text(versions) if verdict == "changed" else ""
        return f"{word} {rels}." + (f" It gives way to another crash with {commit}. Not shown to be the fix." if commit else "")
    if verdict == "gone":
        return "Gone from the versions tested, but no fixing commit was found."
    if candidates := versions.get("candidates"):
        lines = ["Not known. The find-fix run has bugs in the same function, and neither the call stack nor the input decides "
                 "which of them this is:" if len(candidates) > 1 else
                 "Not known. The find-fix run has a bug in the same function, but its crash key, call stack or kind differs:"]
        lines += [f"- {_plain(one['id'])}, in {' < '.join(map(_plain, one['functions'][:4]))}: {_versions_line(one)}" for one in candidates]
        return "\n".join([*lines, "If you know that it is one of them, build the record again with --find-fix-bug and its name."])
    return "It was not checked which versions have it."


def _slow_code(command: str, time: dict[str, Any]) -> str:
    """What the exit code of a replay says about an input that took too long."""
    limit = re.search(r"--slow-after[ =](\d+(?:\.\d+)?)(?!\S)", command)
    if limit is None:   # A person gave this command.
        return "It ends with exit code 2 if the program does not end in the time that this command gives it."
    again = time.get("took_seconds") is None or time["took_seconds"] > float(limit[1])
    return f"It ends with exit code 2 if the program takes longer than {seconds_text(float(limit[1]))} again{', so 2 is right here' if again else ''}."


def _slow_alone(time: dict[str, Any]) -> str:
    """How long the program takes for an input that took too long, as far as SPT knows."""
    if time.get("took_seconds") is not None:
        return f"It took {seconds_text(time['took_seconds'])} when SPT ran it again"
    if time.get("waited_seconds") is not None:
        return f"It had not ended after {seconds_text(time['waited_seconds'])} when SPT ran it again. Ctrl+C ends it"
    return f"It takes {'longer than ' + seconds_text(time['allowed_seconds']) if time else 'too long'}, and may never end. Ctrl+C ends it"


def _proof_lines(proof: dict[str, Any], what: dict[str, Any]) -> list[str]:
    hang, time = what.get("kind") == "hang", what.get("input_time") or {}
    lines: list[str] = []
    for item in proof.get("inputs", []):
        where = item.get("file")
        if where:
            lines.append(f"- Input: {_plain(where)}" + (f" ({_mib(item['bytes'])})" if item.get("bytes") else ""))
            if item.get("sha256"):
                lines.append(f"  SHA-256: {item['sha256']}")
    for item in proof.get("logs", []):
        where = item.get("file")
        if where:
            tool = item.get("tool", "log")
            lines.append(f"- Log of {_TOOL_NAMES.get(tool, tool)}: {_plain(where)}" + ("" if item.get("attached") else ". It is not part of this report"))
    replay = proof.get("replay") or {}
    command = replay.get("spt_command")
    if replay.get("program"):
        lines.append(f"- Program: {_plain(replay['program'])}")
    if command:
        lines.append("- Replay (with SPT):")
        fence = "  " + "`" * max(3, *(len(run) + 1 for run in re.findall("`+", command) or [""]))
        lines += [fence, *(f"  {line}".rstrip() for line in command.rstrip("\n").split("\n")), fence]
        # Names to replace, not a redirection such as `< in > out`. The summary of a job has FOLDER_AT_ names.
        if names := list(dict.fromkeys(re.findall(r"(?<![<\w])<[A-Za-z](?:[\w .:/-]*\w)?>(?![\w./])|\bFOLDER_AT_\w+", command))):
            lines.append(f"  (fill in {', '.join(names)} before running)")
        if re.search(r"(?<![\w-])replay(?![\w-])", command) and "qa-native" in command:
            lines.append(f"- {_slow_code(command, time)} What it prints says where the program was then." if hang else
                         "- It ends with exit code 1 if the crash comes back, so 1 is right here. The crash key is in `results/replay-runner/normalized/replay-result.json` of the output folder.")
        if replay.get("expect"):
            lines.append(f"- It is right if you see {_plain(replay['expect'])}.")
    if replay.get("plain_command"):
        command = replay["plain_command"]
        fence = "  " + "`" * max(3, *(len(run) + 1 for run in re.findall("`+", command) or [""]))
        lines += [f"- Without SPT, on Linux of the same kind of processor. {_slow_alone(time) if hang else 'It prints what is in the log, with other folders before the names of the source files'}:", fence, *(f"  {line}".rstrip() for line in command.rstrip("\n").split("\n")), fence]
    if replay.get("ask"):
        lines.append(f"- Without SPT: {replay['ask']}")
    lines = lines or ["- No evidence attached."]
    if missing := _missing_for_replay(proof):
        lines.append(f"- Someone else cannot replay it from this report alone. It lacks {', '.join(missing)}.")
    return lines


# --------------------------------------------------------------------------- answer envelope

def answer(record: dict[str, Any]) -> dict[str, Any]:
    """Wrap the record as spt.answer/1. not_known travels as gaps."""
    gaps = list(record["not_known"])
    status = "partial" if gaps else "ok"
    return {"schema": "spt.answer/1", "data_schema": SCHEMA, "status": status,
            "gaps": gaps, "next": None, "data": record, "error": None}


def apply_project_rules(record: dict[str, Any], path: str, *, frames: list[str] | None = None,
                        program: str | None = None) -> dict[str, Any]:
    """Match the record against the project's finding-rules.toml at `path`. Attach record["project"] when a
    rule matched (SPT's own rating in so_what always stands too), and add the rule gaps - a broken rules
    file, an accept that lapsed, a worse bug shown despite an accept, a field not checked - to not_known.

    `path` is the file named with --rules: if it does not exist, that is a RULES_FILE_MISSING gap (a mistyped
    path must not look like "no rule matched"), not a silent no-op. RULE_UNUSED is NOT raised here: a single
    build is one finding, and a rule that does not match this finding is not unused. A caller that processes a
    whole run calls finding_rules.unused_gaps once, over every finding, instead.

    finding_rules is imported here, because only a project that passes --rules needs it."""
    import finding_rules
    if not Path(path).exists():
        record["not_known"].append({
            "code": "RULES_FILE_MISSING",
            "message": f"--rules named {path}, which does not exist, so no project rule was applied; "
                       "check the path (a project with no rules simply omits --rules)"})
        return record
    rules, broken = finding_rules.load_rules(Path(path))
    facts = finding_rules.facts_from(record, frames=frames, program=program,
                                     log_text=record["what"].get("message") or "")
    project, gaps = finding_rules.apply_rules(record, rules, facts)
    if project is not None:
        record["project"] = project
    record["not_known"].extend(broken + gaps)
    return record


# --------------------------------------------------------------------------- cli

def _load(path: str) -> dict[str, Any]:
    """Read a JSON file. Raise ValueError (not a raw OSError/JSONDecodeError traceback) on any trouble,
    so the command can answer in the one form."""
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        raise ValueError(f"no such file: {path}")
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror or exc}")
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc}")


def _lines(path: str) -> list[str]:
    """Read a text file's lines. Raise ValueError on trouble, like _load."""
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.readlines()
    except FileNotFoundError:
        raise ValueError(f"no such frames file: {path}")
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror or exc}")


def _error(code: str, message: str) -> str:
    return json.dumps({"schema": "spt.answer/1", "data_schema": SCHEMA, "status": "error",
                       "gaps": [], "next": None, "data": None,
                       "error": {"code": code, "message": message, "retry": "no"}}, indent=2)


def _as_finding(data: Any) -> dict[str, Any]:
    """Check that `data` is one crash finding, not a whole tool-result, a crash_report report or junk.

    A single finding carries its own `id` (crash_report writes `crash-...`). Without one, `build` would
    score a record keyed `finding-unknown`, and in the store every such record would overwrite the last.
    Raise ValueError with a message that says what to pass instead."""
    if not isinstance(data, dict):
        raise ValueError("not a finding: the file holds %s, not a JSON object" % type(data).__name__)
    if isinstance(data.get("findings"), list):
        raise ValueError("this looks like a tool-result.json (it has a `findings` array). Pass one item of "
                         "that array: each entry of `findings` is one finding.")
    if ("events" in data or "frames" in data) and "id" not in data:
        raise ValueError("this looks like a crash_report report, not a finding. Run crash_report's findings "
                         "first (tool-result.json), then pass one item of its `findings` array.")
    if not isinstance(data.get("id"), str) or not data["id"].strip():
        raise ValueError("not a finding: a finding has a string `id`. FINDING.json is one item of the "
                         "`findings` array in a tool-result.json.")
    return data


def for_the_reader(finding: dict[str, Any], log: str | None, with_input: bool) -> dict[str, Any]:
    """The finding with the names that its files have beside the report, and not those of the job that found it."""
    message = finding.get("message") or ""
    if log:
        message = re.sub(r"(See line \d+ of )raw/[\w.-]+?(?=\.(?:\s|$))", lambda found: found[1] + os.path.basename(log), message)
    if with_input:
        message = re.sub(r" The input is evidence/\S+?\.(?=\s|$)", "", message)
    return {**finding, "message": message}


def check_record(record: Any) -> None:
    """Raise ValueError if this is not a record that `build` wrote, as far as its readers need it."""
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        raise ValueError(f"it is not in the form {SCHEMA} that `build` writes")
    for name in ("triage", "what", "scores", "so_what", "reachability", "versions", "known_as"):
        if not isinstance(record.get(name), dict):
            raise ValueError(f"{name} must be an object")
    what = record["what"]
    for name, value in (("key", record.get("key")), ("what.title", what.get("title")), ("what.kind", what.get("kind"))):
        if not isinstance(value, str):
            raise ValueError(f"{name} must be a text")
    gaps = record.get("not_known")
    if not isinstance(gaps, list) or not all(isinstance(gap, dict) and isinstance(gap.get("code"), str)
                                             and isinstance(gap.get("message"), str) for gap in gaps):
        raise ValueError("not_known must be a list, and each item needs a code and a message")


GUIDE = "docs/tasks/finding-report.md"


def main(argv: list[str] | None = None) -> int:
    me = command_help.typed()
    builds = (f"{me} build finding.json --where product --log crash.log > record.json", "Judge a crash, and keep the record")
    parser = Parser(prog=me, description="Joins what SPT knows about one bug into a record with a verdict, and a report to paste.", guide=GUIDE,
                    then="Keep the record: finding_store.py put STORE.db record.json",
                    calls=[builds, (f"{me} render record.json", "The report, as text")])
    sub = parser.add_subparsers(dest="cmd", required=True)
    build = sub.add_parser(
        "build", help="judge one crash, and print the record", guide=GUIDE, then="Read it as a report: render RECORD.json", calls=[builds],
        parts={"What is known": ["finding", "--where", "--found-by", "--log", "--frames", "--committed-bytes", "--measured-on"],
               "The program and its source": ["--program", "--program-version", "--repository", "--source-root", "--source-context", "--rules"],
               "What other commands found out": ["--reachability", "--find-fix", "--find-fix-bug", "--fix-check"],
               "So that a colleague can see it": ["--input", "--replay-command", "--replay-program", "--plain-command"]})
    build.add_argument("finding", metavar="FINDING.json", help="one finding of the crash job: an entry of `findings` in its tool-result.json")
    build.add_argument("--where", default="unknown",
                       choices=["product", "library", "harness", "environment", "unknown"],
                       help="whose code it is in: the program, a library, the test around it, or what it runs on")
    build.add_argument("--found-by", default="fuzzing", dest="found_by",
                       choices=["fuzzing", "sanitizer-test", "valgrind", "protocol-fuzzing", "scan"], help="what found it")
    build.add_argument("--committed-bytes", type=int, default=None, dest="committed", metavar="BYTES",
                       help="the memory that the program really took, for a bug that asks for too much (default: not measured)")
    build.add_argument("--measured-on", default=None, dest="measured_on", metavar="TEXT", help="where that was measured, such as: a test build")
    build.add_argument("--log", default=None, metavar="FILE",
                       help="the log of the crash, to go with the report; the whole stack and the size of the access are read from it")
    build.add_argument("--frames", default=None,
                       help="a file of crash-stack frames (crash_report's frames, one per line), to name the place of the crash and its callers")
    build.add_argument("--source-root", default=None, dest="source_root",
                       help="a source tree to read a few lines around the crash from")
    build.add_argument("--source-context", type=int, default=3, dest="source_context", metavar="LINES", help="how many lines to show around each place in the source")
    build.add_argument("--reachability", default=None,
                       help="a spt.reachability/1 or /2 answer (from `spt reachability`); fills the reachability block "
                            "and the how-easy score for this bug")
    build.add_argument("--find-fix", default=None, dest="find_fix",
                       help="a spt.find-fix/1 answer (from `spt find-fix`); fills the versions block and can "
                            "lower the haste when the bug is already fixed")
    build.add_argument("--find-fix-bug", default=None, dest="find_fix_bug", metavar="ID",
                       help="the bug of the --find-fix answer that this is, such as bug-2, if you had to decide it yourself")
    build.add_argument("--fix-check", default=None, dest="fix_check", metavar="REPLAY",
                       help="the replay-result.json of `qa-native replay --baseline` on a program with your own fix; says whether it helped")
    build.add_argument("--input", action="append", default=[], metavar="FILE",
                       help="an input that crashes, to go with the report; its name, size and SHA-256 are kept. Can be given again")
    build.add_argument("--replay-command", default=None, dest="replay_command", metavar="TEXT",
                       help="the whole command that replays the input, as a colleague runs it")
    build.add_argument("--replay-program", default=None, dest="replay_program", metavar="TEXT",
                       help="where a colleague gets the program of the replay command, such as a folder beside the report or a version and how to build it")
    build.add_argument("--rules", default=None,
                       help="a project finding-rules.toml (beside spt.toml); names, rates or accepts a known "
                            "crash pattern. SPT's own rating is always kept too")
    build.add_argument("--program", default=None,
                       help="the program this crash is in, for the report and for a rule scoped to a program (match.program)")
    build.add_argument("--program-version", default=None, dest="program_version", metavar="TEXT", help="its version or commit")
    build.add_argument("--repository", default=None, metavar="ADDRESS", help="where its source is (default: what the find-fix answer names)")
    build.add_argument("--plain-command", default=None, dest="plain_command", metavar="TEXT", help="the command that shows the crash without SPT")
    for name, what, then in (("render", "print the report of a record, as text to paste", "Copy the parts that your ticket needs."),
                             ("answer", "print a record as an answer for a program", "docs/tasks/answers.md says how to read it.")):
        sub.add_parser(name, help=what, calls=[(f"{me} {name} record.json", what[:1].upper() + what[1:])], guide=GUIDE, then=then).add_argument(
            "record", metavar="RECORD.json", help="what build printed")
    args = parser.parse_args(argv)
    if args.cmd == "build":
        try:
            finding = _as_finding(_load(args.finding))
            frames = None
            if args.frames:
                frames = [line.rstrip("\n") for line in _lines(args.frames) if line.strip()]
            reach_answer = _load(args.reachability) if args.reachability else None
            fix_answer = _load(args.find_fix) if args.find_fix else None
            replayed = _load(args.fix_check) if args.fix_check else None
        except ValueError as exc:
            print(_error("NOT_A_FINDING", str(exc)))
            return 2
        if args.find_fix_bug and fix_answer is None:
            parser.error("--find-fix-bug names a bug of the answer that --find-fix gives")
        replay = {"spt_command": args.replay_command, "program": args.replay_program, "plain_command": args.plain_command} if args.replay_command or args.replay_program or args.plain_command else None
        value = next(iter((finding.get("partial_fingerprints") or {}).values()), None) or (
            (finding.get("raw") or {}).get("crash_key") or {}).get("value")
        try:
            inputs = [input_facts(path) for path in args.input]
            facts = log_facts(args.log, finding) if args.log else {}
            own_fix = own_fix_from_replay(replayed, value) if args.fix_check else None
            versions = None if fix_answer is None else versions_from_answer(
                fix_answer, bug_id=finding["id"], finding=finding, chosen=args.find_fix_bug, inputs=args.input)
        except ValueError as exc:
            print(_error("INVALID_ARGUMENTS", str(exc)))
            return 2
        program = {"name": args.program, "version": args.program_version, "repository": args.repository or ((fix_answer or {}).get("data") or {}).get("repository")}
        frames = frames or facts.get("frames")
        record = build_record(for_the_reader(finding, args.log, bool(inputs)), program=program if any(program.values()) else None, access_bytes=facts.get("access_bytes"),
                              logs=[{"tool": _tool(finding), "file": os.path.basename(args.log), "attached": True}] if args.log else None, where=args.where, found_by=args.found_by,
                              committed_bytes=args.committed, measured_on=args.measured_on, stack_frames=frames,
                              source_root=args.source_root, source_context=args.source_context,
                              inputs=inputs, replay=replay, versions=versions, own_fix=own_fix,
                              reachability=None if reach_answer is None else reachability_from_answer(reach_answer, value))
        if args.rules:
            apply_project_rules(record, args.rules, frames=frames, program=args.program)
        print(json.dumps(record, indent=2))
    elif args.cmd in ("render", "answer"):
        try:
            record = _load(args.record)
            check_record(record)
            told = render(record) if args.cmd == "render" else json.dumps(answer(record), indent=2) + "\n"
        except ValueError as exc:
            print(_error("CANNOT_READ_RECORD", f"{args.record}: {exc}"))
            return 2
        except (KeyError, TypeError, AttributeError) as exc:
            print(_error("CANNOT_READ_RECORD", f"{args.record} lacks a field, or has a wrong one: {exc}"))
            return 2
        print(told, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
