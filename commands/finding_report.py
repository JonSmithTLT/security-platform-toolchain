"""Join everything SPT knows about one bug into a record, a verdict and a report a person can paste.

A finding record (`spt.finding/1`) holds the triage, two scores, a haste verdict, the reachability,
the versions, the proof and the honest gaps. This module builds the record from a crash report,
scores the part SPT can work out, and renders a plain-text report whose short sections each make
sense copied on their own. The reachability-check and version-fix threads fill their own blocks.

    python3 finding_report.py build  CRASH_FINDING.json [--where product|library|harness|environment]
                                      [--found-by fuzzing|sanitizer-test|valgrind|protocol-fuzzing|scan]
                                      [--committed-bytes N] [--measured-on TEXT]   -> the record (scored)
    python3 finding_report.py render RECORD.json          -> the report (Markdown, plain-text friendly)
    python3 finding_report.py answer RECORD.json          -> the record wrapped as spt.answer/1

Only the standard library is used. The record is served on the wire as `data` inside spt.answer/1;
its `not_known` items travel as the answer's gaps, so no reader mistakes a gap for safety.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

# A crash frame as crash_report writes it, e.g. "#3 <addr> in handle_record lib/example.c:57".
# The function can hold spaces (a C++ signature such as "put_item(int, int)"), so match it non-greedily
# up to the trailing " file:line", which is anchored at the end of the frame.
_FRAME_RE = re.compile(r"#\d+\s+\S+\s+in\s+(?P<func>.+?)\s+(?P<file>[^\s:]+):(?P<line>\d+)\s*$")

SCHEMA = "spt.finding/1"

# CWEs that mean a memory-safety fault, not a mere size request.
MEMORY_SAFETY_CWE = {"CWE-119", "CWE-125", "CWE-416", "CWE-476", "CWE-787", "CWE-824", "CWE-908"}
HUGE_ALLOC_CWE = "CWE-789"
# crash_report's normalized kinds (its KINDS table) that are a wild read/write, not an arithmetic or logic slip.
# Kept as exact values so "overflow" does not sweep in integer-overflow or pointer-overflow.
MEMORY_SAFETY_KINDS = {"out-of-bounds", "use-after-free", "bad-free", "invalid-access", "bad-access",
                       "null-pointer", "misaligned", "uninitialized"}
HUGE_ALLOC_KINDS = {"huge-allocation"}
HANG_KINDS = {"timeout"}
# Over this many committed bytes, an allocation bug is a real memory bite (medium), not a reserve (low).
COMMIT_MEDIUM = 512 * 1024 * 1024

HASTE_WORDS = {
    "emergency": "Report and patch now.",
    "soon": "Fix this cycle.",
    "normal": "Backlog it.",
    "none": "Note it and move on.",
}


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
    reachability: dict[str, Any] | None = None,
    versions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A finding record from a crash_report finding. Blocks that other threads own start as unknown/empty.

    stack_frames is crash_report's report["frames"]; with it, the fix site (the caller that chose the size,
    not the allocator the crash fired in) is named with its own file and line."""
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
    fix = _fix_site(finding, stack_frames)             # the innermost program frame: where the crash fired,
                                                       # or where a huge allocation was requested
    function = fix["function"] if fix else None
    location = {"file": fix["file"], "line_start": fix["line_start"]} if fix else finding.get("location")
    # A huge allocation's size is chosen at the request site or by one of its callers; the stack cannot say
    # which, so offer the callers rather than name one as the fix.
    size_choosers = _size_choosers(finding, stack_frames) if kind == "huge-allocation" else []
    snippet = source if source is not None else _read_source(source_root, location, source_context)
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
            "cwe": cwe,
            "location": location,
            "function": function,
            "size_choosers": size_choosers,
            "crash_key": crash_key,
            "memory": memory,
            "severity": finding.get("severity", "medium"),
            "access": (finding.get("raw") or {}).get("access"),
            "null_deref": bool((finding.get("raw") or {}).get("null_deref")),
            # The crash_report kind before _kind() folds the memory-safety family into one label, so the
            # score can tell a use-after-free from an out-of-bounds; and the faulting address and pc, which
            # separate a null dereference, a wild access, a shadow-region fault and a jump to a wild address.
            "detail_kind": (finding.get("kind") or (finding.get("raw") or {}).get("kind") or "").strip().lower(),
            "fault_address": (finding.get("raw") or {}).get("fault_address"),
            "pc": (finding.get("raw") or {}).get("pc"),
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
                             if finding.get("evidence", {}).get("file") else []),
            "replay": replay,
        },
        "not_known": [],
    }
    return score(record)


def reachability_from_answer(answer: dict[str, Any], crash_key_value: str | None) -> dict[str, Any] | None:
    """Pull this bug's per-bug reachability block out of a spt.reachability/1 answer. The answer covers a
    whole run, one entry per replayed input; match the inputs for this bug by crash-key value and keep the
    strongest verdict (reached > no_path_found > not_in_build), preferring a proven path. The check's own
    caveats (the answer's gaps, e.g. run-time loading not covered) ride along as not_known. Returns None
    when nothing in the answer matches, so the caller keeps the record's "unknown"."""
    data = (answer or {}).get("data") or {}
    findings = data.get("findings") or []
    def key_of(f: dict[str, Any]) -> str | None:
        return (f.get("crash_key") or {}).get("value")
    matches = [f for f in findings if crash_key_value and key_of(f) == crash_key_value]
    if not matches and not crash_key_value:
        # Only guess the lone entry when there was nothing to match on. If a crash key was given and did not
        # match, the bug is simply not in this run: keep "unknown", never attach another bug's reachability.
        values = {key_of(f) for f in findings if key_of(f)}
        if len(values) <= 1 and findings:
            matches = findings
    if not matches:
        return None
    rank = {"reached": 2, "no_path_found": 1, "not_in_build": 0}
    def strength(f: dict[str, Any]) -> tuple[int, bool]:
        r = f.get("reachability") or {}
        return rank.get(r.get("verdict"), -1), any(p.get("proven") for p in r.get("paths", []))
    best = dict(max(matches, key=strength).get("reachability") or {})
    best.setdefault("verdict", "unknown")
    for empty in ("consumer_stack", "paths", "tried"):
        best.setdefault(empty, [])
    for none in ("library_function", "reader_coverage"):
        best.setdefault(none, None)
    best["not_known"] = list(answer.get("gaps") or [])
    return best


def versions_from_answer(answer: dict[str, Any], *, bug_id: str | None = None,
                         function: str | None = None) -> dict[str, Any] | None:
    """Pull this bug's version block out of a spt.find-fix/1 answer and map it to the record's versions
    block. A find-fix run gives each bug its own id (`bug-N`), which does not match a crash report's id, so
    match on the crashing function (find-fix lists it in the bug's `functions`); the id is tried too, in
    case a caller shares one. Only guess the lone bug when there was no identifier to match on; if an
    identifier was given and did not match, keep "unknown" rather than attach another bug's fix, which would
    read as a false "already fixed". Returns None when nothing matches."""
    data = (answer or {}).get("data") or {}
    bugs = data.get("bugs") or []
    # An id match is exact; prefer it. Otherwise match on the crashing function, which can fit more than one
    # bug in the run (two bugs in the same function): keep the first but record how many it fit, so the
    # uncertainty travels as a gap. Only guess the lone bug when there was nothing to match on at all.
    fits = 0
    bug = next((b for b in bugs if bug_id is not None and b.get("id") == bug_id), None)
    if bug is None and function is not None:
        by_function = [b for b in bugs if function in (b.get("functions") or [])]
        if by_function:
            bug, fits = by_function[0], len(by_function)
    if bug is None and bug_id is None and function is None and len(bugs) == 1:
        bug = bugs[0]
    if bug is None:
        return None
    block = {
        "verdict": bug.get("verdict", "unknown"),
        "newest": bug.get("newest", "unknown"),
        "commit": bug.get("commit"),
        "affected": bug.get("affected", []),
        "releases": bug.get("releases", []),
        "not_known": bug.get("not_known", []),
        "source": None,   # find-fix's answer has no repository field; the record keeps this slot for later
    }
    if fits > 1:
        block["fix_match_fits"] = fits
    return block


def _kind(finding: dict[str, Any], cwe: list[str]) -> str:
    if HUGE_ALLOC_CWE in cwe:
        return "huge-allocation"
    if MEMORY_SAFETY_CWE.intersection(cwe):
        return "memory-safety"
    # Prefer crash_report's normalized kind (its KINDS table), on the finding or in its raw event.
    raw_event = finding.get("raw") or {}
    normalized = (finding.get("kind") or raw_event.get("kind") or "").strip().lower()
    if normalized in HUGE_ALLOC_KINDS:
        return "huge-allocation"
    if normalized in MEMORY_SAFETY_KINDS:
        return "memory-safety"
    if normalized in HANG_KINDS:
        return "hang"
    if normalized:
        return normalized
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


def _fix_site(finding: dict[str, Any], frames: list[str] | None) -> dict[str, Any] | None:
    """Where the crash fired (a huge allocation: where the request was made): the innermost program frame
    of the crash key, with its own file and line from the frames. None if it can't be found.

    The stack alone does not say which frame chose a huge size, so the fix site is always this innermost
    frame; for a huge allocation the callers are offered separately as the possible size-choosers."""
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


def _read_source(root: str | None, location: dict[str, Any] | None, context: int) -> str | None:
    """A few lines around the fix site, numbered, with the line itself marked. None if root or file is missing."""
    if not root or not location or not location.get("file"):
        return None
    line = location.get("line", location.get("line_start"))
    if not line:
        return None
    from pathlib import Path
    rel = location["file"]
    candidates = [rel, rel[4:] if rel.startswith("src/") else None]
    path = next((Path(root) / c for c in candidates if c and (Path(root) / c).is_file()), None)
    if path is None:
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


# Only kinds that are reliably a clean abort. A bare fatal signal or an unclassified crash is NOT
# assumed clean: it falls through to a guessed score so the uncertainty travels as a gap.
CLEAN_CRASH_KINDS = {"arithmetic", "abort", "assertion-failure"}

# The zero page: a fault below this is a null-pointer dereference (a field of a null struct), not a wild
# address a program could be steered to. AddressSanitizer's shadow region on x86-64; a fault inside it is
# the sanitizer's own shadow lookup for a wild pointer, so the read/write it prints is not reliable.
_NEAR_NULL = 0x10000
_SHADOW_LOW = 0x7FFF8000
_SHADOW_HIGH = 0x10007FFF8000


def _bad_memory_safety(what: dict[str, Any]) -> dict[str, Any]:
    """How bad a memory-safety fault is. A wild write past a buffer is worst; a wild read is below it; a
    null-pointer dereference is a reliable crash, not corruption. Four signals the sanitizer's read/write
    label misses, each kept honest with a gap (basis "guess") where the log cannot settle it:
      - a use-after-free is dangerous even on a read (freed memory can be reallocated under attacker control);
      - the program jumped to a wild address (pc == the faulting address): a likely control-flow hijack;
      - a fault inside the sanitizer's shadow region, where the read/write label is not reliable;
      - a faulting address of exactly zero, which a true null and a crafted non-canonical address share \u2014
        only the signal code (si_code), which SPT does not record, tells them apart.
    A small fixed offset from zero is trusted as a real null dereference; a write there is still above a read."""
    access = (what.get("access") or "").lower()
    addr = what.get("fault_address")
    pc = what.get("pc")
    if what.get("detail_kind") == "use-after-free":
        return _scale(3, "a use-after-free; freed memory can be reallocated under attacker control, so even a "
                      "read can be turned into worse", "guess")
    if addr is not None and pc is not None and addr == pc and addr >= _NEAR_NULL:
        return _scale(3, "the program jumped to a wild address (a corrupted code pointer): a likely control-flow "
                      "hijack; the sanitizer reports it as a read", "guess")
    if addr is not None and _SHADOW_LOW <= addr < _SHADOW_HIGH:
        return _scale(3, "the fault is in the sanitizer's shadow region, so the read/write it names is not "
                      "reliable; the worst is assumed", "guess")
    if what.get("null_deref") or (addr is not None and addr < _NEAR_NULL):
        if addr is None or addr == 0:
            worst = 3 if access == "write" else 2
            return _scale(worst, "the faulting address is exactly zero: a null-pointer dereference, or a crafted "
                          "address the sanitizer reported as the zero page \u2014 only the signal code (si_code), "
                          "which was not recorded, tells them apart", "guess")
        if access == "write":
            return _scale(2, "a write through a null pointer at a small fixed offset: a reliable crash, worse than "
                          "a read, but not a freely chosen address", "computed")
        return _scale(1, "a null-pointer dereference at a small fixed offset: a reliable crash (denial of service), "
                      "not memory corruption", "computed")
    if access == "write":
        return _scale(3, "a wild write past a buffer can corrupt memory and may be turned into worse", "computed")
    if access == "read":
        return _scale(2, "a wild read past a buffer can crash or leak memory, but it is not a write (first error "
                      "only; a later write on the same input would need a recovering replay)", "computed")
    return _scale(3, "a memory-safety fault; the sanitizer did not say read or write, so the worst is assumed", "guess")


def _bad(record: dict[str, Any]) -> dict[str, Any]:
    what = record["what"]
    kind = what["kind"]
    if kind == "stack-exhaustion":
        return _scale(1, "the stack is exhausted (runaway recursion); the guard page stops it \u2014 a reliable crash "
                      "(denial of service), not memory corruption", "computed")
    if kind == "memory-safety":
        return _bad_memory_safety(what)
    if kind in CLEAN_CRASH_KINDS:
        return _scale(1, "a clean crash (denial of service): the program aborts, memory is not corrupted", "computed")
    if kind == "huge-allocation":
        mem = what.get("memory") or {}
        committed = mem.get("committed_bytes")
        if committed is not None:
            if committed > COMMIT_MEDIUM:
                return _scale(2, f"{_mib(committed)} really committed per file, a real memory bite", "computed")
            return _scale(1, "the memory is only reserved, never touched; the program returns a clean error", "computed")
        return _scale(1, "an allocation request; whether it is really committed was not measured (reserve-only is low)", "guess")
    if kind == "hang":
        return _scale(2, "a stall; the real cost depends on timeouts and restarts", "guess")
    # The upstream severity label (e.g. a fuzzer calling every crash "high") is deliberately not used here.
    # A bare fatal signal (deadly-signal) or an unknown kind lands here: not assumed clean, memory
    # corruption is not ruled out, so the score is a guess and a gap is raised.
    return _scale(2, "a crash of an unclassified kind; memory corruption is not ruled out", "guess")


# "Not in the build" only covers what the program links at load time. A program that loads code at
# run time (a plugin, dlopen) could still pull the reader in, and a static or sanitizer check can't
# see that, so the reachability check flags it. When it does, "not in the build" is a judgement, not
# a proof, and must not read as a flat "does not apply".
_RUNTIME_LOAD_NOT_COVERED = "RUNTIME_LOAD_NOT_COVERED"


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
    return _scale(1, "reachability not yet checked", "guess")


def _haste(record: dict[str, Any]) -> dict[str, Any]:
    what, versions, reach = record["what"], record["versions"], record["reachability"]
    title = what.get("title", "This")
    # Fixed only counts as "no haste" when the newest version is clear of it too.
    if versions.get("verdict") == "fixed" and versions.get("newest") == "gone":
        rels = ", ".join(_fixed_releases(versions)[:4]) or "a later version"
        return {"haste": "none", "line": f"{title}: already fixed ({rels}). No action for an up-to-date build.", "basis": "computed"}
    if versions.get("verdict") == "gone":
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
    if reach.get("verdict") in ("unknown", None):
        bad = record["scores"]["bad"]["score"]
        haste = "soon" if bad >= 2 else "normal"
        line = (f"{_consequence(record)} How bad {bad}/3, how easy not yet known "
                f"(reachability unchecked) \u2014 {haste.capitalize()}. {HASTE_WORDS[haste]}")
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
    line = f"{_consequence(record)} How bad {bad}/3, how easy {easy}/3 \u2014 {haste.capitalize()}. {HASTE_WORDS[haste]}"
    return {"haste": haste, "line": line, "basis": basis}


def _input_bytes(record: dict[str, Any]) -> int | None:
    for item in record.get("proof", {}).get("inputs", []):
        if isinstance(item.get("bytes"), int):
            return item["bytes"]
    return None


def _consequence(record: dict[str, Any]) -> str:
    """One plain sentence on what the bug does to the program, no scores."""
    what = record["what"]
    kind = what["kind"]
    mem = what.get("memory") or {}
    insize = _input_bytes(record)
    frm = f"A {_mib(insize)} file" if insize else "A crafted input"
    if kind == "huge-allocation":
        committed = mem.get("committed_bytes")
        if committed is not None and committed > COMMIT_MEDIUM:
            return (f"{frm} makes the program really take {_mib(committed)} of memory, so it can be killed or "
                    "starve others where memory is limited.")
        if committed is not None:
            return (f"{frm} makes the program ask for a large buffer, but it is only reserved, not touched, so the "
                    "program returns a clean error.")
        return f"{frm} makes the program request a very large buffer; whether it really takes that memory was not measured."
    if kind == "stack-exhaustion":
        return f"{frm} makes the program recurse until the stack is exhausted and it crashes (a denial of service); memory is not corrupted."
    if kind == "memory-safety":
        access = (what.get("access") or "").lower()
        addr = what.get("fault_address")
        pc = what.get("pc")
        if what.get("detail_kind") == "use-after-free":
            return f"{frm} makes the program use memory after it was freed, which can be turned into worse once that memory is reallocated."
        if addr is not None and pc is not None and addr == pc and addr >= _NEAR_NULL:
            return f"{frm} makes the program jump to a wild address (a corrupted code pointer), which may let an attacker steer execution."
        if addr is not None and _SHADOW_LOW <= addr < _SHADOW_HIGH:
            return f"{frm} makes the program fault on a wild pointer; the sanitizer cannot say reliably whether it was a read or a write, so the worst is assumed."
        if what.get("null_deref") or (addr is not None and addr < _NEAR_NULL):
            if addr is None or addr == 0:
                return f"{frm} makes the program fault at address zero: a null-pointer dereference, or a crafted address the sanitizer reported as the zero page \u2014 the two cannot be told apart from this log alone."
            if access == "write":
                return f"{frm} makes the program write through a null pointer and crash (a denial of service); the address is near zero, not freely chosen."
            return f"{frm} makes the program follow a null pointer and crash (a denial of service), but it does not corrupt memory."
        if access == "write":
            return (f"{frm} makes the program write outside a buffer, which can corrupt memory and may be turned into worse.")
        if access == "read":
            return (f"{frm} makes the program read outside a buffer, which can crash it or leak memory; it is not a write.")
        return (f"{frm} makes the program read or write outside a buffer, which can crash it or corrupt memory, and "
                "may be turned into worse.")
    if kind in CLEAN_CRASH_KINDS:
        return f"{frm} makes the program crash cleanly (a denial of service); memory is not corrupted."
    if kind == "hang":
        return f"{frm} makes the program stall."
    return f"{frm} makes the program fail ({kind})."


def _gaps(record: dict[str, Any]) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []
    mem = (record["what"].get("memory") or {})
    if mem.get("requested_bytes") is not None and mem.get("committed_bytes") is None:
        gaps.append({"code": "MEMORY_NOT_MEASURED", "message": "reserved vs really-used memory was not measured; the request alone can read as worse than it is"})
    reach = record["reachability"]
    if reach["verdict"] == "unknown":
        gaps.append({"code": "REACHABILITY_UNKNOWN", "message": "whether untrusted input can reach this was not checked"})
    if reach["verdict"] == "no_path_found":
        gaps.append({"code": "NO_PATH_FOUND", "message": "no path found from a real consumer; this is not a proof of safety"})
    # Carry the reachability check's own caveats (e.g. RUNTIME_LOAD_NOT_COVERED) onto the envelope.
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
    if (versions.get("fix_match_fits") or 0) > 1:
        gaps.append({"code": "FIX_MATCH_AMBIGUOUS",
                     "message": f"the fix was matched to the crashing function, which fits {versions['fix_match_fits']} bugs in this find-fix run; this version block may belong to another of them"})
    for item in versions.get("not_known", []):
        rel = item.get("release", "a release") if isinstance(item, dict) else str(item)
        gaps.append({"code": "VERSION_NOT_KNOWN", "message": f"version not checked: {rel} (a missing release is not 'not affected')"})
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
    out.append("## Triage")
    where = triage["what"]["where"]
    kind_text = triage["what"]["kind"]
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
    out.append("")
    out.append("## What")
    out.extend(_what_lines(what))
    out.append("")
    out.append("## Where")
    out.extend(_where_lines(what, reach))
    out.append("")
    out.append("## Versions")
    out.append(_versions_line(versions))
    out.append("")
    out.append("## Known as")
    out.append(_known_as(record["known_as"]))
    out.append("")
    out.append("## Not known")
    shown = _not_known_for_reader(record)
    out.extend(f"- {message}" for message in shown) if shown else out.append("- Nothing beyond the sections above.")
    out.append("")
    out.append("## Proof")
    out.extend(_proof_lines(record["proof"]))
    return "\n".join(out).rstrip() + "\n"


def _mark(scale: dict[str, Any]) -> str:
    return {"guess": " [guess]", "asked": " [you set this]"}.get(scale["basis"], "")


def _mib(n: int) -> str:
    """One unit family (binary) everywhere, so a size is never shown three ways."""
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.0f} MiB"
    if n >= 1024:
        return f"{n / 1024:.0f} KiB"
    return f"{n} bytes"


def _loc_text(loc: dict[str, Any] | None) -> str | None:
    if not loc or not loc.get("file"):
        return None
    line = loc.get("line", loc.get("line_start"))
    return f"{loc['file']}:{line}" if line else loc["file"]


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
    if what.get("cwe"):
        lines.append(f"Kind: {what['kind']} ({', '.join(what['cwe'])}).")
    return lines


def _where_lines(what: dict[str, Any], reach: dict[str, Any]) -> list[str]:
    here = _loc_text(what.get("location")) or (reach.get("library_function") or "not located")
    func = what.get("function")
    is_alloc = what.get("kind") == "huge-allocation"
    if func:
        site = f"{_short(func)} ({here})"
        fix = f"The request is made in {site}" if is_alloc else f"The place to fix is {site}"
    else:
        fix = f"The request is made at {here}" if is_alloc else f"The fault is at {here}"
    verdict = reach["verdict"]
    if verdict == "reached":
        proven = any(p.get("proven") for p in reach.get("paths", []))
        first = fix + (". A real consumer reaches it" + (" (replay confirmed)." if proven else " by a static path (possible, not proven)."))
    elif verdict == "no_path_found":
        tried = "; ".join(reach.get("tried", [])) or "the usual open paths"
        first = fix + f". No path from untrusted input was found (tried: {tried}). Not proven safe."
    elif verdict == "not_in_build":
        if _runtime_load_caveat(reach):
            first = (fix + ", and that code is not linked into this build. But run-time loading (a plugin, dlopen) "
                     "could still pull it in, and a static or sanitizer check can't see that \u2014 a replay is the real proof.")
        else:
            first = fix + ", but that code is not compiled into this build."
    else:
        first = fix + ". Reachability not yet checked."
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
    elif what.get("location", {}).get("file"):
        lines.append("(No source or decompilation attached; see the file and line above.)")
    return lines


def _known_as(known_as: dict[str, Any]) -> str:
    if known_as.get("cve"):
        return ", ".join(known_as["cve"])
    return known_as.get("note") or "No CVE matched (none was looked up, or there is none for first-party code)."


# Gaps already spoken for by a dedicated section; not repeated under "Not known" in the human report.
_GAPS_SHOWN_ELSEWHERE = {"NO_CVE_MATCH", "REACHABILITY_UNKNOWN", "NO_PATH_FOUND", "VERSIONS_UNKNOWN",
                         "VERSION_NOT_KNOWN", "FIXED_BUT_STILL_IN_NEWEST", "FIXED_NEWEST_UNCHECKED",
                         "GONE_WITHOUT_COMMIT", "RUNTIME_LOAD_NOT_COVERED"}


def _not_known_for_reader(record: dict[str, Any]) -> list[str]:
    return [gap["message"] for gap in record["not_known"] if gap["code"] not in _GAPS_SHOWN_ELSEWHERE]


def _fixed_releases(versions: dict[str, Any]) -> list[str]:
    """Release lines where the fix first shipped, from the find-fix `releases` list."""
    return [r["first_release"] for r in versions.get("releases", [])
            if isinstance(r, dict) and r.get("first_release")]


def _commit_id(versions: dict[str, Any]) -> str | None:
    commit = versions.get("commit")
    return commit.get("commit") if isinstance(commit, dict) else None


def _versions_line(versions: dict[str, Any]) -> str:
    verdict = versions.get("verdict", "unknown")
    affected = [a["release"] for a in versions.get("affected", [])
                if isinstance(a, dict) and a.get("release")]
    if verdict == "fixed":
        fixed = ", ".join(_fixed_releases(versions)) or "a later version"
        line = f"Fixed in {fixed}"
        cid = _commit_id(versions)
        line += f" (commit {cid})" if cid else ""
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
        return f"The crash stops at {fixed}, but the fix was not confirmed (a check failed). Not shown to be the fix."
    if verdict in ("still_there", "changed", "between", "not_found"):
        rels = ", ".join(affected) or "the versions tested"
        word = {"still_there": "Still present in", "changed": "Crashes differently in",
                "between": "Present in some of", "not_found": "Not reproduced on"}[verdict]
        return f"{word} {rels}."
    if verdict == "gone":
        return "Gone from the versions tested, but no fixing commit was found."
    return "Not worked out yet (the version check fills this in)."


def _proof_lines(proof: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for item in proof.get("inputs", []):
        lines.append(f"- Input: {item['file']}" + (f" ({_mib(item['bytes'])})" if item.get("bytes") else ""))
    for item in proof.get("logs", []):
        lines.append(f"- {item.get('tool', 'log')} report: {item['file']}")
    replay = proof.get("replay") or {}
    command = replay.get("spt_command")
    if command:
        lines.append("- Replay (with SPT):")
        lines.append("  ```")
        lines.append(f"  {command}")
        lines.append("  ```")
        if "<" in command and ">" in command:
            lines.append(f"  (fill in {', '.join(re.findall(r'<[^>]+>', command))} before running)")
    if replay.get("ask"):
        lines.append(f"- Without SPT: {replay['ask']}")
    return lines or ["- No evidence attached."]


# --------------------------------------------------------------------------- answer envelope

def answer(record: dict[str, Any]) -> dict[str, Any]:
    """Wrap the record as spt.answer/1. not_known travels as gaps."""
    gaps = list(record["not_known"])
    status = "partial" if gaps else "ok"
    return {"schema": "spt.answer/1", "data_schema": SCHEMA, "status": status,
            "gaps": gaps, "next": None, "data": record, "error": None}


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="finding_report.py", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    build = sub.add_parser("build")
    build.add_argument("finding")
    build.add_argument("--where", default="unknown",
                       choices=["product", "library", "harness", "environment", "unknown"])
    build.add_argument("--found-by", default="fuzzing", dest="found_by",
                       choices=["fuzzing", "sanitizer-test", "valgrind", "protocol-fuzzing", "scan"])
    build.add_argument("--committed-bytes", type=int, default=None, dest="committed")
    build.add_argument("--measured-on", default=None, dest="measured_on")
    build.add_argument("--frames", default=None,
                       help="a file of crash-stack frames (crash_report's frames, one per line), to name the caller")
    build.add_argument("--source-root", default=None, dest="source_root",
                       help="a source tree to read a few lines around the fix site from")
    build.add_argument("--source-context", type=int, default=3, dest="source_context")
    build.add_argument("--reachability", default=None,
                       help="a spt.reachability/1 answer (from `spt reachability`); fills the reachability block "
                            "and the how-easy score for this bug")
    build.add_argument("--find-fix", default=None, dest="find_fix",
                       help="a spt.find-fix/1 answer (from `spt find-fix`); fills the versions block and can "
                            "lower the haste when the bug is already fixed")
    for name in ("render", "answer"):
        sub.add_parser(name).add_argument("record")
    args = parser.parse_args(argv)
    if args.cmd == "build":
        try:
            finding = _as_finding(_load(args.finding))
            frames = None
            if args.frames:
                frames = [line.rstrip("\n") for line in _lines(args.frames) if line.strip()]
            reach_answer = _load(args.reachability) if args.reachability else None
            fix_answer = _load(args.find_fix) if args.find_fix else None
        except ValueError as exc:
            print(_error("NOT_A_FINDING", str(exc)))
            return 2
        record = build_record(finding, where=args.where, found_by=args.found_by,
                              committed_bytes=args.committed, measured_on=args.measured_on, stack_frames=frames,
                              source_root=args.source_root, source_context=args.source_context)
        # Fill the reachability and versions blocks from the answers, matching this bug by its own crash key
        # and crashing function (both already resolved on the record), then score again with them in place.
        if reach_answer is not None:
            block = reachability_from_answer(reach_answer, (record["what"].get("crash_key") or {}).get("value"))
            if block is not None:
                record["reachability"] = block
        if fix_answer is not None:
            block = versions_from_answer(fix_answer, bug_id=record["key"], function=record["what"].get("function"))
            if block is not None:
                record["versions"] = block
        if reach_answer is not None or fix_answer is not None:
            record = score(record)
        print(json.dumps(record, indent=2))
    elif args.cmd in ("render", "answer"):
        try:
            record = _load(args.record)
        except ValueError as exc:
            print(_error("CANNOT_READ_RECORD", str(exc)))
            return 2
        if args.cmd == "render":
            print(render(record), end="")
        else:
            print(json.dumps(answer(record), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
