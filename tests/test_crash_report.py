"""Tests of commands/crash_report.py on real crash logs (tests/fixtures/crash-logs) and on a few made-up ones."""

from __future__ import annotations

import hashlib
import json
import os
import re
import runpy
import shutil
import struct
import subprocess
import sys
import time
from collections import defaultdict
from itertools import combinations
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import crash_report  # noqa: E402
import qa_tools  # noqa: E402
from test_qa_protocol_findings import SARIF_SUBSET  # noqa: E402

FIXTURES = ROOT / "tests/fixtures/crash-logs/logs"


def _logs() -> dict[str, bytes]:
    """The logs by "build/case". A line ">>> case" starts each log in the file of its build."""
    logs = {}
    for path in sorted(FIXTURES.glob("*.txt")):
        text = path.read_bytes().replace(rb"\e[", b"\x1b[")  # see README.md there
        parts = re.split(rb"^>>> (\S+)\n", text, flags=re.M)
        logs.update({f"{path.stem}/{name.decode()}": log for name, log in zip(parts[1::2], parts[2::2])})
    return logs


LOGS = _logs()
REPORTS = {name: crash_report.parse_log(log) for name, log in LOGS.items()}

# The bug that a case shows, where the case does not have the bug's own name.
BUG_OF = {
    "visit30": "visit3", "endless-save": "endless-load", "mutual-list": "mutual-item", "mutual-all": "mutual-item",
    "signal-kill": "signal-raise", "signal-alarm": "signal-raise", "race-slow-fast": "race-fast-slow",
    "lock-order-turned": "lock-order", "found": "ABR",
    # The letters of values.c.
    "o": "add", "s": "shift", "t": "look-up", "P": "read-past", "oP": "read-past", "F": "read-freed", "oF": "read-freed",
    "1": "either-first", "2": "either-second", "3": "show-page", "4": "print-page", "n": "null-load",
    "gn": "null-load", "d": "divide", "gd": "divide", "u": "sort-users", "r": "sort-groups", "c": "abort-first",
    "e": "abort-second",
    "item-far": "item-near", "cast-inf": "cast-nan", "cast-big": "cast-nan",
}

# One bug with two keys: the logs whose key differs from that of the bug's other logs.
KNOWN_SPLITS = {
    # Valgrind does not say what is wrong with an access. Of an endless recursion it shows one function.
    "visit3": [["valgrind/visit3"]],
    "read-msg": [["valgrind/read-msg"]],
    "copy-name": [["valgrind/copy-name"]],
    "signal-raise": [["valgrind/signal-raise"]],
    "mutual-item": [["valgrind/mutual-item"]],
    "sort-recs": [["names-valgrind/sort-recs"]],
    # gdb does not say that the stack is full, or that a free() is wrong.
    "turn": [["names-gcc/turn"], ["names-gdb/turn"]],
    "close-in": [["glibc-gdb/close-in", "names-gdb/close-in"], ["names-clang/close-in"]],
    "close-out": [["glibc-gdb/close-out", "names-gdb/close-out"]],
    # Far past the end of the array there is no memory.
    "item-near": [["names-clang-nog/item-far", "names-clang/item-far", "names-gcc-nog/item-far", "names-gcc/item-far"]],
    # GCC 8 prints a lambda and a local template without the function around them.
    "each-row": [["clang-fixed/each-row"]],
    "run-later": [["clang-fixed/run-later"]],
    "queue-head": [["names-gcc-nog/queue-head"], ["names-gcc/queue-head"]],
    "queue-body": [["names-gcc-nog/queue-body"], ["names-gcc/queue-body"]],
    "in-thread": [["glibc-clang/in-thread"], ["glibc-gdb/in-thread"]],
    # With -g it also leaves out the class, if that is in an anonymous namespace.
    "pack": [["names-gcc/pack"]],
    "seal": [["names-gcc/seal"]],
    # LeakSanitizer's fast stack has no caller of malloc()'s caller in a program built with -O2.
    "lose-name": [["names-gcc-o2/lose-name"]],
    "lose-page": [["names-gcc-o2/lose-page"]],
    # An exception leaves a noexcept function: only GCC still has the function that threw it on the stack.
    "load-noexcept": [["clang-fixed/load-noexcept", "clang-static/load-noexcept"]],
    "save-noexcept": [["clang-fixed/save-noexcept", "clang-static/save-noexcept"]],
    # clang made the call a jump, so the caller is not on the stack.
    "pull-long": [["clang-fixed/pull-long"]],
    # A new function between the bug and main.
    "read-past": [["gcc-wrapped/P"]],
    # UBSan without ASan names another symptom.
    "look-up": [["gcc-ubsan-only/t"]],
    # A signal handler of the program calls abort(). Valgrind does not say what is wrong with an access.
    "null-load": [["clang-ubsan/gn", "gcc-ubsan/gn"], ["gcc-ubsan-only/n"], ["valgrind/n"]],
    "divide": [["clang-ubsan/gd", "gcc-ubsan/gd"]],
}
# Two bugs with one key.
KNOWN_JOINS = [
    {"either-first", "either-second"},  # two bugs of one kind in one function
    {"show-page", "print-page"},  # the callers differ only above the third function
    {"sort-users", "sort-groups"},  # one qsort() callback with two callers
    {"abort-first", "abort-second"},  # two abort() calls straight in main
    # Two functions with one name, called by one function: static in two files, overloads, specializations, operators.
    {"play-wav", "play-gif"}, {"load-head", "load-body"}, {"check-head", "check-body"}, {"print-head", "print-body"},
    # GCC calls each lambda "operator()", and leaves out a class in an anonymous namespace.
    {"queue-head", "queue-body"}, {"pack", "seal"},
    {"lose-name", "lose-page"},  # see KNOWN_SPLITS
]


def _bug(name: str) -> str:
    case = name.split("/")[1]
    return BUG_OF.get(case, case)


def test_every_pair_of_real_logs_has_the_right_answer_or_is_a_known_miss():
    assert len(LOGS) > 350
    parts: dict[str, list[list[str]]] = defaultdict(list)
    joins = set()
    for left, right in combinations(LOGS, 2):
        answer = crash_report.compare_keys(REPORTS[left]["crash_key"], REPORTS[right]["crash_key"])
        if answer == "equal" and _bug(left) != _bug(right):
            joins.add(frozenset((_bug(left), _bug(right))))
    for name, report in REPORTS.items():
        key = report["crash_key"]
        if key["basis"] != "functions":
            continue
        for part in parts[_bug(name)]:
            if crash_report.compare_keys(REPORTS[part[0]]["crash_key"], key) == "equal":
                part.append(name)
                break
        else:
            parts[_bug(name)].append([name])
    splits = {}
    for bug, groups in parts.items():
        groups.sort(key=lambda group: (len(group), group))
        if len(groups) > 1:
            splits[bug] = sorted(groups[:-1])
    assert splits == KNOWN_SPLITS
    assert joins == {frozenset(bugs) for bugs in KNOWN_JOINS}


def test_only_logs_that_cannot_have_a_key_have_none():
    without = {name: report["crash_key"]["basis"] for name, report in REPORTS.items() if not report["crash_key"]["value"]}
    assert without == {
        "gcc-nostack/first": "location", "gcc-nostack/second": "location", "gcc-nostack/third": "location",
        "gcc-pie/nested-bug": "none",
        # A lambda in a thread: there is no function of the program below it.
        **{name: "none" for name in (
            "names-gcc/start-reader", "names-gcc/start-writer", "names-valgrind/start-reader", "names-gcc-tsan/count-hits",
            "names-gcc-tsan/count-misses", "names-gcc-nog/start-reader", "names-gcc-nog/start-writer",
            "names-clang-tsan-nog/count-hits", "names-clang-tsan-nog/count-misses",
        )},
        **{f"{build}/{case}": "offsets" for build in ("stripped-1", "stripped-2", "stripped-again") for case in "PF"},
    }
    assert REPORTS["gcc-pie/nested-bug"]["crash_key"]["reason"] == "the report has no crash stack"
    assert "only function is a lambda" in REPORTS["names-gcc/start-reader"]["crash_key"]["reason"]
    assert REPORTS["names-gcc/start-reader"]["crash_key"]["suggestion"] == "out-of-bounds in operator()"
    places = {REPORTS[f"gcc-nostack/{case}"]["crash_key"]["suggestion"] for case in ("first", "second", "third")}
    assert places == {f"integer-overflow at {place}" for place in ("a/util.c:1:29", "a/util.c:3:30", "b/util.c:1:29")}


# Any change of these values needs a new crash_report.KEY_VERSION.
GOLDEN = {
    "gcc-fixed/read-msg": ("out-of-bounds", [["deep::Msg::operator bool", "read_msg"]]),
    "gcc-ubsan/3": ("out-of-bounds", [["read_at", "read_row", "read_page"]]),
    "clang-fixed/mutual-list": ("stack-exhaustion", [["parse_item", "parse_list"]]),
    "gcc-tsan/race-slow-fast": ("data-race", [["add_fast", "fast"], ["add_slow", "slow"]]),
    "clang-tsan/lock-order": ("lock-order", [["lock_left_right"], ["lock_right_left"]]),
    "gcc-ubsan/gn": ("abort", [["give_up", "load"]]),
    "gcc-static/bad-index": ("abort", [["bad_index"]]),
    "gcc-leaks/leak-small": ("memory-leak", [["leak_small"]]),
    "clang-msan/uninit": ("uninitialized", [["branch_on", "use_unset"]]),
    "gdb-threads/thread-null": ("bad-access", [["load_null", "null_reader"]]),
    "valgrind/copy-name": ("invalid-access", [["copy_name"]]),
    "names-gcc-nog/log-in": ("out-of-bounds", [["first", "message", "log_in"]]),
    "names-gcc-nog/flush": ("out-of-bounds", [["_send", "flush"]]),
    "names-gcc/early": ("out-of-bounds", [["Early::Early"]]),
    "names-clang-nog/start-reader": ("out-of-bounds", [["start_reader::{lambda}::operator()"]]),
    "names-clang-ubsan/cast-nan": ("float-cast", [["to_int"]]),
    "glibc-valgrind/need-name": ("abort", [["need", "need_name"]]),
    "glibc-gdb/close-in": ("abort", [["release", "close_in"]]),
    "glibc-clang/sort-keys": ("out-of-bounds", [["by_key"]]),
}


def test_golden_keys():
    assert crash_report.KEY_VERSION == "sptCrashKey/v1"
    for name, (kind, stacks) in GOLDEN.items():
        key = REPORTS[name]["crash_key"]
        text = json.dumps(["sptCrashKey/v1", "functions", "", kind, stacks], separators=(",", ":"))
        assert (name, key["kind"], key["stacks"]) == (name, kind, stacks)
        assert key["value"] == hashlib.sha256(text.encode()).hexdigest()
    assert REPORTS["gcc-fixed/read-msg"]["crash_key"]["value"] == (
        "45667b1ece9f2d9f51138686e4141b3f1f943477a136e4045fc9eeb45991839d"
    )
    # Every value and every reason of the sample logs in one number.
    everything = json.dumps({name: REPORTS[name]["crash_key"] for name in sorted(REPORTS)}, sort_keys=True)
    assert hashlib.sha256(everything.encode()).hexdigest() == (
        "c9871a6538e5bed0492f43846387faedf87ae98d9907ef41c86db61200d0bc4c"
    )


def test_the_old_hashes_keep_their_values():
    # The number comes from the code before crash_report.py. That code took libFuzzer's status lines for frames, and
    # did not see frames behind colour codes.
    names = [name for name in sorted(LOGS) if not re.search(rb"^#\d+\t\w|\x1b", LOGS[name], re.M)]
    assert set(LOGS) - set(names) == {"campaign/found", "color/leak-small", "color/race-fast-slow", "color/o"}
    old = [[name, *(REPORTS[name][field] for field in ("stack_hash", "dedup_hash", "similarity_key"))] for name in names]
    assert hashlib.sha256(json.dumps(old).encode()).hexdigest() == (
        "8488f63f2f4aa200d301feaf22bb1e531934073f7a764a5ffca4b65c153ee96a"
    )
    assert REPORTS["gcc-fixed/visit3"]["similarity_key"].startswith("asan:heap-buffer-overflow:#0 0x")
    free = _asan("drop /a.c:3", head="attempting free on address which was not malloc()-ed: 0x1")
    assert crash_report.parse_log(free)["similarity_key"] == "asan:bad-free:#0 0x1 in drop /a.c:3"
    # "valgrind -q" prints no line with its name. That code then kept no frame, but its frames are read now.
    quiet = b"==1== Conditional jump or move depends on uninitialised value(s)\n==1==    at 0x1: load (a.c:3)\n==1==\n"
    report = crash_report.parse_log(quiet)
    assert (report["frames"], report["crash_key"]["stacks"]) == (["load (a.c:3)"], [["load"]])
    assert report["similarity_key"] == "unknown:unknown:"


def test_access_and_null_deref_are_read_from_the_report():
    # A write past a buffer (invented symbols only).
    write = (b"==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
             b"WRITE of size 4 at 0x1 thread T0\n    #0 0x1 in widget_fill /src/app/widget.c:12\n")
    assert crash_report._access(write.decode()) == "write"
    assert crash_report.parse_log(write)["events"][0]["access"] == "write"
    # A read past a buffer.
    read = write.replace(b"WRITE of size 4", b"READ of size 2")
    assert crash_report.parse_log(read)["events"][0]["access"] == "read"
    # A null-pointer dereference: a near-zero address, no read/write size line.
    null = (b"==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)\n"
            b"    #0 0x1 in widget_step /src/app/widget.c:20\n")
    ev = crash_report.parse_log(null)["events"][0]
    assert ev["null_deref"] is True and ev["access"] is None


def test_a_null_struct_member_read_is_read_from_the_hint_lines():
    # The common null dereference: a member of a null struct, so the address is 0x4/0x8..., not all-zero.
    # ASan names the READ and the zero page on their own lines, below the heading; the heading alone would
    # miss both. (Invented symbols only.)
    seg = (b"==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000004 (pc 0x1 bp 0x2 sp 0x3 T0)\n"
           b"==1==The signal is caused by a READ memory access.\n"
           b"==1==Hint: address points to the zero page.\n"
           b"    #0 0x1 in widget_step /src/app/widget.c:20\n")
    ev = crash_report.parse_log(seg)["events"][0]
    assert ev["access"] == "read"      # the direction is taken from the separate signal line
    assert ev["null_deref"] is True    # the zero-page hint line, not the heading address
    assert ev["fault_address"] == 0x4  # the heading's address, as an int
    assert ev["pc"] == 0x1             # the heading's pc


def test_the_faulting_address_and_pc_are_read_from_the_heading():
    # pc == the address means the program jumped to a wild address (a corrupted code pointer). (Invented.)
    jump = (b"==1==ERROR: AddressSanitizer: SEGV on unknown address 0x414141410000 (pc 0x414141410000 bp 0x2 sp 0x3 T0)\n"
            b"==1==The signal is caused by a READ memory access.\n"
            b"    #0 0x414141410000 in ?? \n")
    ev = crash_report.parse_log(jump)["events"][0]
    assert ev["fault_address"] == 0x414141410000
    assert ev["pc"] == 0x414141410000


def test_a_fortify_abort_is_recorded_as_a_stopped_overflow():
    # The "*** buffer overflow detected ***" line comes BEFORE the abort heading, and the libc frames
    # (__fortify_fail) are filtered from the crash key, so the cause must be caught while parsing.
    # (Invented symbols only.)
    seg = (b"*** buffer overflow detected ***: terminated\n"
           b"==1==ERROR: AddressSanitizer: ABRT on unknown address 0x000000000000 (pc 0x5 bp 0x6 sp 0x7 T0)\n"
           b"    #0 0x5 in __fortify_fail /lib/fortify.c:1\n"
           b"    #1 0x6 in widget_fill /src/app/widget.c:30\n")
    ev = crash_report.parse_log(seg)["events"][0]
    assert ev["abort_cause"] == "fortify"
    assert ev["bp"] == 0x6 and ev["sp"] == 0x7


def test_a_stack_protector_abort_in_a_gdb_backtrace_is_not_mislabeled_fortify():
    # Real Rocky 8 (glibc 2.28) shape: a stack smash aborts through the SHARED helper
    # __fortify_fail_abort, which stands ABOVE __stack_chk_fail in the backtrace. The generic helper
    # must not win over the specific __stack_chk_fail frame. gdb log format, addresses blanked,
    # invented program symbols only.
    seg = (b"\nProgram received signal SIGABRT, Aborted.\n"
           b"0x1 in raise () from /lib64/libc.so.6\n"
           b"#0  0x1 in raise () from /lib64/libc.so.6\n"
           b"#1  0x2 in abort () from /lib64/libc.so.6\n"
           b"#2  0x3 in __libc_message () from /lib64/libc.so.6\n"
           b"#3  0x4 in __fortify_fail_abort () from /lib64/libc.so.6\n"
           b"#4  0x5 in __stack_chk_fail () from /lib64/libc.so.6\n"
           b"#5  0x6 in fill_name (src=<optimized out>) at smash.c:7\n"
           b"#6  0x7 in main (argc=<optimized out>, argv=<optimized out>) at smash.c:11\n")
    ev = crash_report.parse_log(seg)["events"][0]
    assert ev["abort_cause"] == "stack-protector"


def test_a_fortify_abort_in_a_gdb_backtrace_is_read_from_its_frames():
    # Same real shape for a FORTIFY_SOURCE catch: the gdb log carries no "*** buffer overflow ***"
    # message (gdb keeps the target's output out of its log), so the cause comes from __chk_fail.
    seg = (b"\nProgram received signal SIGABRT, Aborted.\n"
           b"0x1 in raise () from /lib64/libc.so.6\n"
           b"#0  0x1 in raise () from /lib64/libc.so.6\n"
           b"#1  0x2 in abort () from /lib64/libc.so.6\n"
           b"#2  0x3 in __libc_message () from /lib64/libc.so.6\n"
           b"#3  0x4 in __fortify_fail_abort () from /lib64/libc.so.6\n"
           b"#4  0x5 in __fortify_fail () from /lib64/libc.so.6\n"
           b"#5  0x6 in __chk_fail () from /lib64/libc.so.6\n"
           b"#6  0x7 in __strcpy_chk () from /lib64/libc.so.6\n"
           b"#7  0x8 in copy_label (src=<optimized out>) at fortify.c:5\n"
           b"#8  0x9 in main (argc=<optimized out>, argv=<optimized out>) at fortify.c:9\n")
    ev = crash_report.parse_log(seg)["events"][0]
    assert ev["abort_cause"] == "fortify"


def test_a_bare_fortify_message_with_sigabrt_becomes_a_stopped_overflow_abort():
    # A program built WITHOUT a sanitizer prints only glibc's message and aborts: no ASan report, no stack.
    # When the process really ended with SIGABRT that has to be recorded as an abort with its cause, not
    # left as an unclassified crash (which would score 2 instead of the guide's 3). (Invented name only.)
    log = b"*** buffer overflow detected ***: ./sample_app terminated\n"
    report = crash_report.parse_log(log, ended_signal="SIGABRT")
    assert report["events_total"] == 1
    ev = report["events"][0]
    assert ev["kind"] == "abort" and ev["abort_cause"] == "fortify"


def test_a_bare_stack_smash_message_with_sigabrt_becomes_an_abort():
    log = b"*** stack smashing detected ***: <unknown> terminated\n"
    report = crash_report.parse_log(log, ended_signal="SIGABRT")
    assert report["events_total"] == 1
    assert report["events"][0]["abort_cause"] == "stack-protector"


def test_a_printed_corruption_line_without_a_sigabrt_makes_no_event():
    # A program can print "*** stack smashing detected ***" itself, for example by echoing its input, and
    # exit normally or die with another signal. The bare-message abort is synthesized ONLY when the process
    # really ended with SIGABRT, so the line alone (no signal, or another signal) must make no event.
    line = b"*** stack smashing detected ***: ./echo_app terminated\n"
    assert crash_report.parse_log(line)["events_total"] == 0                       # exited normally
    assert crash_report.parse_log(line, ended_signal="")["events_total"] == 0      # no known signal
    assert crash_report.parse_log(line, ended_signal="SIGSEGV")["events_total"] == 0  # a different signal


def test_a_bare_assertion_line_alone_makes_no_synthetic_event():
    # "Assertion ... failed" can be printed from input, so a bare assertion line (no libc __assert_fail
    # frame, no other report) must NOT be turned into an abort event even on SIGABRT; only a real
    # corruption message is (assert is not in the corruption-cause set).
    report = crash_report.parse_log(b"app: a.c:7: do_it: Assertion `safe' failed.\n", ended_signal="SIGABRT")
    assert report["events_total"] == 0


def test_a_programs_own_assertion_is_recorded_as_the_abort_cause():
    seg = (b"app: lib/a.c:7: do_it: Assertion `n > 0' failed.\n"
           b"==1==ERROR: AddressSanitizer: ABRT on unknown address 0x0 (pc 0x1 bp 0x2 sp 0x3 T0)\n"
           b"    #0 0x1 in __assert_fail /lib/assert.c:1\n")
    ev = crash_report.parse_log(seg)["events"][0]
    assert ev["abort_cause"] == "assert"


def test_a_printed_assertion_line_is_not_proof_a_corruption_message_wins():
    # A program can print "Assertion ... failed" from its own input without any assertion firing. The
    # cause "assert" must come only from the libc __assert_fail frame; when the real cause is a corruption
    # message, that wins. (Invented symbols only.)
    forged = (b"widget: lib/a.c:7: do_it: Assertion `safe' failed.\n"
              b"free(): invalid pointer\n"
              b"==1==ERROR: AddressSanitizer: ABRT on unknown address 0x0 (pc 0x1 bp 0x2 sp 0x3 T0)\n"
              b"    #0 0x1 in __libc_message /lib/libc.c:1\n")
    ev = crash_report.parse_log(forged)["events"][0]
    assert ev["abort_cause"] == "heap-corruption"


def test_runaway_recursion_is_read_only_from_a_deep_saturated_stack():
    # Genuine runaway recursion fills the stack to the sanitizer's cap and never unwinds back to main, so
    # the printed stack is very deep. A few repeated frames above main are NOT recursion: the exhaustion
    # came from one big frame. (Invented symbols only.)
    def log(frames):
        head = b"==1==ERROR: AddressSanitizer: stack-overflow on address 0x7ffe00001000 (pc 0x1 bp 0x2 sp 0x3 T0)\n"
        return head + b"".join(f"    #{i} 0x1 in {f} /src/app/a.c:10\n".encode() for i, f in enumerate(frames))

    deep = crash_report.parse_log(log(["walk"] * 150))["events"][0]
    assert deep["kind"] == "stack-exhaustion" and deep["stack_recursion"] is True

    shallow = crash_report.parse_log(log(["item", "item", "item", "main"]))["events"][0]
    assert shallow["kind"] == "stack-exhaustion" and shallow["stack_recursion"] is False


def test_names_of_functions_hold_no_path_and_no_address():
    names = {name for report in REPORTS.values() for stack in report["crash_key"]["stacks"] for name in stack
             if report["crash_key"]["basis"] == "functions"}
    assert len(names) > 60
    assert not [name for name in names if "/" in name or "0x" in name or (" " in name and "operator " not in name)]


@pytest.mark.parametrize(
    "text, name",
    [
        ("read_len /src/app/a.c:3:4", "read_len"),
        ("deep::Msg::operator bool() const /src/app/a.cc:3", "deep::Msg::operator bool"),
        ("deep::Msg::operator std::vector<int, std::allocator<int> >() const /a.cc:3", "deep::Msg::operator std::vector"),
        ("T::operator unsigned int const*() const /a.cc", "T::operator unsigned int const*"),
        ("deep::Own::operator new(unsigned long) /src/app/a.cc:3", "deep::Own::operator new"),
        ("std::ostream& operator<< <char>(std::ostream&, int) (/src/bin/app+0x1)", "operator<<"),
        ("deep::Row::operator<(int) const /a.cc:3", "deep::Row::operator<"),
        ("deep::Row::operator()(int) const /a.cc:3", "deep::Row::operator()"),
        ("A::operator->() const /a.cc:3", "A::operator->"),
        ("std::vector<int, std::allocator<int> >::at(unsigned long) /usr/include/c++/8/bits/stl_vector.h:981", "std::vector::at"),
        ("unsigned long ns::pull<unsigned long>(unsigned long*, int) /a.cc:3", "ns::pull"),
        ("decltype(fp(fp0)) deep::Tree<int>::each<run()::$_0>(run()::$_0, int&) /a.cc:3", "deep::Tree::each"),
        ("run()::$_3::operator()(int) const /a.cc:3", "run::{lambda}::operator()"),
        ("run()::{lambda(int)#2}::operator()(int) const /a.cc:3", "run::{lambda}::operator()"),
        ("run()::<lambda(int)>::operator()(int) const /a.cc:3", "run::{lambda}::operator()"),
        ("_ZZ3runvENK3$_1clIiEEDaT_ /a.cc:3", "_ZZ3runvENK3$_clIiEEDaT_"),
        ("ns::(anonymous namespace)::hidden(char*) /a.cc:3", "ns::hidden"),
        ("tagged[abi:v2](char*) /a.cc:3", "tagged"),
        ("copy(int) [clone .part.0] (/src/bin/app+0x1)", "copy"),
        ("copy(int) (.cold) a.o", "copy"),
        ("copy.constprop.2.cold /a.c:3", "copy"),
        ("copy.lto_priv.0 /a.c:3", "copy"),
        ("copy.llvm.123456 /a.c:3", "copy"),
        ("Held::~Held() /a.cc:3", "Held::~Held"),
        ("f(int (*)(char)) /src/my dir/a.c:3:4", "f"),
        ("f /src/my dir (2)/a.c", "f"),
        ("memcpy@@GLIBC_2.14", "memcpy"),
        ("read_name (p=0x5555 \"x\", n=8) at parse.c:3", "read_name"),
        ("A<(1>2)>::f() /a.cc:3", "A::f"),
        # No name.
        ("/src/my dir/lib.so", ""),
        ("<null>", ""),
        ("??", ""),
        ("", ""),
        ("f<int /a.cc:3", ""),
        ("-[Reader open] /a.m:3", ""),
    ],
)
def test_read_name(text, name):
    assert crash_report.read_name(text)[0] == name


def _asan(*frames: str, head: str = "heap-buffer-overflow on address 0x1") -> bytes:
    return (f"==1==ERROR: AddressSanitizer: {head}\n" + "".join(
        f"    #{number} 0x{number + 1:x} {'in ' + frame if frame[0] != ' ' else frame}\n" for number, frame in enumerate(frames)
    )).encode()


def _key(log: bytes, **kwargs) -> dict:
    return crash_report.parse_log(log, **kwargs)["crash_key"]


def test_a_function_of_the_program_may_have_a_runtime_name():
    # With a source file it is the program's. Without one it is the C library's, linked in by clang.
    for name in ("malloc", "memcpy(void*, void const*, unsigned long)", "fuzzer::step()", "std::own()",
                 "operator new(unsigned long)", "execute_native_thread_routine"):
        own = _key(_asan(f"{name} /src/app/pool.cc:3", "load /src/app/a.cc:9"))
        library = _key(_asan(f"{name} (/src/bin/app+0x12)", "load /src/app/a.cc:9"))
        assert own["stacks"] == [[crash_report.read_name(name)[0], "load"]]
        assert library["stacks"] == [["load"]]
    # glibc's debug information gives its frames a source file, without the folder of the build. The name must fit too.
    for name, place in (("raise", "../sysdeps/unix/sysv/linux/raise.c:50"), ("abort", "abort.c:79"), ("qsort", "msort.c:287")):
        for own_place in (f"/src/app/{place.rsplit('/')[-1]}", "src/pool.c:3"):
            own = _key(_asan(f"{name} {own_place}", "load /src/app/a.cc:9", head="ABRT on unknown address"))
            assert own["stacks"] == [[name, "load"]], own_place
        library = _key(_asan(f"{name} {place}", "load /src/app/a.cc:9", head="ABRT on unknown address"))
        assert library["stacks"] == [["load"]]
    assert _key(_asan("store abort.c:79", "load /src/app/a.cc:9"))["stacks"] == [["store", "load"]]
    # C functions with almost the name of one of the C library's.
    for name in ("message", "_send", "chk_fail", "clone", "str__len"):
        assert _key(_asan(f"{name} (/src/bin/app+0x12)", "load (/src/bin/app+0x34)"))["stacks"] == [[name, "load"]]
        assert _key(_asan("load (/src/bin/app+0x34)", f"{name} (/src/bin/app+0x12)"))["stacks"] == [["load", name]]


def test_start_up_code_ends_the_stack():
    for name in (
        "_GLOBAL__sub_I__Z5cellsi (/src/bin/app+0x1)", "_GLOBAL__sub_I_a.cc /src/app/a.cc", "__libc_csu_init (/src/bin/app+0x1)",
        "__static_initialization_and_destruction_0 /src/app/a.cc:9", "__cxx_global_var_init.5 /src/app/a.cc:9",
        "start_thread (/lib64/libpthread.so.0+0x1)", "start_thread pthread_create.c:479:8", "clone (/lib64/libc.so.6+0x1)",
    ):
        assert _key(_asan("load /src/app/a.cc:3", name, "above /src/app/a.cc:12"))["stacks"] == [["load"]], name
        key = _key(_asan(name))
        assert (key["value"], key["reason"]) == (None, "the crash stack holds only runtime and start-up code"), name
    # A project's own function of that name.
    assert _key(_asan("load /src/app/a.c:3", "start_thread /src/app/pool.c:9", "serve /src/app/a.c:12"))["stacks"] == [
        ["load", "start_thread", "serve"]
    ]


def test_a_folder_of_the_project_may_have_the_name_of_a_runtime_folder():
    for own, runtime in (
        ("/src/app/sysdeps/pool.c:3", "../sysdeps/x86_64/pool.c:3"),
        ("/src/app/libgcc/pool.c:3", "../../../libgcc/unwind.inc:3"),
        ("/src/app/include/c++/pool.h:3", "/opt/gcc/include/c++/8/bits/pool.h:3"),
        ("/src/app/vector.h:3", "stl_vector.h:3"),
    ):
        assert _key(_asan(f"grow {own}", "load /src/app/a.cc:9"))["stacks"] == [["grow", "load"]], own
        assert _key(_asan(f"grow {runtime}", "load /src/app/a.cc:9"))["stacks"] == [["load"]], runtime


def test_main_is_used_only_if_nothing_else_is_left():
    assert _key(_asan("load /a.c:1", "main /a.c:9", "f /a.c:12"))["stacks"] == [["load"]]
    assert _key(_asan("main /a.c:9", "__libc_start_main (/lib64/libc.so.6+0x1)"))["stacks"] == [["main"]]
    assert _key(_asan("memcpy (/src/bin/app+0x1)", "LLVMFuzzerTestOneInput /a.c:9", "fuzzer::Fuzzer::Run() (/src/bin/app+0x2)"))[
        "stacks"
    ] == [["LLVMFuzzerTestOneInput"]]


def test_recursion_counts_once():
    deep = _key(_asan("leaf /a.c:1", *["visit /a.c:3"] * 9, "walk /a.c:5", "main /a.c:9"))
    assert deep == _key(_asan("leaf /a.c:1", "visit /a.c:3", "walk /a.c:5", "main /a.c:9"))
    assert deep["stacks"] == [["leaf", "visit", "walk"]]


def test_a_path_in_an_unreadable_frame_gives_no_key():
    key = _key(_asan("-[Reader open] /src/app/reader.m:3", "load /a.c:1"))
    assert (key["value"], key["basis"]) == (None, "none")
    assert "no readable name" in key["reason"]


def test_a_race_without_its_second_stack_has_only_a_suggestion():
    # Made up: ThreadSanitizer prints this line when its history no longer holds the other thread's stack.
    # The stacks that say where the threads were created are still there, and are no replacement.
    whole = LOGS["clang-tsan/race-fast-slow"].decode()
    lost = re.sub(r"(  Previous write .*\n)(?:    #.*\n)+", r"\1    [failed to restore the stack]\n", whole)
    assert lost != whole and "created by main thread at:\n    #0 " in lost
    key = _key(lost.encode())
    assert (key["value"], key["basis"], len(key["stacks"])) == (None, "partial", 1)
    assert crash_report.compare_keys(key, REPORTS["clang-tsan/race-fast-slow"]["crash_key"]) == "not_comparable"


def test_gdb_with_all_threads_and_no_word_about_the_crashing_one_gives_no_key():
    # Made up: the same output without the lines that name thread 3.
    log = LOGS["gdb-threads/thread-null"].decode()
    assert REPORTS["gdb-threads/thread-null"]["crash_key"]["value"]
    log = re.sub(r"(?ms)^Thread 3 \"gcc_plain\" received (.*?)\n.*?\n(?=\nThread 3 )", r"Program received \1\n", log)
    key = _key(log.encode())
    assert (key["value"], key["basis"]) == (None, "none")
    assert "several threads" in key["reason"]


def test_a_signal_handler_hides_the_function_it_interrupted_unless_it_aborts():
    log = (
        "Program received signal {}, x.\n#0  0x1 in on_signal (sig=10) at a.c:4\n#1  <signal handler called>\n"
        "#2  0x2 in {} () at a.c:9\n#3  0x3 in main () at a.c:20\n"
    )
    assert _key(log.format("SIGSEGV", "one").encode())["stacks"] == [["on_signal"]]
    assert _key(log.format("SIGABRT", "one").encode())["stacks"] == [["on_signal", "one"]]


def test_compare_keys():
    key = _key(_asan("load /a.c:1"))
    assert crash_report.compare_keys(key, dict(key)) == "equal"
    assert crash_report.compare_keys(key, _key(_asan("save /a.c:1"))) == "different"
    for field, value in (("version", "sptCrashKey/v2"), ("basis", "offsets"), ("build", "1"), ("value", None)):
        assert crash_report.compare_keys(key, {**key, field: value}) == "not_comparable"
    nothing = _key(b"")
    assert crash_report.compare_keys(nothing, nothing) == "not_comparable"
    assert crash_report.compare_keys(key, {}) == "not_comparable"


def test_offsets_are_compared_only_inside_one_known_build():
    one = {"name": "stripped", "sha256": "1" * 64, "build_id": "aa11", "build": "aa11"}
    two = {**one, "build_id": "", "build": "sha256:" + "2" * 64}
    first, second = _key(LOGS["stripped-1/P"], binary=one), _key(LOGS["stripped-2/P"], binary=one)
    assert first["basis"] == "offsets" and first["build"] == "aa11"
    assert first["stacks"][0][0].startswith("aa11+0x")
    assert crash_report.compare_keys(first, second) == "equal"
    assert crash_report.compare_keys(first, _key(LOGS["stripped-1/F"], binary=one)) == "different"
    assert crash_report.compare_keys(first, _key(LOGS["stripped-again/P"], binary=two)) == "not_comparable"
    assert crash_report.compare_keys(first, REPORTS["gcc-ubsan/P"]["crash_key"]) == "not_comparable"
    # Another file's build is not the build of this module.
    other = _key(LOGS["stripped-1/P"], binary={**one, "name": "other"})
    assert other["value"] is None and other["reason"] == "the build of stripped is not known"
    # clang prints the build ID in the log.
    clang = REPORTS["stripped-clang/P"]["crash_key"]
    assert clang["value"] and re.fullmatch(r"[0-9a-f]{40}", clang["build"])
    # The name of the file does not count: a copy of the program can have another one.
    copy = _key(LOGS["stripped-clang/P"].replace(b"/src/bin/stripped_clang", b"/tmp/copy"))
    assert b"/tmp/copy+0x" in LOGS["stripped-clang/P"].replace(b"/src/bin/stripped_clang", b"/tmp/copy") and copy == clang
    for name in ("app", "app-copy"):
        assert _key(_asan("load /a.c:3", f" (/src/bin/{name}+0x12)"))["stacks"] == [["load", "in ?"]]


def test_the_order_of_the_sides_of_a_race_does_not_matter():
    side = "    #0 0x1  (/src/bin/%s+0x%d) (BuildId: %s)\n\n"
    left, right = side % ("app", 12, "bb" * 20), side % ("plugin.so", 34, "aa" * 20)
    log = "WARNING: ThreadSanitizer: data race (pid=1)\n  Write of size 4 at 0x1 by thread T2:\n{}  Previous write of size 4 at 0x1 by thread T1:\n{}"
    keys = [_key(log.format(*sides).encode()) for sides in ((left, right), (right, left))]
    assert keys[0] == keys[1] and keys[0]["value"]
    assert keys[0]["build"] == "aa" * 20 + "," + "bb" * 20


@pytest.mark.parametrize(
    "text, kind",
    [
        ("nan is outside the range of representable values of type 'int'", "float-cast"),
        ("1e+20 is outside the range of representable values of type 'int'", "float-cast"),
        ("call to function heap-use-after-free(int) through pointer to incorrect function type 'void (*)()'", "function-type"),
        ("division of -2147483648 by -1 cannot be represented in type 'int'", "arithmetic"),
        ("addition of unsigned offset to 0x1 overflowed to 0x0", "pointer-overflow"),
        ("member call on null pointer of type 'data race'", "null-pointer"),
        ("load of value 7, which is not a valid value for type 'division by zero'", "load-of-value-which-is-not-a-valid-value-for-type"),
        ("timeout after 3 seconds", "timeout"),
    ],
)
def test_kind_of(text, kind):
    assert crash_report.kind_of(text) == kind


@pytest.mark.parametrize("head", ["timeout after 3 seconds", "out-of-memory (used: 70Mb; limit: 64Mb)"])
def test_a_program_that_libfuzzer_stopped_gets_only_a_suggestion(head):
    # Where the program was when the time or the memory ran out is chance.
    key = _key(_asan("step_a /src/app/a.c:3", "LLVMFuzzerTestOneInput /src/app/a.c:9").replace(
        b"AddressSanitizer: heap-buffer-overflow on address 0x1", b"libFuzzer: " + head.encode()))
    assert (key["value"], key["basis"], key["stacks"]) == (None, "none", [])
    assert key["suggestion"].endswith(" in step_a") and key["reason"].startswith("libFuzzer stopped the program")


# GCC 8.5 on Rocky 8: malloc() of a length from the input, reached from two callers. calloc() gives no "WARNING" line.
REFUSED = """\
{note}==22==AddressSanitizer's allocator is terminating the process instead of returning 0
==22==If you don't like this behavior set allocator_may_return_null=1
==22==AddressSanitizer CHECK failed: ../../../../libsanitizer/sanitizer_common/sanitizer_allocator.cc:216 "((0)) != (0)" (0x0, 0x0)
    #0 0x7feb08e5c256  (/lib64/libasan.so.5+0xfb256)
    #1 0x7feb08e7959d in __sanitizer::CheckFailed(char const*, int, char const*, unsigned long long, unsigned long long) (/lib64/libasan.so.5+0x11859d)
    #2 0x7feb08d88f9a  (/lib64/libasan.so.5+0x27f9a)
    #3 0x7feb08e50b7e in __interceptor_malloc (/lib64/libasan.so.5+0xefb7e)
    #4 0x40098d in grow /in/a.c:4
    #5 {address} in {caller} /in/a.c:6
    #6 0x400b3e in main /in/a.c:8
    #7 0x7feb089ae5c4 in __libc_start_main (/lib64/libc.so.6+0x235c4)
"""


def test_an_allocation_that_gcc_8_refuses_is_a_report_with_a_key():
    note = "==22==WARNING: AddressSanitizer failed to allocate 0xffffffffffff0000 bytes\n"
    log = REFUSED.format(note="", address="0x400a73", caller="load")
    report = crash_report.parse_log(log.encode())
    event, = report["events"]
    assert (report["parse_status"], report["sanitizer"], report["crash_type"]) == ("parsed", "asan", "huge-allocation")
    assert (event["fatal"], event["kind"], report["crash_key"]["stacks"]) == (True, "huge-allocation", [["grow", "load"]])
    again = _key(REFUSED.format(note=note, address="0x400a99", caller="load").encode())
    other = _key(REFUSED.format(note=note, address="0x400a73", caller="save").encode())
    assert again["value"] == report["crash_key"]["value"] != other["value"]
    # A harmless error before it is not what ended the program.
    both = crash_report.parse_log(b"/in/a.c:3:5: runtime error: division by zero\n" + log.encode())
    assert [event["fatal"] for event in both["events"]] == [False, True] and both["main_event"] == 1
    assert crash_report.check_signal(both, "SIGABRT")


def test_a_signal_that_is_no_crash_gives_no_key():
    log = "Program received signal {}, x.\n#0  0x1 in wait_all () at a.c:4\n#1  0x3 in main () at a.c:20\n"
    assert _key(log.format("SIGSEGV").encode())["stacks"] == [["wait_all"]]
    key = _key(log.format("SIGINT").encode())
    assert (key["value"], key["reason"]) == (None, "SIGINT is not a signal of a crash")


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def _events(name: str) -> list[tuple]:
    return [(event["tool"], event["kind"], event["fatal"], event["same_place_as"]) for event in REPORTS[name]["events"]]


def test_status_lines_of_libfuzzer_are_not_frames():
    report = REPORTS["campaign/found"]
    assert re.search(rb"^#\d+\tINITED", LOGS["campaign/found"], re.M)
    assert report["frames"][0].startswith("#0 0x")
    assert report["crash_key"] == REPORTS["campaign-replay/found"]["crash_key"]
    # A frame may have no address and one space.
    assert crash_report.parse_log(b"ERROR: AddressSanitizer: x\n  #0 sample /a.c:4:3\n")["source_location"] == "/a.c:4:3"


def test_colour_codes_do_not_hide_a_report():
    for name, plain in (("color/leak-small", "gcc-leaks/leak-small"), ("color/race-fast-slow", "gcc-tsan/race-fast-slow"),
                        ("color/o", "clang-ubsan/o")):
        assert b"\x1b[1m" in LOGS[name]
        assert REPORTS[name]["crash_key"] == REPORTS[plain]["crash_key"]
        assert REPORTS[name]["crash_key"]["value"] and "\x1b" not in json.dumps(REPORTS[name])


def test_numbered_lines_of_the_program_are_not_frames():
    # GCC 8.5's UBSan prints no last line, so what the program prints next could belong to its report.
    head = "/a.c:%d:2: runtime error: signed integer overflow: 1 + 2\n"
    for printed in ("#1 widget\n#2 widget\n", "#0 widget\n#1 widget\n"):
        report = crash_report.parse_log((head % 1 + printed + head % 5 + printed).encode())
        assert [event["crash_key"]["basis"] for event in report["events"]] == ["location", "location"]
        report = crash_report.parse_log((head % 1 + "    #0 0x1 in load /a.c:1\n" + printed.replace("#1", "#7")).encode())
        assert report["crash_key"]["stacks"] == [["load"]]
        assert report["events"][0]["frame_count"] == 1
    # A line between the heading and the stack, and one inside the stack.
    log = _asan("load /a.c:1", "save /a.c:2").decode().split("\n")
    log = "\n".join([log[0], "#7 item done", log[1], "#9 item done", *log[2:]])
    report = crash_report.parse_log(log.encode())
    assert (report["crash_key"]["stacks"], report["top_frame"]) == ([["load", "save"]], "#0 0x1 in load /a.c:1")
    event = report["events"][0]
    assert report["frames"][event["frame_start"]] == report["top_frame"]
    assert report["frames"][event["frame_start"] + event["frame_count"] - 1] == "#1 0x2 in save /a.c:2"


def test_the_line_of_a_report_is_the_line_of_the_file():
    for noise in ("1%\r2%\r3%\n", "a\fb\vc\n", "a\x85b\u2028c\u2029d\x1ce\n", "a\r\n"):
        log = noise.encode() * 3 + _asan("load /a.c:3")
        report = crash_report.parse_log(log)
        assert report["events"][0]["line"] == 4, noise
        assert report["crash_key"]["stacks"] == [["load"]]
    # A report may start in the middle of such a line.
    report = crash_report.parse_log(b"1%\r" + _asan("load /a.c:3").replace(b"\n", b"\r\n"))
    assert (report["events"][0]["line"], report["top_frame"]) == (1, "#0 0x1 in load /a.c:3")
    report = crash_report.parse_log(b"1%\r/a.c:1:2: runtime error: division by zero\n")
    assert report["events"][0]["source_location"] == "/a.c:1:2"


def test_the_main_report_is_the_one_that_stopped_the_program():
    for name, tool, crash_type in (("gcc-ubsan/oP", "asan", "heap-buffer-overflow"), ("gcc-ubsan/oF", "asan", "heap-use-after-free")):
        report = REPORTS[name]
        assert _events(name) == [("ubsan", "integer-overflow", False, None), (tool, report["crash_key"]["kind"], True, None)]
        assert (report["sanitizer"], report["crash_type"], report["main_event"]) == (tool, crash_type, 1)
        assert report["top_frame"] == report["events"][1]["top_frame"]
        assert report["top_frame"] in report["frames"][report["events"][1]["frame_start"]:]
        assert any("2 reports" in text for text in report["limitations"])
        # The harmless report has a key of its own.
        assert report["events"][0]["crash_key"]["value"] == REPORTS["gcc-ubsan/o"]["crash_key"]["value"]
    assert crash_report.compare_keys(REPORTS["gcc-ubsan/oP"]["crash_key"], REPORTS["gcc-ubsan/oF"]["crash_key"]) == "different"


def test_two_reports_about_one_line_are_marked():
    for name in ("gcc-ubsan/n", "gcc-ubsan/d", "clang-ubsan/d"):
        assert [event["same_place_as"] for event in REPORTS[name]["events"]] == [1, None], name
    assert [event["kind"] for event in REPORTS["gcc-ubsan/d"]["events"]] == ["arithmetic", "arithmetic"]
    # A bad index, and the read that follows from it.
    assert [event["kind"] for event in REPORTS["gcc-ubsan-only/t"]["events"]] == ["index", "out-of-bounds"]


def test_every_leak_is_a_report():
    assert [event["crash_key"]["stacks"] for event in REPORTS["gcc-leaks/leak-both"]["events"]] == [
        [["leak_large"]], [["leak_small"]]
    ]
    assert REPORTS["gcc-leaks/leak-both"]["events"][1]["crash_key"] == REPORTS["gcc-leaks/leak-small"]["crash_key"]


@pytest.mark.parametrize("build", ["fuzz", "gcc-replay", "gcc-ubsan-only"])
def test_a_sanitizer_that_stops_the_program_is_not_a_second_bug(build):
    report = REPORTS[f"{build}/total"]
    assert _events(f"{build}/total") == [("ubsan", "integer-overflow", build != "gcc-ubsan-only", None)]
    assert report["sanitizer"] == "ubsan" and report["crash_type"].startswith("signed integer overflow")
    if build != "gcc-ubsan-only":
        assert b"ABRT" in LOGS[f"{build}/total"] or b"deadly signal" in LOGS[f"{build}/total"]


@pytest.mark.parametrize("name", ["gcc-quiet-stop/total", "gdb-stop/total", "gdb-stop-clang/total"])
def test_a_stack_of_the_abort_is_the_stack_of_the_report_that_caused_it(name):
    # UBSan printed no stack in the first log.
    report = REPORTS[name]
    assert _events(name) == [("ubsan", "integer-overflow", True, None)]
    assert report["crash_key"] == REPORTS["gcc-replay/total"]["crash_key"]
    event = report["events"][0]
    stack = report["frames"][event["frame_start"]: event["frame_start"] + event["frame_count"]]
    assert " in total " in report["top_frame"] and stack[0] == report["top_frame"]
    assert any(" in main " in line for line in stack) and not any("__ubsan_" in line for line in stack)


@pytest.mark.parametrize("name", ["fuzz/total", "gdb-stop/total", "gdb-stop-clang/total"])
def test_libfuzzer_and_gdb_give_a_report_without_a_stack_theirs(name):
    # Made up: the same logs without UBSan's own stack.
    log = re.sub(rb"(?:^    #.*\n)+", b"", LOGS[name], count=1, flags=re.M)
    assert log != LOGS[name]
    report = crash_report.parse_log(log)
    assert [(event["tool"], event["fatal"]) for event in report["events"]] == [("ubsan", True)]
    assert report["crash_key"] == REPORTS[name]["crash_key"]


# What libFuzzer prints after abort() in fall(), in a clang build with one of these sanitizers. Shortened.
CRASH_IN_FALL = (
    b"    #1 0x437482 in fuzzer::PrintStackTrace() (/src/app/h+0x437482)\n"
    b"    #2 0x41d323 in fuzzer::Fuzzer::CrashCallback() (/src/app/h+0x41d323)\n    #3 %s\n"
    b"    #4 0x76df2218298f  (/lib64/libpthread.so.0+0x1298f)\n    #5 0x76df2121456e in raise (/lib64/libc.so.6+0x3756e)\n"
    b"    #6 0x76df211feee4 in abort (/lib64/libc.so.6+0x21ee4)\n    #7 0x4d3b10 in fall /src/app/h.c:9:52\n"
    b"    #8 0x4d3afc in LLVMFuzzerTestOneInput /src/app/h.c:29:65\n\nSUMMARY: libFuzzer: deadly signal\n"
)
OWN_CALL = (
    b"==================\nWARNING: ThreadSanitizer: signal-unsafe call inside of a signal (pid=7)\n"
    b"    #0 malloc <null> (h+0x46b4a0)\n    #1 __fopen_internal <null> (libc.so.6+0x6fc0e)\n    #2 fall /src/app/h.c:9:52 (h+0x400b9f)\n\n"
    b"SUMMARY: ThreadSanitizer: signal-unsafe call inside of a signal (/src/app/h+0x46b4a0) in malloc\n==================\n"
)


def test_the_handler_of_a_signal_is_not_where_the_program_failed():
    # MemorySanitizer and ThreadSanitizer have a handler of their own below libFuzzer's.
    head = b"==7== ERROR: libFuzzer: deadly signal\n    #0 0x467b29 in __sanitizer_print_stack_trace (/src/app/h+0x467b29)\n"
    memory = _key(head + CRASH_IN_FALL % b"0x4c5c4d in SignalAction(int, void*, void*) msan_interceptors.cpp.o")
    thread = _key(head + CRASH_IN_FALL % b"0x475db0 in sighandler(int, __sanitizer::__sanitizer_siginfo*, void*) <null> (h+0x475db0)")
    assert memory == thread and (memory["kind"], memory["stacks"]) == ("abort", [["fall"]])


def test_thread_sanitizer_reports_the_calls_of_libfuzzers_handler_and_they_are_no_errors():
    race = LOGS["clang-tsan/race-fast-slow"]
    log = (
        race + b"==7== ERROR: libFuzzer: deadly signal\n" + OWN_CALL * 2
        + b"    #0 __sanitizer_print_stack_trace <null> (h+0x4eb46e)\n"
        + CRASH_IN_FALL % b"sighandler(int, __sanitizer::__sanitizer_siginfo*, void*) <null> (h+0x475db0)" + OWN_CALL
    )
    report = crash_report.parse_log(log)
    assert [(event["tool"], event["kind"]) for event in report["events"]] == [("tsan", "data-race"), ("libfuzzer", "abort")]
    assert report["main_event"] == 1 and report["crash_key"]["stacks"] == [["fall"]]
    crash = report["events"][1]
    stack = report["frames"][crash["frame_start"]: crash["frame_start"] + crash["frame_count"]]
    assert "__sanitizer_print_stack_trace" in stack[0] and not any("malloc" in line for line in stack)
    # Without a crash of libFuzzer it is a report about the program.
    assert [event["kind"] for event in crash_report.parse_log(race + OWN_CALL)["events"]][1].startswith("signal-unsafe")


def test_libfuzzer_reports_the_abort_of_memory_sanitizer_and_it_is_no_second_crash():
    # clang's MemorySanitizer in a libFuzzer campaign.
    log = (
        b"==7==WARNING: MemorySanitizer: use-of-uninitialized-value\n"
        b"    #0 0x4d3c7d in uninit /src/app/h.c:11:92\n    #1 0x4d3afc in LLVMFuzzerTestOneInput /src/app/h.c:29:65\n\n"
        b"SUMMARY: MemorySanitizer: use-of-uninitialized-value /src/app/h.c:11:92 in uninit\nExiting\n"
        b"==7== ERROR: libFuzzer: deadly signal\n"
        b"    #0 0x467b29 in __sanitizer_print_stack_trace (/src/app/h+0x467b29)\n"
        b"    #1 0x41d323 in fuzzer::Fuzzer::CrashCallback() (/src/app/h+0x41d323)\n"
        b"    #2 0x4c5c4d in SignalAction(int, void*, void*) msan_interceptors.cpp.o\n"
        b"    #3 0x76df2218298f  (/lib64/libpthread.so.0+0x1298f)\n    #4 0x76df211feee4 in abort (/lib64/libc.so.6+0x21ee4)\n"
        b"    #5 0x44ee3d in __sanitizer::Die() (/src/app/h+0x44ee3d)\n"
        b"    #6 0x4664e2 in __msan_warning_noreturn (/src/app/h+0x4664e2)\n"
        b"    #7 0x4d3c7d in uninit /src/app/h.c:11:92\n    #8 0x4d3afc in LLVMFuzzerTestOneInput /src/app/h.c:29:65\n\n"
    )
    report = crash_report.parse_log(log)
    assert [(event["tool"], event["kind"], event["fatal"]) for event in report["events"]] == [("msan", "uninitialized", True)]
    assert report["crash_key"]["stacks"] == [["uninit"]]


def test_valgrind_reports_a_bad_access_and_the_signal_it_raised_as_one_crash():
    assert b"Invalid read" in LOGS["valgrind/n"] and b"default action of signal 11" in LOGS["valgrind/n"]
    assert _events("valgrind/n") == [("valgrind", "invalid-access", True, None)]
    assert REPORTS["valgrind/n"]["crash_type"] == "invalid-read"
    # Two headings and one stack: the last one counts.
    assert [event["kind"] for event in REPORTS["valgrind/mutual-item"]["events"]] == ["stack-exhaustion"]


def test_valgrind_reports_only_the_memory_that_is_lost_for_certain():
    record = "==1== 8 bytes in 1 blocks are %s in loss record 1 of 2\n==1==    at 0x1: malloc (vg_replace_malloc.c:381)\n==1==    by 0x2: load (a.c:%d)\n==1==\n"
    report = crash_report.parse_log("".join(
        record % each for each in (("possibly lost", 1), ("still reachable", 2), ("definitely lost", 3))).encode())
    assert [(event["kind"], event["crash_key"]["stacks"]) for event in report["events"]] == [("memory-leak", [["load"]])]
    assert report["frames"][report["events"][0]["frame_start"] + 1] == "load (a.c:3)"


def test_a_caller_that_knows_how_the_program_ended_names_the_last_report():
    log = b"/a.c:1:2: runtime error: index 4 out of bounds\n    #0 0x1 in one /a.c:1\n/a.c:3:4: runtime error: division by zero\n    #0 0x1 in two /a.c:3\n"
    assert crash_report.parse_log(log)["main_event"] == 0
    stopped = crash_report.parse_log(log, stopped=True)
    assert (stopped["main_event"], stopped["events"][1]["fatal"], stopped["crash_key"]["stacks"]) == (1, True, [["two"]])
    # A report that is fatal by itself stays the main one.
    assert crash_report.parse_log(_asan("f /a.c:1") + log, stopped=True)["main_event"] == 0


@pytest.mark.parametrize(
    "log, expected",
    [
        (b"SUMMARY: AddressSanitizer: heap-buffer-overflow a.c:3 in f\n", ("asan", "asan-error", "out-of-bounds")),
        (b"AddressSanitizer:DEADLYSIGNAL\n", ("asan", "deadly-signal", "deadly-signal")),
        (b"==1==ERROR: FooSanitizer: new kind on address 0x1\n    #0 0x1 in f /a.c:3\n", ("foosanitizer", "new kind", "new-kind")),
        (b"==1==ERROR: MemorySanitizer: SEGV on unknown address 0x1 (pc 0x2 sp 0x3 T0)\n", ("msan", "SEGV", "bad-access")),
        (b"WARNING: ThreadSanitizer: data race (pid=7)\n", ("tsan", "data race", "data-race")),
        (b"==1==ERROR: AddressSanitizer: attempting double-free on 0x1\n", ("asan", "double-free", "bad-free")),
        (b"==1==ERROR: UndefinedBehaviorSanitizer: SEGV on unknown address 0x1\n", ("ubsan", "undefined-behavior", "bad-access")),
    ],
)
def test_short_and_unknown_reports(log, expected):
    report = crash_report.parse_log(log)
    assert report["events_total"] == 1
    assert (report["sanitizer"], report["crash_type"], report["crash_key"]["kind"]) == expected


def test_a_log_without_a_report():
    for log in (b"", b"\n", b"abc\x00def", b"ordinary line\n", b"Segmentation fault SIGSEGV\n", b"#12\tNEW    cov: 4 ft: 5\n"):
        report = crash_report.parse_log(log)
        assert (report["events"], report["main_event"], report["crash_key"]["basis"]) == ([], None, "none")
    assert crash_report.parse_log(b"Segmentation fault SIGSEGV\n")["crash_type"] == "signal-sigsegv"


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------


def test_the_last_report_of_a_very_long_log_is_read(tmp_path):
    log = tmp_path / "crash.log"
    noise = b"/a.c:1:2: runtime error: signed integer overflow: 1 + 2\n    #0 0x1 in noise /a.c:1\n"
    end = _asan("load /src/app/a.c:3:4")
    with log.open("wb") as out:
        out.write(noise + b"nothing to see here\n" * (18 * 1024 * 1024 // 20) + end)
    raw, limitation = crash_report.read_log(log)
    assert str(log.stat().st_size) in limitation
    assert len(raw) < 18 * 1024 * 1024
    report = crash_report.parse_log(raw)
    assert (report["events_total"], report["main_event"]) == (2, 1)
    assert report["crash_key"]["stacks"] == [["load"]]
    # The line is the line of the shortened log, which is what triage keeps.
    assert raw.splitlines()[report["events"][1]["line"] - 1] + b"\n" == end.splitlines(keepends=True)[0]
    # The old hashes read the first part only.
    old = ("stack_hash", "dedup_hash", "similarity_key")
    assert {name: report[name] for name in old} == {name: crash_report.parse_log(noise)[name] for name in old}

    log.write_bytes(noise)
    assert crash_report.read_log(log) == (noise, "")


def test_a_thousand_reports_are_counted_and_the_main_one_is_listed():
    noise = b"".join(b"/a.c:%d:2: runtime error: signed integer overflow: 1 + 2\n" % line for line in range(1, 1000))
    report = crash_report.parse_log(noise + _asan("load /a.c:3"))
    assert (report["events_total"], report["events_omitted"], len(report["events"])) == (1000, 800, 200)
    assert report["main_event"] == report["events"][-1]["index"] == 999
    assert report["events"][0]["index"] == 0


@pytest.mark.parametrize(
    "line",
    [
        "a" * 65000,
        "ERROR: Sanitizer" + "a" * 65000,
        "Sanitizer:" * 6500,
        "/" + "a:1" * 20000 + ": runtime error: x",
        "    #1 0x1 in " + "a<b>::" * 10000,
        "    #1 0x1 in f(int) /src/a.c:3:4",
        "==1==ERROR: AddressSanitizer: x\n    #0 0x1 in " + "_sse" * 15000 + "::f (/a+0x1)",
        "==1==ERROR: AddressSanitizer: x\n    #0 0x1 in f /" + ":1" * 30000,
        "==1== Invalid read of size 4\n==1==    at 0x1: f (a.c:3)\n==1== ",
        "Thread 1 () \") \"" * 4000,
    ],
    ids=["word", "header", "names", "ubsan", "template", "frames", "suffix", "place", "valgrind", "gdb"],
)
def test_sixteen_mebibytes_of_near_matches_take_seconds(line):
    size = crash_report.HEAD_BYTES
    log = (line + "\n").encode() * (size // (len(line) + 1) + 1)
    started = time.monotonic()
    crash_report.parse_log(log)
    assert time.monotonic() - started < 40


def test_the_time_for_a_name_grows_evenly_with_its_length():
    started = time.monotonic()
    assert len(crash_report.read_name("operator+::" * 100000 + "f /a.c:1")[0]) == 1100001
    assert time.monotonic() - started < 5


def test_the_stack_of_the_main_report_is_read_once():
    # Every UBSan report is compared with the place where the program failed. Here no frame has one.
    noise = b"".join(b"/a.c:%d:2: runtime error: division by zero\n" % line for line in range(1, 200))
    log = noise + _asan(*["std::" + "a<b>::" * 700 + "f (/a+0x1)"] * crash_report.MAX_FRAMES)
    started = time.monotonic()
    assert crash_report.parse_log(log)["events_total"] == 200
    assert time.monotonic() - started < 15


def test_a_log_keeps_only_so_many_frames_stacks_and_reports(monkeypatch):
    monkeypatch.setattr(crash_report, "MAX_FRAMES", 4)
    monkeypatch.setattr(crash_report, "MAX_STACKS", 3)
    monkeypatch.setattr(crash_report, "MAX_EVENTS", 5)
    reader = crash_report._Reader()
    text = "".join(_asan(*[f"load{letter} /a.c:1"] * 9).decode() for letter in "abcdefghi")
    text += "    #0 0x1 in load /a.c:1\n" * 9
    reader.read((number, line, "") for number, line in crash_report._lines(text, 1))
    reader.settle()
    assert reader.total == 9
    assert len(reader.kept) == 6  # one more than are listed, so that the last one can still be joined
    assert [len(event.stacks) for event in reader.kept][-1] == 3
    assert {len(stack) for event in reader.kept for _, stack in event.stacks} == {4, 1}
    assert reader.kept[0].frame_count == 9


def test_a_top_frame_of_sixteen_mebibytes_takes_seconds():
    started = time.monotonic()
    crash_report.parse_log(b"ERROR: AddressSanitizer: x\n    #0 0x1 in " + b"a" * (crash_report.HEAD_BYTES - 100))
    assert time.monotonic() - started < 20


# ---------------------------------------------------------------------------
# The program and the campaign
# ---------------------------------------------------------------------------


def _elf(path: Path, build_id: bytes, *, wide: bool = True, order: str = "<") -> Path:
    """The smallest ELF file with a note segment: another note, then the build ID."""
    notes = struct.pack(order + "III", 4, 5, 1) + b"ABC\x00" + b"other\x00\x00\x00"
    notes += struct.pack(order + "III", 4, len(build_id), 3) + b"GNU\x00" + build_id
    ident = b"\x7fELF" + bytes((2 if wide else 1, 1 if order == "<" else 2, 1)) + bytes(9)
    if wide:
        header = struct.pack(order + "HHIQQQIHHHHHH", 2, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
        load = struct.pack(order + "IIQQQQQQ", 1, 0, 0, 0, 0, 0, 0, 4096)
        note = struct.pack(order + "IIQQQQQQ", 4, 0, 176, 0, 0, len(notes), len(notes), 4)
    else:
        header = struct.pack(order + "HHIIIIIHHHHHH", 2, 3, 1, 0, 52, 0, 0, 52, 32, 2, 0, 0, 0)
        load = struct.pack(order + "IIIIIIII", 1, 0, 0, 0, 0, 0, 0, 4096)
        note = struct.pack(order + "IIIIIIII", 4, 116, 0, 0, len(notes), len(notes), 0, 4)
    path.write_bytes(ident + header + load + note + notes)
    return path


def test_build_id_of_an_elf_file(tmp_path):
    build_id = bytes(range(20))
    for wide in (True, False):
        for order in "<>":
            assert crash_report.elf_build_id(_elf(tmp_path / "app", build_id, wide=wide, order=order)) == build_id.hex()
    whole = (tmp_path / "app").read_bytes()
    for size in (0, 3, 20, 63, 100, len(whole) - 1):  # cut short
        (tmp_path / "cut").write_bytes(whole[:size])
        assert crash_report.elf_build_id(tmp_path / "cut") == ""
    (tmp_path / "script").write_text("#!/bin/sh\n" * 20, encoding="utf-8")
    assert crash_report.elf_build_id(tmp_path / "script") == ""
    program = crash_report.binary_identity(tmp_path / "script")
    assert program["build"] == "sha256:" + hashlib.sha256((tmp_path / "script").read_bytes()).hexdigest()
    assert crash_report.binary_identity(tmp_path / "missing") == crash_report.binary_identity(None) == {}


def _triage(tmp_path: Path, log: bytes, **kwargs) -> dict:
    (tmp_path / "crash.txt").write_bytes(log)
    out = tmp_path / f"out{len(list(tmp_path.glob('out*')))}"
    with (tmp_path / "run.txt").open("w", encoding="utf-8") as stream:
        triage, _status = qa_tools.triage_crash_log(
            tmp_path / "crash.txt", raw_dir=out / "raw", normalized_dir=out / "norm", report_dir=out / "rep",
            log_stream=stream, job_id="triage-1", **kwargs,
        )
    schema = json.loads((ROOT / "schemas/crash-triage.schema.json").read_text(encoding="utf-8"))
    Draft7Validator(schema).validate(triage)
    assert triage == json.loads((out / "norm/crash-triage.json").read_text(encoding="utf-8"))
    assert json.loads((out / "norm/crash-signature.json").read_text(encoding="utf-8"))["crash_key"] == triage["crash_key"]
    return triage


def test_every_real_log_gives_a_valid_triage_record(tmp_path):
    for name, log in LOGS.items():
        triage = _triage(tmp_path, log)
        assert triage["crash_key"] == REPORTS[name]["crash_key"], name
        assert triage["identity"]["triage_job_id"] == "triage-1" and triage["identity"]["triaged_at"]
    lost = re.sub(rb"(  Previous write .*\n)(?:    #.*\n)+", rb"\1", LOGS["clang-tsan/race-fast-slow"])
    assert _triage(tmp_path, lost)["crash_key"]["basis"] == "partial"


def test_a_shortened_log_is_marked(tmp_path, monkeypatch):
    monkeypatch.setattr(crash_report, "HEAD_BYTES", 1000)
    monkeypatch.setattr(crash_report, "TAIL_BYTES", 100)
    triage = _triage(tmp_path, b"nothing to see here\n" * 100 + _asan("load /a.c:3"))
    assert triage["crash_key"]["stacks"] == [["load"]]
    assert len([text for text in triage["limitations"] if text.startswith("Crash log truncated")]) == 1
    assert b"bytes left out" in next(tmp_path.glob("out*/raw/crash.log")).read_bytes()


def test_the_build_comes_from_the_program_or_from_the_log(tmp_path):
    # The program is the source for GCC 8.5, which prints no build ID.
    program = _elf(tmp_path / "stripped", bytes(range(20)))
    triage = _triage(tmp_path, LOGS["stripped-1/P"], binary_path=program)
    assert triage["crash_key"]["value"] and triage["crash_key"]["build"] == bytes(range(20)).hex()
    identity = triage["identity"]
    assert (identity["build_id"], identity["build_id_source"]) == (bytes(range(20)).hex(), "binary")
    assert identity["binary_sha256"] == triage["binary_sha256"] == hashlib.sha256(program.read_bytes()).hexdigest()

    identity = _triage(tmp_path, LOGS["stripped-1/P"])["identity"]
    assert (identity["binary_sha256"], identity["build_id"], identity["build_id_source"]) == ("", "", "none")

    # clang prints it for every module: the program's, not libc's.
    for name in ("stripped-clang/P", "clang-fixed/visit3", "clang-fixed/copy-name"):
        in_log = re.search(rb"\(/src/bin/\w+\+0x\w+\) \(BuildId: (\w+)\)", LOGS[name])
        assert in_log
        identity = _triage(tmp_path, LOGS[name])["identity"]
        assert (identity["build_id"], identity["build_id_source"]) == (in_log[1].decode(), "log")

    # Only the first stack of a report counts. The one below it says who freed the memory.
    log = _asan("load (/src/bin/app+0x1) (BuildId: aa11)", head="heap-use-after-free on address 0x1")
    log += b"freed by thread T0 here:\n    #0 0x1 in drop (/src/bin/plugin.so+0x1) (BuildId: bb22)\n"
    assert _triage(tmp_path, log)["identity"]["build_id"] == "aa11"

    # The log of another build says so.
    program = _elf(tmp_path / "stripped_clang", bytes(range(20)))
    triage = _triage(tmp_path, LOGS["stripped-clang/P"], binary_path=program)
    assert triage["identity"]["build_id_source"] == "binary"
    assert any("another build of stripped_clang" in text for text in triage["limitations"])
    assert triage["crash_key"]["build"] == REPORTS["stripped-clang/P"]["crash_key"]["build"]


def test_triage_names_the_campaign_that_found_the_input(tmp_path):
    program, crash = _elf(tmp_path / "app", b"1" * 20), tmp_path / "crash-1"
    crash.write_bytes(b"AA")
    folder = tmp_path / "job/results/fuzzing/normalized"
    folder.mkdir(parents=True)
    entry = {"id": "libfuzzer-crash-1", "path": "/artifacts/x", "sha256": hashlib.sha256(b"AA").hexdigest(),
             "file_time": "2026-01-02T03:04:05+00:00"}
    campaign = {"job_id": "fuzz-1", "started_at": "2026-01-02T03:00:00+00:00", "engine": "libfuzzer",
                "target_sha256": hashlib.sha256(program.read_bytes()).hexdigest(), "target_build_id": "31" * 20}
    (folder / "crashes.json").write_text(json.dumps({"crashes": [{**entry, "sha256": "0"}, entry]}), encoding="utf-8")
    (folder / "fuzz-campaign.json").write_text(json.dumps(campaign), encoding="utf-8")
    log = _asan("load /a.c:3")

    def found(**kwargs) -> tuple[dict, list[str]]:
        triage = _triage(tmp_path, log, **kwargs)
        return triage["identity"]["campaign"], triage["limitations"]

    assert found()[0] is None
    record, limitations = found(crash_input_path=crash, binary_path=program, campaign_dir=tmp_path / "job")
    assert record == {**campaign, "target_match": "match", "crash": entry} and not limitations
    assert found(crash_input_path=crash, campaign_dir=folder)[0]["target_match"] == "unknown"
    # Another program: said, not hidden.
    other = _elf(tmp_path / "other", b"2" * 20)
    record, limitations = found(crash_input_path=crash, binary_path=other, campaign_dir=tmp_path / "job")
    assert record["target_match"] == "mismatch" and record["crash"] == entry
    assert limitations == ["The binary is not the one that the campaign ran: their SHA-256 differ"]
    # Another input, and none.
    crash.write_bytes(b"BB")
    record, limitations = found(crash_input_path=crash, campaign_dir=tmp_path / "job")
    assert record["crash"] is None and "no crash with the SHA-256" in limitations[0]
    record, limitations = found(campaign_dir=tmp_path / "job")
    assert record["crash"] is None and "--input" in limitations[0]
    with pytest.raises(qa_tools.QAToolError) as error:
        found(campaign_dir=tmp_path / "nowhere")
    assert error.value.code == "CAMPAIGN_MISSING"
    (folder / "crashes.json").write_text("[]", encoding="utf-8")
    with pytest.raises(qa_tools.QAToolError) as error:
        found(campaign_dir=tmp_path / "job")
    assert error.value.code == "CAMPAIGN_INVALID"


def _crashing(tmp_path: Path, signal: str) -> dict:
    """The arguments for a program that ends with a signal."""
    program, crash = tmp_path / "app", tmp_path / "crash-1"
    program.write_text(f"#!/bin/sh\nkill -{signal} $$\n", encoding="utf-8")
    program.chmod(0o755)
    crash.write_bytes(b"AA")
    return {"binary_path": program, "crash_input_path": crash}


def _under_gdb(monkeypatch, name: str) -> None:
    """Let gdb print the stack of a real log."""
    frames = [line.decode() for line in LOGS[name].splitlines() if re.match(rb"#\d+  ", line)]
    assert len(frames) > 2
    monkeypatch.setattr(qa_tools, "_debugger_backtrace", lambda *_args, **_kwargs: {
        **qa_tools._debugger_skipped(""), "status": "captured", "signal": "SIGABRT", "frames": frames, "top_frame": frames[0]})


@pytest.mark.parametrize(
    "frame, ended",
    [
        ("#2  0x1 in __sanitizer::Die() ()", True),
        ("#2  0x1 in __sanitizer::Abort () at ../../../../libsanitizer/sanitizer_common/sanitizer_posix_libcdep.cc:149", True),
        ("#4  0x1 in __ubsan_handle_add_overflow_abort ()", True),
        ("#2  0x1 in ?? () from /lib64/libubsan.so.1", True),
        ("#1  0x1 in abort () from /lib64/libc.so.6", False),
        ("#3  0x1 in __ubsan_handle_add_overflow ()", False),
    ],
)
def test_a_stack_shows_that_a_sanitizer_ended_the_program(frame, ended):
    assert crash_report.sanitizer_ended(["#0  0x1 in raise () from /lib64/libc.so.6", frame]) is ended


TWO_REPORTS = (
    b"/a.c:1:2: runtime error: index 4 out of bounds\n    #0 0x1 in one /a.c:1\n"
    b"/a.c:3:4: runtime error: division by zero\n    #0 0x1 in two /a.c:3\n"
)


@pytest.mark.parametrize("name", ["gdb-stop/total", "gdb-stop-clang/total"])
def test_an_abort_that_the_sanitizer_made_marks_the_last_report_as_the_fatal_one(tmp_path, monkeypatch, name):
    _under_gdb(monkeypatch, name)
    triage = _triage(tmp_path, TWO_REPORTS, **_crashing(tmp_path, "ABRT"))
    assert triage["reproduction"]["signal"] == "SIGABRT"
    assert (triage["main_event"], triage["crash_type"], triage["confidence"]) == (1, "division by zero", "high")
    assert triage["events"][1]["fatal"] and triage["crash_key"]["stacks"] == [["two"]]
    # Without the reproduction nobody knows.
    assert _triage(tmp_path, TWO_REPORTS)["main_event"] == 0
    # A sanitizer ends the program with SIGABRT only.
    assert _triage(tmp_path, TWO_REPORTS, **_crashing(tmp_path, "SEGV"))["crash_key"]["value"] is None


@pytest.mark.parametrize("signal, gdb", [("ABRT", "names-gdb/need-name"), ("ABRT", None), ("SEGV", "names-gdb/need-name"), ("SEGV", None)])
def test_a_harmless_report_does_not_name_the_crash_that_came_after_it(tmp_path, monkeypatch, signal, gdb):
    if gdb:
        _under_gdb(monkeypatch, gdb)
    triage = _triage(tmp_path, TWO_REPORTS, gdb_backtrace=gdb is not None, **_crashing(tmp_path, signal))
    assert triage["reproduction"]["signal"] == f"SIG{signal}"
    key = triage["crash_key"]
    assert (key["value"], key["basis"], triage["confidence"]) == (None, "none", "low")
    assert f"SIG{signal}" in key["reason"]
    assert [event["fatal"] for event in triage["events"]] == [False, False]
    assert any(text.startswith(f"The program ended with SIG{signal}") for text in triage["limitations"])
    # The harmless reports keep their own keys, and the log alone still gives one.
    assert [event["crash_key"]["stacks"] for event in triage["events"]] == [[["one"]], [["two"]]]
    assert _triage(tmp_path, TWO_REPORTS)["crash_key"]["value"]


def test_a_signal_that_the_log_explains_leaves_the_key(tmp_path):
    crashing = _crashing(tmp_path, "SEGV")
    # Triage runs the program without Valgrind, so the signal says nothing new.
    for log in (_asan("load /a.c:3"), LOGS["valgrind/visit3"], b"Segmentation fault SIGSEGV\n"):
        triage = _triage(tmp_path, log, gdb_backtrace=False, **crashing)
        assert triage["reproduction"]["signal"] == "SIGSEGV"
        assert triage["crash_key"] == _key(log)
        assert not any(text.startswith("The program ended") for text in triage["limitations"])


# ---------------------------------------------------------------------------
# Findings, and a crash compared with an earlier one
# ---------------------------------------------------------------------------

WRITER = runpy.run_path(str(ROOT / "commands/file_jobs/workers/result-normalizers.py"))


def _findings(*names: str) -> list[dict]:
    """The findings of one job with these logs."""
    return crash_report.job_findings([
        finding for name in names for finding in crash_report.log_findings(REPORTS[name], name, log="raw/crash.log")
    ])


def _check_result(findings: list[dict]) -> list[dict]:
    """The SARIF results of findings, after both files were checked."""
    result = WRITER["tool_result"]("crash-triage", "app", findings)
    Draft7Validator(json.loads((ROOT / "schemas/tool-result.schema.json").read_text(encoding="utf-8"))).validate(result)
    sarif = WRITER["tool_result_to_sarif"](result)
    Draft7Validator(SARIF_SUBSET).validate(sarif)
    return sarif["runs"][0]["results"]


def test_two_logs_of_one_bug_are_one_finding():
    # libFuzzer's log of a clang build, and the replay of a GCC build.
    finding, = _findings("fuzz/HOF", "gcc-replay/HOF")
    value = REPORTS["fuzz/HOF"]["crash_key"]["value"]
    assert (finding["id"], finding["rule_id"], finding["severity"]) == (f"crash-{value[:16]}", "crash-out-of-bounds", "high")
    assert (finding["occurrences"], finding["raw_sources"]) == (2, ["fuzz/HOF", "gcc-replay/HOF"])
    assert [place["fully_qualified_name"] for place in finding["logical_locations"]] == [
        "spt_heap_overflow", "spt_campaign_one_input"]
    assert finding["location"]["file"].endswith("campaign_bugs.h") and finding["location"]["line_start"] == 48
    result, = _check_result([finding])
    assert result["partialFingerprints"] == {"sptCrashKey/v1": value} and result["occurrenceCount"] == 2
    # Another bug stays apart, and has no list of sources.
    assert ["raw_sources" in item for item in _findings("fuzz/HOF", "gcc-replay/HOF", "fuzz/UAF")] == [True, False]


@pytest.mark.parametrize("name, rule, severity, functions", [
    ("gcc-tsan/race-fast-slow", "crash-data-race", "medium", ["add_fast", "fast", "add_slow", "slow"]),
    ("clang-msan/uninit", "crash-uninitialized", "high", None),
    ("clang-ubsan/o", "crash-integer-overflow", "medium", ["add"]),
    ("valgrind/visit3", "crash-invalid-access", "medium", ["visit"]),
    # One division by zero, which UBSan reports before ASan.
    ("gcc-replay/DIV", "crash-arithmetic", "high", ["spt_divide_by_zero", "spt_campaign_one_input"]),
])
def test_one_log_of_each_tool_is_one_finding(name, rule, severity, functions):
    finding, = _findings(name)
    assert (finding["rule_id"], finding["severity"], finding["occurrences"]) == (rule, severity, 1)
    if functions:
        assert [place["name"] for place in finding["logical_locations"]] == functions
    assert ("does not show that this ended the program" in finding["message"]) == (severity == "medium")


def test_reports_without_a_key_stay_apart():
    findings = _findings("gcc-nostack/first", "gcc-nostack/second", "gcc-nostack/third")
    assert len(findings) == len({finding["id"] for finding in findings}) == 3
    for finding in findings:
        assert "partial_fingerprints" not in finding and "logical_locations" not in finding
        assert "It has no crash key: UBSan printed no stack. Suggestion: " in finding["message"]
        assert finding["location"]["line_start"]
    assert all("partialFingerprints" not in result for result in _check_result(findings))


def test_every_real_log_gives_valid_findings():
    names = [name for name, report in REPORTS.items() if report["events"]]
    for name in names:
        assert _check_result(_findings(name)), name
    # Logs with one key are one finding, and every other report has its own.
    findings = crash_report.join_findings([f for name in names for f in crash_report.log_findings(REPORTS[name], name)])
    keys = [f["partial_fingerprints"]["sptCrashKey/v1"] for f in findings if "partial_fingerprints" in f]
    reports = [event for name in names for event in REPORTS[name]["events"] if event["same_place_as"] is None]
    assert len(set(keys)) == len(keys) == len({event["crash_key"]["value"] for event in reports} - {None})
    assert sum(f["occurrences"] for f in findings) == len(reports)
    assert len(findings) - len(keys) == sum(event["crash_key"]["value"] is None for event in reports)


def test_one_job_lists_so_many_findings_and_counts_the_rest():
    noise = b"".join(b"/a.c:%d:2: runtime error: signed integer overflow: 1 + 2\n" % line for line in range(1, 1001))
    report = crash_report.parse_log(noise + LOGS["fuzz/HOF"])
    findings = crash_report.job_findings(crash_report.log_findings(report, "a.log") + crash_report.log_findings(REPORTS["fuzz/UAF"], "b.log"))
    assert len(findings) == crash_report.MAX_FINDINGS + 1
    assert [f["rule_id"] for f in findings[:3]] == ["crash-out-of-bounds", "crash-use-after-free", "crash-integer-overflow"]
    assert (findings[-1]["rule_id"], findings[-1]["severity"]) == (crash_report.BEYOND_LIMIT_RULE, "medium")
    assert sum(f["occurrences"] for f in findings) == 1002
    assert len({f["id"] for f in findings}) == len(findings)
    _check_result(findings)


def test_a_finding_holds_one_line_of_printable_text():
    log = LOGS["gcc-ubsan-only/o"].replace(b"signed integer", b"signed\x07\xe2\x80\xae integer" + b"x" * 5000)
    finding, = crash_report.log_findings(crash_report.parse_log(log), "a.log")
    assert finding["message"].isprintable()
    assert len(crash_report.crash_without_report("a", "unknown", "x" * 5000)["message"]) == crash_report.MAX_MESSAGE + 3


def test_a_joined_finding_is_as_severe_as_its_worst_report():
    # UBSan let the program go on in one run and stopped it in the other.
    went_on = crash_report.log_findings(REPORTS["gcc-ubsan-only/o"], "a.log")
    stopped = crash_report.log_findings(crash_report.parse_log(LOGS["gcc-ubsan-only/o"], stopped=True), "a.log")
    finding, = crash_report.job_findings(went_on + stopped)
    assert (finding["severity"], finding["occurrences"]) == ("high", 2) and "raw_sources" not in finding


def _named(kind: str, *stack: str, **fields) -> dict:
    return {**crash_report._key(kind, "functions", [list(stack)]), **fields}


@pytest.mark.parametrize("earlier, now, expected, why", [
    (_named("bad-free", "a", "b"), _named("bad-free", "a", "b"), "same", ""),
    (_named("bad-free", "a", "b"), _named("bad-free", "a", "c"), "changed", "it was bad-free in a, b and is now bad-free in a, c"),
    (_named("bad-free", "a"), _named("use-after-free", "a"), "changed", "use-after-free in a"),
    # One tool names the failure, the other does not: this can be one bug.
    (_named("use-after-free", "a", "b"), _named("invalid-access", "a", "b"), "not_comparable", "exactly"),
    (_named("deadly-signal", "a"), _named("bad-access", "a"), "not_comparable", "exactly"),
    (_named("new tool words", "a"), _named("bad-access", "a"), "not_comparable", "exactly"),
    (_named("invalid-access", "a"), _named("bad-free", "b"), "changed", ""),
    (None, _named("bad-free", "a"), "not_comparable", "the baseline has no crash key"),
    (_named("bad-free", "a"), crash_report._key("abort", "none", [], reason="no stack"), "not_comparable", "this run has no crash key for this input: no stack"),
    (_named("bad-free", "a", version="sptCrashKey/v0"), _named("bad-free", "a"), "not_comparable", "another version"),
])
def test_compare_crashes(earlier, now, expected, why):
    comparison, reason = crash_report.compare_crashes(earlier, now)
    assert comparison == expected and why in reason


# From a harness that GCC 8 and AFL++'s driver built, with an invented program: it reads as many bytes as the input claims. Addresses changed.
PAST_INPUT = """==15==ERROR: AddressSanitizer: use-after-poison on address 0x7fc1326ff806 at pc 0x000000403bf9 bp 0x7fff6bab0dd0 sp 0x7fff6bab0dc0
READ of size 1 at 0x7fc1326ff806 thread T0
    #0 0x400040 in sum_items /w/values.c:5
    #1 0x400044 in read_record /w/values.c:9
    #2 0x400400 in LLVMFuzzerTestOneInput /w/harness.c:4
    #3 0x400404 in ExecuteFilesOnyByOne (/w/harness+0x400404)
    #4 0x400440 in LLVMFuzzerRunDriver (/w/harness+0x400440)
    #5 0x400444 in main (/w/harness+0x400444)

0x7fc1326ff806 is located 6 bytes inside of 1048576-byte region [0x7fc1326ff800,0x7fc1327ff800)
allocated by thread T0 here:
    #0 0x700000000000 in __interceptor_malloc (/lib64/libasan.so.5+0xefbb8)
    #1 0x404040 in ExecuteFilesOnyByOne (/w/harness+0x404040)

SUMMARY: AddressSanitizer: use-after-poison /w/values.c:5 in sum_items
"""


def test_guarded_memory_is_not_freed_memory():
    report = crash_report.parse_log(PAST_INPUT.encode())
    event, = report["events"]
    assert (event["kind"], event["crash_type"], event["access"]) == ("use-after-poison", "use-after-poison", "read")
    finding, = crash_report.log_findings(report, "a.log")
    assert finding["rule_id"] == "crash-use-after-poison"
    assert "in sum_items, read_record at /w/values.c:5. The memory is the input" in finding["message"]
    # Memory of the program itself: the log does not say why it was marked.
    for own in (PAST_INPUT.replace("in ExecuteFilesOnyByOne (/w/harness+0x404040)", "in new_pool /w/pool.c:3"), PAST_INPUT.partition("\n0x7f")[0] + "\n"):
        finding, = crash_report.log_findings(crash_report.parse_log(own.encode()), "a.log")
        assert "A memory pool can mark its freed memory in the same way." in finding["message"] and "The memory is the input" not in finding["message"]
    # Memory that really was freed, and the stack after a return or a block, keep their kind and their key.
    for words in ("heap-use-after-free", "stack-use-after-return", "stack-use-after-scope"):
        event, = crash_report.parse_log(PAST_INPUT.replace("use-after-poison", words).encode())["events"]
        assert event["kind"] == "use-after-free"
        assert event["crash_key"] == _named("use-after-free", "sum_items", "read_record")


def test_a_baseline_from_before_that_kind_existed_still_fits():
    now = _run(PAST_INPUT.encode())
    stack = ("sum_items", "read_record")
    assert now["crash_key"] == _named("use-after-poison", *stack)
    old = _named("use-after-free", *stack)
    assert crash_report.compare_runs({"crash_key": old}, now) == ("same", "")
    assert crash_report.compare_runs({"crash_key": old, "reports": [{"fatal": True, "crash_key": old}]}, now) == ("same", "")
    # A first error that every run prints does not matter.
    start = _named("uninitialized", "start")

    def run(*keys: dict) -> dict:
        return {"crash_key": keys[0], "reports": [{"fatal": False, "crash_key": key} for key in keys]}

    assert crash_report.compare_runs(run(start, old), run(start, now["crash_key"])) == ("same", "")
    # Not in other functions, not for another kind, and not the other way round: freed memory never had that name.
    assert crash_report.compare_runs({"crash_key": _named("use-after-free", "sum_items")}, now)[0] == "changed"
    assert crash_report.compare_runs({"crash_key": _named("bad-free", *stack)}, now)[0] == "changed"
    assert crash_report.compare_runs(now, {"crash_key": old})[0] == "changed"
    assert crash_report.compare_runs({"crash_key": None}, now)[0] == "not_comparable"


def test_the_output_of_a_run_is_read_whole(tmp_path, monkeypatch):
    log = tmp_path / "run.log"
    error = b"/a.c:%d:2: runtime error: signed integer overflow: 1 + 2\n"
    log.write_bytes(b"input: \x00\x01\n" + LOGS["fuzz/HOF"])
    report = crash_report.read_report(log)
    assert report["crash_key"] == REPORTS["fuzz/HOF"]["crash_key"]
    assert (report["readable"], report["searched"], report["limitation"], report["log"]) == (True, True, "", "run.log")
    # Of a very long log only the first report of each error between the two ends is read.
    _small_parts(monkeypatch)
    race = LOGS["gcc-tsan/race-fast-slow"]
    log.write_bytes(
        error % 1 + b"noise\n" * 4096 + error % 2 + race + (error % 3 + race) * 9 + error % 1 + b"noise\n" * 4096
        + error % 2 + LOGS["fuzz/HOF"])
    report = crash_report.read_report(log)
    assert [(event["kind"], event["occurrences"]) for event in report["events"]] == [
        ("integer-overflow", 2), ("integer-overflow", 2), ("data-race", 1), ("integer-overflow", 1), ("out-of-bounds", 1)]
    assert report["events"][2]["crash_key"] == REPORTS["gcc-tsan/race-fast-slow"]["crash_key"]
    assert report["crash_key"] == REPORTS["fuzz/HOF"]["crash_key"]
    assert report["searched"] and report["limitation"] == report["limitations"][-1]
    assert "Crash log truncated" in report["limitation"] and "stopped early" not in report["limitation"]
    # The lines are those of the file with the parts.
    lines = (tmp_path / report["log"]).read_bytes().split(b"\n")
    assert [b"runtime error: " in lines[event["line"] - 1] for event in report["events"]] == [True, True, False, True, False]
    assert b"WARNING: ThreadSanitizer: data race" in lines[report["events"][2]["line"] - 1]


def _small_parts(monkeypatch) -> None:
    """Make a log of 13 KiB a very long one."""
    for name, size in {"HEAD_BYTES": 4096, "TAIL_BYTES": 8192, "BLOCK_BYTES": 1000}.items():
        monkeypatch.setattr(crash_report, name, size)


def test_no_report_is_cut_where_a_log_is_read_in_parts(tmp_path, monkeypatch):
    _small_parts(monkeypatch)
    log = tmp_path / "run.log"
    # The second one shows the bytes in memory before its stack, the third one has colours.
    for name in ("clang-ubsan/o", "gcc-ubsan-only/t", "color/o", "gcc-tsan/race-fast-slow"):
        for before in range(0, 6400, 37):  # over the end of the first part and the ends of some blocks
            log.write_bytes(b"n" * before + b"\n" + LOGS[name] + b"noise\n" * 3000)
            events = crash_report.read_report(log)["events"]
            whole = [event["crash_key"] for event in REPORTS[name]["events"]]
            assert [event["crash_key"] for event in events] == whole and whole[0]["value"], (name, before)


def test_a_line_that_is_cut_is_no_other_error(tmp_path, monkeypatch):
    _small_parts(monkeypatch)
    log, line = tmp_path / "run.log", (OVERFLOW % (5, 1)).encode()
    for before in range(0, len(line), 5):
        log.write_bytes(b"n" * before + b"\n" + line * 200)
        report = crash_report.read_report(log)
        assert (report["events_distinct"], report["events_total"] > 100) == (1, True), before


@pytest.mark.parametrize("name", ["clang-ubsan/o", "gcc-tsan/race-fast-slow"])
def test_a_whole_report_in_the_first_part_does_not_wait_for_the_search(tmp_path, monkeypatch, name):
    _small_parts(monkeypatch)
    monkeypatch.setattr(crash_report, "HEAD_BYTES", len(LOGS[name]) + 200)
    monkeypatch.setattr(crash_report, "SEARCH_SECONDS", -1)
    (tmp_path / "run.log").write_bytes(b"noise\n" * 9 + LOGS[name] + b"noise\n" * 5000)
    report = crash_report.read_report(tmp_path / "run.log")
    assert report["crash_key"] == REPORTS[name]["crash_key"] and not report["searched"]


def test_the_old_hashes_of_a_very_long_log_come_from_its_first_part(tmp_path, monkeypatch):
    _small_parts(monkeypatch)
    first, error = b"noise\n" * 633, LOGS["clang-ubsan/o"]  # which begins in the first part and ends after it
    (tmp_path / "run.log").write_bytes(first + error + b"noise\n" * 3000)
    report = crash_report.read_report(tmp_path / "run.log")
    assert report["events_distinct"] == 1 and report["frames"] and len(first) < 4096 < len(first) + error.index(b"SUMMARY")
    assert report["stack_hash"] == crash_report.parse_log(first)["stack_hash"]


def test_a_report_after_much_text_without_a_line_end_keeps_its_key(tmp_path):
    log = tmp_path / "run.log"
    keys = set()
    for before in ("", "x" * 1000, "x" * 200_000):
        log.write_text(before + "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0 (pc 0x1 bp 0x2 sp 0x3 T0)\n"
                       "    #0 0x1 in parse /src/p.c:5:1\nSUMMARY: AddressSanitizer: SEGV /src/p.c:5:1 in parse\n")
        keys.add(crash_report.read_report(log)["crash_key"]["value"])
    assert len(keys) == 1 and None not in keys


def test_the_name_of_a_longer_line_does_not_hide_an_error(tmp_path, monkeypatch):
    _small_parts(monkeypatch)
    log = tmp_path / "run.log"
    error = b"a.c:3:4: runtime error: division by zero\n    #0 0x1 in %s /src/%sa.c:3:4\n\n"
    log.write_bytes(b"noise\n" * 1000 + b"lib/" + error % (b"other", b"lib/") + error % (b"load", b"") + b"noise\n" * 3000)
    assert [event["crash_key"]["stacks"] for event in crash_report.read_report(log)["events"]] == [[["other"]], [["load"]]]


@pytest.mark.parametrize("changed, cancelled, searched", [
    ({}, False, True),
    ({"CANCELLED_SEARCH_SECONDS": -1}, False, True),
    ({"CANCELLED_SEARCH_SECONDS": -1}, True, False),
    ({"SEARCH_SECONDS": -1}, False, False),
    ({"MAX_EXCERPTS": 1}, False, False),
])
def test_the_search_of_a_very_long_log_has_limits(tmp_path, monkeypatch, changed, cancelled, searched):
    _small_parts(monkeypatch)
    for name, value in changed.items():
        monkeypatch.setattr(crash_report, name, value)
    log, noise = tmp_path / "run.log", b"noise\n" * 3000
    log.write_bytes(noise + LOGS["clang-ubsan/o"] + noise + LOGS["clang-ubsan/s"] + noise + LOGS["fuzz/HOF"])
    report = crash_report.read_report(log, cancelled=lambda: cancelled)
    assert report["crash_key"] == REPORTS["fuzz/HOF"]["crash_key"]
    assert (report["searched"], report["readable"]) == (searched, True)
    assert (len(report["events"]) == 3) == searched == ("there can be more errors" not in report["limitation"])


def test_a_log_that_cannot_be_read_is_a_limitation(tmp_path, monkeypatch):
    report = crash_report.read_report(tmp_path / "absent.log")
    assert (report["readable"], report["searched"], report["events"], report["crash_key"]["value"]) == (False, False, [], None)
    assert "absent.log could not be read: FileNotFoundError" in report["limitation"]
    monkeypatch.setattr(crash_report, "parse_log", lambda *_args, **_kwargs: {}["fault"])
    (tmp_path / "run.log").write_bytes(b"text\n")
    report = crash_report.read_report(tmp_path / "run.log")
    assert not report["readable"] and "KeyError" in report["limitation"] and report["log"] == "run.log"
    assert crash_report.log_findings(report, "run.log") == []


# ---------------------------------------------------------------------------
# Repeated reports, and lines that are no reports
# ---------------------------------------------------------------------------

OVERFLOW = "/src/app/a.c:%d:4: runtime error: signed integer overflow: %d + 1 cannot be represented in type 'int'\n"


def _overflow(line: int, value: int = 2147483647, function: str = "add") -> bytes:
    return (OVERFLOW % (line, value) + f"    #0 0x{value:x} in {function} /src/app/a.c:{line}:4\n\n").encode()


def test_a_frame_line_without_a_function_is_no_frame():
    report = crash_report.parse_log((OVERFLOW % (1, 2)).encode() + b"#0 \n#0\n    #0 \n    #1 \n")
    assert report["events_total"] == 1 and report["events"][0]["crash_key"]["basis"] == "location"


def test_reports_of_one_error_are_counted_on_the_first():
    # A program that forks reports one place in each process: other values, other addresses.
    report = crash_report.parse_log(_overflow(5) + _overflow(7) + _overflow(5, 99) + _overflow(5, 1234567))
    assert [(event["source_location"], event["occurrences"]) for event in report["events"]] == [
        ("/src/app/a.c:5:4", 3), ("/src/app/a.c:7:4", 1)]
    assert (report["events_total"], report["events_distinct"], report["events_omitted"]) == (4, 2, 0)
    finding = crash_report.log_findings(report, "run.log")[0]
    assert finding["occurrences"] == 3
    # Two errors in one line, or in one function, stay two.
    shift = _overflow(5).replace(b"signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'", b"shift exponent 40 is too large")
    assert crash_report.parse_log(_overflow(5) + shift)["events_distinct"] == 2
    report = crash_report.parse_log(_asan("load /a.c:3") + _asan("load /a.c:3", head="heap-buffer-overflow on address 0x9") + _asan("load /a.c:4"))
    assert [event["occurrences"] for event in report["events"]] == [2, 1]
    # The program is at another address in each process.
    moved = _asan("load /a.c:3").replace(b"0x1 in", b"0x55d0 in")
    assert crash_report.parse_log(_asan("load /a.c:3") + moved)["events_distinct"] == 1
    # Without a stack only the same words are the same error.
    lost = b"==1==ERROR: AddressSanitizer: SEGV on unknown address 0x%d\n"
    report = crash_report.parse_log(lost % 1 + lost % 1 + lost % 2)
    assert [event["occurrences"] for event in report["events"]] == [2, 1]
    # A report that stopped the program counts as fatal, also if it repeats one that did not.
    warned = _asan("load /a.c:3").replace(b"ERROR", b"WARNING")
    report = crash_report.parse_log(_overflow(5) + warned + _asan("load /a.c:3"))
    assert [(event["fatal"], event["occurrences"]) for event in report["events"]] == [(False, 1), (True, 2)]
    assert report["main_event"] == 1
    assert crash_report.parse_log(b"SUMMARY: AddressSanitizer: SEGV /a.c:3 in load\n")["events_distinct"] == 1


def test_the_crash_handler_of_a_repeated_crash_is_no_error():
    crash = b"==1==ERROR: libFuzzer: deadly signal\n    #0 0x1 in load /a.c:3\n\nSUMMARY: libFuzzer: deadly signal\n"
    handler = b"WARNING: ThreadSanitizer: signal-unsafe call inside of a signal (pid=1)\n    #0 0x1 in malloc\n\n"
    report = crash_report.parse_log(crash + LOGS["gcc-tsan/race-fast-slow"] + crash + handler)
    assert [(event["tool"], event["occurrences"]) for event in report["events"]] == [("libfuzzer", 2), ("tsan", 1)]


def test_an_abort_after_a_repeated_report_belongs_to_that_report():
    stopped = LOGS["gcc-replay/total"]  # UBSan's report, and ASan's of the abort that followed
    start = stopped.index(b"SUMMARY: UndefinedBehaviorSanitizer") if b"SUMMARY: UndefinedBehaviorSanitizer" in stopped else stopped.index(b"AddressSanitizer:DEADLYSIGNAL")
    report = crash_report.parse_log(stopped[:start] + _overflow(5) + stopped)
    assert [(event["tool"], event["fatal"], event["occurrences"]) for event in report["events"]] == [
        ("ubsan", True, 2), ("ubsan", False, 1)]
    assert report["main_event"] == 0 and report["crash_key"] == REPORTS["gcc-replay/total"]["crash_key"]
    # A caller that knows how the program ended names the last report, also if it is a repeat.
    assert crash_report.parse_log(_overflow(5) + _overflow(7) + _overflow(5), stopped=True)["main_event"] == 0
    assert crash_report.parse_log(_overflow(5) + _overflow(7) + _overflow(5) + _overflow(7), stopped=True)["main_event"] == 1


def test_repeats_do_not_use_up_the_places_for_other_errors(monkeypatch):
    monkeypatch.setattr(crash_report, "MAX_EVENTS", 3)
    report = crash_report.parse_log(b"".join(_overflow(5, value) for value in range(1, 50)) + _overflow(6))
    assert [event["occurrences"] for event in report["events"]] == [49, 1] and report["events_omitted"] == 0
    # Repeats of an error that has no place are omitted with it. The report that ends the program always has one.
    errors = b"".join(_overflow(line) for line in [*range(1, 11), 9, 9, 1])
    report = crash_report.parse_log(errors + LOGS["fuzz/HOF"])
    assert [event["occurrences"] for event in report["events"]] == [2, 1, 1]
    assert (report["events_total"], report["events_distinct"], report["events_omitted"]) == (14, 11, 10)
    assert report["crash_key"] == REPORTS["fuzz/HOF"]["crash_key"]
    report = crash_report.parse_log(errors + _overflow(9), stopped=True)
    assert report["events"][-1]["fatal"] and report["events"][-1]["source_location"] == "/src/app/a.c:9:4"


@pytest.mark.parametrize("line", [
    b"==1==WARNING: AddressSanitizer failed to allocate 0x10000000000 bytes\n",
    b"/src/script.lua:3: runtime error: unexpected symbol near '7'\n",
    b"job.awk:12: runtime error: cannot open the file\n",
])
def test_a_line_that_is_no_report_of_an_error_does_not_count(line):
    report = crash_report.parse_log(line * 3)
    assert (report["events"], report["events_total"], report["events_distinct"]) == ([], 0, 0)
    assert any("3 lines" in text for text in report["limitations"]) == (b"runtime error" in line)
    assert crash_report.parse_log(line + LOGS["fuzz/HOF"])["events_total"] == 1


@pytest.mark.parametrize("after", [b"    #0 0x1 in load /src/app/a.c:3:4\n", b"SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior a.c:3:4\n"])
def test_new_words_of_ubsan_count_with_what_only_ubsan_prints(tmp_path, monkeypatch, after):
    log = b"/src/app/a.c:3:4: runtime error: some words of a later version\n" + after
    (event,) = crash_report.parse_log(log)["events"]
    assert (event["tool"], event["crash_type"], event["line"]) == ("ubsan", "some words of a later version", 1)
    _small_parts(monkeypatch)
    # Lines of an interpreter do not use up the places of the search.
    monkeypatch.setattr(crash_report, "MAX_EXCERPTS", 1)
    script = b"".join(b"script.lua:%d: runtime error: unexpected symbol\n" % line for line in range(1, 9))
    (tmp_path / "run.log").write_bytes(b"noise\n" * 3000 + script + log + b"noise\n" * 3000)
    report = crash_report.read_report(tmp_path / "run.log")
    assert (report["events_total"], report["searched"]) == (1, True)


@pytest.mark.parametrize("text", [
    # What the UBSan of GCC 8.5 and of clang can say.
    "member access within address 0x1 which does not point to an object of type 'A'",
    "load of address 0x1 with insufficient space for an object of type 'int'",
    "signed integer overflow: 1 + 2 cannot be represented in type 'int'",
    "unsigned integer overflow: 1 - 2 cannot be represented in type 'unsigned int'",
    "300 is outside the range of representable values of type 'unsigned char'",
    "store to misaligned address 0x1 for type 'int', which requires 4 byte alignment",
    "reference binding to null pointer of type 'int'",
    "addition of unsigned offset to 0x1 overflowed to 0x0", "subtraction of unsigned offset from 0x1 overflowed to 0x2",
    "applying non-zero offset 4 to null pointer", "applying zero offset to null pointer",
    "applying non-zero offset to non-null pointer 0x1 produced null pointer",
    "assumption is violated during execution", "assumption of 16 byte alignment for pointer of type 'int *' failed",
    "call to function f through pointer to incorrect function type 'void (*)(int)'",
    "control flow integrity check for type 'void ()' failed during indirect function call",
    "division by zero", "division of -2147483648 by -1 cannot be represented in type 'int'",
    "execution reached a __builtin_unreachable() call", "execution reached an unreachable program point",
    "execution reached the end of a value-returning function without returning a value",
    "implicit conversion from type 'int' of value 300 (32-bit, signed) to type 'char' changed the value to 44 (8-bit, signed)",
    "index 5 out of bounds for type 'int [4]'", "left shift of 1 by 31 places cannot be represented in type 'int'",
    "left shift of negative value -1", "shift exponent -1 is negative", "shift exponent 40 is too large for 32-bit type 'int'",
    "load of value 3, which is not a valid value for type 'bool'", "negation of -2147483648 cannot be represented in type 'int'",
    "null pointer passed as argument 1, which is declared to never be null",
    "null pointer returned from function declared to never return null", "passing zero to ctz(), which is not a valid argument",
    "pointer index expression with base 0x1 overflowed to 0x0", "variable length array bound evaluates to non-positive value 0",
    "downcast of null pointer of type 'A'", "upcast of address 0x1 with insufficient space for an object of type 'A'",
    "cast to virtual base of null pointer of type 'A'", "constructor call on null pointer of type 'A'",
])
def test_the_words_of_ubsan_count_without_a_stack(text):
    report = crash_report.parse_log(f"a.c:3:4: runtime error: {text}\n".encode())
    assert (report["events_total"], report["sanitizer"]) == (1, "ubsan")


# ---------------------------------------------------------------------------
# Two runs of one input
# ---------------------------------------------------------------------------


def _run(*logs: bytes, omitted: int = 0) -> dict:
    report = crash_report.parse_log(b"".join(logs))
    return {"crash_key": report["crash_key"], "reports": [crash_report.listed_report(event) for event in report["events"]],
            "reports_omitted": omitted}


FIRST, SECOND, THIRD = _overflow(5), _overflow(7, function="scale"), _overflow(9, function="index")


@pytest.mark.parametrize("earlier, now, expected, why", [
    ((FIRST,), (FIRST,), "same", ""),
    ((FIRST, SECOND), (SECOND, FIRST, FIRST), "same", ""),
    # Every run prints the first error. The second one is what counts.
    ((FIRST, SECOND), (FIRST, THIRD), "changed", "it was integer-overflow in scale and is now integer-overflow in index"),
    ((FIRST, SECOND), (FIRST,), "changed", "gone: integer-overflow in scale"),
    ((FIRST,), (FIRST, SECOND, THIRD), "changed", "new: integer-overflow in scale, integer-overflow in index"),
    # A report ended both programs: the others do not matter.
    ((FIRST, _asan("load /a.c:3")), (SECOND, _asan("load /a.c:3")), "same", ""),
    ((FIRST, _asan("load /a.c:3")), (FIRST, _asan("save /a.c:3")), "changed", "it was out-of-bounds in load"),
    # A report ended one of them.
    ((FIRST, _asan("load /a.c:3")), (FIRST,), "changed", "gone: out-of-bounds in load"),
    ((FIRST,), (FIRST, _asan("load /a.c:3")), "changed", "new: out-of-bounds in load"),
    ((FIRST, _overflow(3)[:-1].split(b"\n")[0] + b"\n"), (FIRST,), "not_comparable", "the baseline has a report without a crash key"),
    ((FIRST,), (FIRST, _overflow(3).split(b"\n")[0] + b"\n"), "not_comparable", "this run has a report without a crash key"),
])
def test_compare_runs(earlier, now, expected, why):
    comparison, reason = crash_report.compare_runs(_run(*earlier), _run(*now))
    assert comparison == expected and why in reason


def test_runs_that_do_not_say_enough_are_not_comparable():
    comparison, reason = crash_report.compare_runs(_run(FIRST), _run(FIRST, omitted=1))
    assert comparison == "not_comparable" and "more reports than are listed" in reason
    # The new build goes on after the report that ended the old one.
    ended = _run(FIRST)
    ended["reports"][0]["fatal"] = True
    for pair in ((ended, _run(FIRST, SECOND)), (_run(FIRST, SECOND), ended)):
        comparison, reason = crash_report.compare_runs(*pair)
        assert comparison == "not_comparable" and "what would follow it is not known" in reason
    # Valgrind does not say what is wrong with an access. This can be the freed memory of the other run.
    def run(*keys: dict) -> dict:
        return {"crash_key": keys[0], "reports": [{"fatal": False, "crash_key": key} for key in keys]}

    first = _named("uninitialized", "start")
    comparison, reason = crash_report.compare_runs(
        run(first, _named("invalid-access", "a")), run(first, _named("use-after-free", "a"), _named("bad-free", "b")))
    assert comparison == "not_comparable" and "exactly" in reason
    # An older baseline has only the key of the crash that ended the program.
    assert crash_report.compare_runs({"crash_key": _run(FIRST)["crash_key"]}, ended)[0] == "same"
    assert crash_report.compare_runs({"crash_key": None}, ended)[0] == "not_comparable"


# ---------------------------------------------------------------------------
# Names and places of findings
# ---------------------------------------------------------------------------


def test_the_id_of_a_finding_without_a_key_names_the_error():
    def ids(*texts: str) -> set[str]:
        return {
            finding["id"] for text in texts
            for finding in crash_report.log_findings(crash_report.parse_log(text.encode()), "case-1")}

    one = "/src/app/a.c:3:4: runtime error: division by zero\n"
    assert len(ids(one, one)) == 1
    assert len(ids(one, one.replace("a.c:3", "a.c:4"), one.replace("division by zero", "left shift of negative value -1"))) == 3
    one = crash_report.crash_without_report("case-1", "abort", "a")
    assert one["id"] == crash_report.crash_without_report("case-1", "abort", "a")["id"]
    assert one["id"] != crash_report.crash_without_report("case-1", "abort", "b")["id"]


def test_sarif_has_a_uri_for_a_path_that_is_no_text():
    assert WRITER["sarif_uri"]("/src/\udcff.c") == "/src/%3F.c"


@pytest.mark.parametrize("path, uri", [
    ("/src/app/a.c", "/src/app/a.c"),
    ("/src/my app/a.c", "/src/my%20app/a.c"),
    ("/src/100%/a%20b.c", "/src/100%25/a%2520b.c"),
    ("/src/copy [old]#1?.c", "/src/copy%20%5Bold%5D%231%3F.c"),
    ("/src/caf\u00e9.c", "/src/caf%C3%A9.c"),
    ("https://example.com/a%20b?c=d#e", "https://example.com/a%20b?c=d#e"),
])
def test_sarif_has_a_valid_uri_that_gives_the_path_again(tmp_path, path, uri):
    finding = {"id": "a", "title": "t", "severity": "high", "rule_id": "r", "message": "m", "location": {"file": path, "line_start": 3}}
    sarif = WRITER["tool_result_to_sarif"](WRITER["tool_result"]("tool", "app", [finding]))
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri
    # SARIF that is read and written again stays the same.
    (tmp_path / "a.sarif").write_text(json.dumps(sarif), encoding="utf-8")
    _tool, again = WRITER["normalize_sarif"](tmp_path / "a.sarif")
    assert again["findings"][0]["location"] == {"file": path, "line_start": 3}
    assert WRITER["tool_result_to_sarif"](again)["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri


# ---------------------------------------------------------------------------
# Where the module is, and where it is not
# ---------------------------------------------------------------------------


def test_the_native_image_copies_the_module():
    native = (ROOT / "images/qa-native/Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^COPY commands/.*\bcrash_report\.py .*/opt/spt/commands/$", native, re.M)
    assert "\nCOPY commands/file_jobs/workers/result-normalizers.py /opt/spt/commands/file_jobs/workers/\n" in native


def test_the_protocol_image_loads_its_files_without_the_module(tmp_path):
    copied = re.findall(r"^COPY (commands/.*) /opt/spt/commands/$",
                        (ROOT / "images/qa-protocol/Dockerfile").read_text(encoding="utf-8"), re.M)
    names = copied[0].split()
    assert "commands/qa_tools.py" in names and "commands/crash_report.py" not in names
    for name in [*names, "commands/file_jobs/workers/result-normalizers.py"]:
        shutil.copy(ROOT / name, tmp_path)
    code = (
        "import sys, runpy; sys.path.insert(0, sys.argv[1]); import qa_tools\n"
        "runpy.run_path(sys.argv[1] + '/result-normalizers.py', run_name='loaded')\n"
        "assert 'crash_report' not in sys.modules\n"
    )
    done = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(tmp_path)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def test_command_line(tmp_path):
    log = tmp_path / "crash.txt"
    log.write_bytes(LOGS["gcc-ubsan/oP"])

    def run(*args: str) -> dict:
        done = subprocess.run(
            [sys.executable, "-I", "-B", str(ROOT / "commands/crash_report.py"), *args],
            capture_output=True, text=True, timeout=60, check=True,
        )
        return json.loads(done.stdout)

    report = run(str(log))
    assert report == REPORTS["gcc-ubsan/oP"]
    assert run(str(log), "--job-id", "t1")["identity"]["triage_job_id"] == "t1"
    # The signal that ended the program is known: a harmless report gives no key.
    log.write_bytes(LOGS["gcc-ubsan-only/o"])
    assert run(str(log))["crash_key"]["value"] and run(str(log), "--exit-code", "1")["crash_key"]["value"]
    assert "SIGSEGV" in run(str(log), "--exit-code", "139")["crash_key"]["reason"]
    fields = {name: report[name] for name in ("sanitizer", "crash_type", "frames", "top_frame")}
    fields.update(sanitizer="asan", crash_type="heap-buffer-overflow")
    assert run("--hash", json.dumps(fields)) == {
        name: report[name] for name in ("stack_hash", "dedup_hash", "similarity_key")
    }
    # A record that has hashes keeps them.
    assert run("--hash", json.dumps({**fields, "stack_hash": "a", "dedup_hash": "b", "similarity_key": "c"})) == {
        "stack_hash": "a", "dedup_hash": "b", "similarity_key": "c",
    }


def test_triage_says_why_there_is_no_key(tmp_path):
    _triage(tmp_path, b"/a.c:3:2: runtime error: signed integer overflow: 1 + 2\n")
    (report,) = tmp_path.glob("out*/rep/*.md")
    assert "- Crash key: none: UBSan printed no stack\n" in report.read_text(encoding="utf-8")


def test_triage_counts_reports_and_errors(tmp_path):
    triage = _triage(tmp_path, _overflow(5) * 3 + _overflow(7))
    assert [event["occurrences"] for event in triage["events"]] == [3, 1]
    assert (triage["events_total"], triage["events_distinct"], triage["events_omitted"]) == (4, 2, 0)


def _error(pid: int, function: str, line: int, *, kind: str = "heap-buffer-overflow", access: str = "READ", block: int | None = 0x100,
           summary: bool = True) -> str:
    """A report of ASan as a program prints that keeps going."""
    where = f"0x{block + 8:x} is located 0 bytes to the right of 8-byte region [0x{block:x},0x{block + 8:x})\n" if block else ""
    return (f"==={'=' * 60}\n=={pid}==ERROR: AddressSanitizer: {kind} on address 0x1\n{access} of size 1 at 0x1 thread T0\n"
            f"    #0 0x1 in {function} /src/shelf.c:{line}\n    #1 0x2 in main /src/shelf.c:90\n\n{where}"
            + (f"SUMMARY: AddressSanitizer: {kind} /src/shelf.c:{line} in {function}\n" if summary else ""))


def _segv(pid: int, function: str, line: int, address: str = "0x000012345678") -> str:
    return (f"=={pid}==ERROR: AddressSanitizer: SEGV on unknown address {address} (pc 0x5 bp 0x6 sp 0x7 T0)\n"
            f"=={pid}==The signal is caused by a READ memory access.\n    #0 0x5 in {function} /src/shelf.c:{line}\n"
            f"SUMMARY: AddressSanitizer: SEGV /src/shelf.c:{line} in {function}\n=={pid}==ABORTING\n")


def _by_function(log: str) -> dict[str, dict]:
    report = crash_report.parse_log(log.encode())
    schema = json.loads((ROOT / "schemas/crash-triage.schema.json").read_text(encoding="utf-8"))
    for event in report["events"]:
        Draft7Validator({**schema["definitions"]["event"], "definitions": schema["definitions"]}).validate(event)
    return {event["crash_key"]["stacks"][0][0]: event for event in report["events"]}


def _follows(events: dict[str, dict]) -> dict[str, tuple[str, str] | None]:
    names = {event["line"]: name for name, event in events.items()}
    return {name: (names[event["probably_follows"]["line"]], event["probably_follows"]["why"]) if event["probably_follows"] else None
            for name, event in events.items()}


def test_an_error_in_the_same_block_probably_follows():
    events = _by_function(_error(7, "fill", 10, access="WRITE") + _error(7, "show", 20) + _error(7, "other", 30, block=0x900))
    assert _follows(events) == {"fill": None, "show": ("fill", "same_block"), "other": None}
    assert [event["after_another_error"] for event in events.values()] == [False, True, True]


def test_an_error_in_the_same_line_probably_follows():
    events = _by_function(_error(7, "scan", 10) + _segv(7, "scan_all", 10))
    assert _follows(events) == {"scan": None, "scan_all": ("scan", "same_line")}


@pytest.mark.parametrize("text, follows", [
    # Both sanitizers report one access.
    ("load of address 0x1 with insufficient space for an object of type 'char'", None),
    ("index 9 out of bounds for type 'char [8]'", None),
    # The index was wrong before the access.
    ("signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'", "same_line"),
])
def test_two_sanitizers_that_report_one_access(text, follows):
    ubsan = f"/src/shelf.c:10:4: runtime error: {text}\n    #0 0x1 in scan /src/shelf.c:10\n    #1 0x2 in main /src/shelf.c:90\n\n"
    report = crash_report.parse_log((ubsan + _error(7, "scan", 10)).encode())
    first, second = report["events"]
    assert (first["tool"], second["tool"], first["probably_follows"], first["after_another_error"]) == ("ubsan", "asan", None, False)
    assert ((second["probably_follows"] or {}).get("why"), second["after_another_error"]) == (follows, follows is not None)


def test_a_broken_pointer_after_a_bad_write_probably_follows():
    write = _error(7, "fill", 10, access="WRITE")
    assert _follows(_by_function(write + _segv(7, "walk", 40)))["walk"] == ("fill", "after_bad_write")
    # Not after a read, and not a null pointer, which a program can have without any damage.
    assert _follows(_by_function(_error(7, "fill", 10) + _segv(7, "walk", 40)))["walk"] is None
    null = _segv(7, "walk", 40, "0x000000000000").replace("==7==The", "==7==Hint: address points to the zero page.\n==7==The")
    assert _follows(_by_function(write + null))["walk"] is None


def test_nothing_follows_from_the_error_of_another_process():
    events = _by_function(_error(7, "fill", 10, access="WRITE") + _error(8, "show", 20) + _segv(8, "walk", 40))
    assert _follows(events) == {"fill": None, "show": None, "walk": None}
    # The number of a process that ended can come again, for example in one container for each test.
    ended = _error(7, "fill", 10, access="WRITE") + "==7==ABORTING\n"
    assert _follows(_by_function(ended + _error(7, "show", 20)))["show"] is None
    tests = "[==========] Running 1 test from 1 test suite.\n"
    assert _follows(_by_function(tests + _error(7, "fill", 10, access="WRITE") + tests + _error(7, "show", 20)))["show"] is None


def test_an_error_that_also_comes_alone_follows_from_nothing():
    both = _error(7, "fill", 10, access="WRITE") + _error(7, "show", 20)
    for log in (both + _error(8, "show", 20), _error(8, "show", 20) + both):
        event = _by_function(log)["show"]
        assert (event["probably_follows"], event["after_another_error"], event["occurrences"]) == (None, False, 2)


def test_a_write_after_a_read_is_not_lost():
    # The same function, so one error for a key; and another one in the same block.
    events = _by_function(_error(7, "copy", 10) + _error(7, "copy", 10, access="WRITE"))
    assert (events["copy"]["access"], events["copy"]["also_writes"], events["copy"]["occurrences"]) == ("read", True, 2)
    assert [one["access"] for one in events["copy"]["seen"]] == ["read", "write"]
    events = _by_function(_error(7, "peek", 10) + _error(7, "poke", 20, access="WRITE") + _error(7, "far", 30, block=0x900))
    assert {name: event["also_writes"] for name, event in events.items()} == {"peek": True, "poke": False, "far": False}


def test_each_error_names_its_test_and_process():
    log = ("[==========] Running 2 tests from 1 test suite.\n[ RUN      ] Shelf.Fills\n" + _error(7, "fill", 10, access="WRITE")
           + "[       OK ] Shelf.Fills (0 ms)\n[ RUN      ] Shelf.Shows\n" + _error(7, "show", 20) + "[  FAILED  ] Shelf.Shows (0 ms)\n"
           + _error(7, "clean", 60, block=0x900))
    assert {name: [(one["test"], one["process"]) for one in event["seen"]] for name, event in _by_function(log).items()} == {
        "fill": [("Shelf.Fills", 7)], "show": [("Shelf.Shows", 7)], "clean": [("", 7)]}


TWO_ERRORS = ("==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018 at pc 0x1 bp 0x2 sp 0x3\n"
              "{} of size 1 at 0x602000000018 thread T0\n    #0 0x401233 in {} /src/shop.c:{}\n    #1 0x401300 in main /src/shop.c:99\n\n"
              "0x602000000018 is located 0 bytes to the right of 8-byte region [0x602000000010,0x602000000018)\n\n")


@pytest.mark.parametrize("before, lane", [
    ("2026-12-26T22:24:14.123456789Z ", ""), ("2026-12-26T22:24:14+01:00 ", ""), ("2026-12-26 22:24:14 ", ""), ("2026-12-26 22:24:14,123 INFO ", ""),
    ("shop-1  | ", "shop-1"), ("shop-1  | 2026-12-26T22:24:14.123456789Z ", "shop-1"), ("2026-12-26T22:24:14.1Z 4: ", "4"), ("#12 3.456 ", "#12"),
    ("build\tRun tests\t2026-12-26T22:24:14.123Z ", "build\tRun tests"),
])
def test_what_other_programs_put_in_front_of_a_line(before, lane):
    text = TWO_ERRORS.format("READ", "peek", 10) + TWO_ERRORS.format("WRITE", "poke", 20)
    record = crash_report.parse_log("".join(f"{before}{line}\n" for line in text.splitlines()).encode())
    assert [(event["access"], event["crash_key"]["stacks"], event["seen"][0]["test"]) for event in record["events"]] == [
        ("read", [["peek"]], lane), ("write", [["poke"]], lane)]
    assert record["events"][1]["probably_follows"]["why"] == "same_block"


def test_reports_behind_something_unknown_stay_apart():
    text = TWO_ERRORS.format("READ", "peek", 10) + TWO_ERRORS.format("WRITE", "poke", 20)
    record = crash_report.parse_log("".join(f"shop ~ web {line}\n" for line in text.splitlines()).encode())
    assert [(event["occurrences"], event["probably_follows"]) for event in record["events"]] == [(1, None), (1, None)]
    assert any(line.startswith("2 reports have something in front of each line") for line in record["limitations"])


@pytest.mark.parametrize("before", ["pod=shop1 ", 'time=now level=info msg="', "x" * 300 + " "])
def test_no_prefix_hides_a_write(before):
    text = TWO_ERRORS.format("READ", "peek", 10) + TWO_ERRORS.format("WRITE", "poke", 20)
    record = crash_report.parse_log("".join(f"{before}{line}\n" for line in text.splitlines()).encode())
    assert record["events_total"] == 2 and any(line.startswith("2 reports have something in front") for line in record["limitations"])


@pytest.mark.parametrize("head", [
    "WARNING: ThreadSanitizer: data race (pid={0})\n  Write of size 4 at 0x1 by thread T1:\n    #0 f{0} /src/shop.c:{0}\n\n",
    "=={0}== ERROR: libFuzzer: deadly signal\n    #0 0x1 in f{0} /src/shop.c:{0}\n\n",
    "=={0}== Invalid write of size 1\n=={0}==    at 0x401234: f{0} (shop.c:{0})\n=={0}==  Address 0x1 is not stack'd\n",
])
def test_other_tools_behind_something_unknown(head):
    text = head.format(7) + head.format(8)
    record = crash_report.parse_log("".join(f"pod-1 shop {line}\n" for line in text.splitlines()).encode())
    assert [event["occurrences"] for event in record["events"]] == [1, 1]
    assert any(line.startswith("2 reports have something in front") for line in record["limitations"])


def test_a_write_after_a_read_counts_under_valgrind_too():
    text = "".join(f"==7== Invalid {access} of size 1\n==7==    at 0x401234: {name} (shop.c:{line})\n==7==    by 0x401300: main (shop.c:99)\n"
                   "==7==  Address 0x4a48048 is 0 bytes after a block of size 8 alloc'd\n==7==    at 0x4c2: malloc (vg.c:1)\n==7== \n"
                   for access, name, line in (("read", "peek", 10), ("write", "poke", 20)))
    first, second = crash_report.parse_log(text.encode())["events"]
    assert first["also_writes"] and second["probably_follows"]["why"] == "same_block"


def test_a_report_at_the_end_of_an_open_line_is_read():
    record = crash_report.parse_log(("loading shop" + TWO_ERRORS.format("READ", "peek", 10)).encode())
    assert record["events"][0]["crash_key"]["stacks"] == [["peek"]] and not any("in front of each line" in line for line in record["limitations"])


def test_writes_beyond_the_limit_are_counted():
    text = "".join(TWO_ERRORS.format("READ", f"peek{number}", number) for number in range(1, crash_report.MAX_EVENTS + 1))
    assert not any("are writes" in line for line in crash_report.parse_log(text.encode())["limitations"])
    record = crash_report.parse_log((text + TWO_ERRORS.format("WRITE", "poke", 500) + TWO_ERRORS.format("WRITE", "push", 501)).encode())
    assert any(line.startswith("2 errors that are writes are not listed") for line in record["limitations"])


def test_ctest_and_pytest_name_the_test_too():
    ctest = "    Start 4: shelves\n4/9 Test #4: shelves ..........***Failed    0.01 sec\n" + _error(7, "fill", 10)
    assert _by_function(ctest)["fill"]["seen"][0]["test"] == "shelves"
    assert _by_function("________ test_fill[big] ________\n" + _error(7, "fill", 10))["fill"]["seen"][0]["test"] == "test_fill[big]"


def _side_by_side(logs: dict[str, str]) -> str:
    """The lines of several logs in turn, each with what stands in front of it."""
    left = {front: log.splitlines() for front, log in logs.items()}
    lines = []
    while any(left.values()):
        for front, rest in left.items():
            if rest:
                lines.append(front + rest.pop(0))
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("fronts", [
    ("1: ", "2: "), ("shelf-1  | ", "jars-1   | "), ("2026-01-02T03:04:05.678Z 1: ", "2026-01-02T03:04:05.679Z 2: ")])
def test_tests_that_ran_side_by_side_are_told_apart(fronts):
    one = "[ RUN      ] Shelf.Fills\n" + _error(7, "fill", 10, access="WRITE") + _error(7, "show", 20)
    two = _error(8, "drop", 30, kind="heap-use-after-free") + _error(8, "count", 40, block=0x900) + _error(8, "show", 20)
    start = "    Start 1: shelf\n    Start 2: jars\n" if fronts[0] == "1: " else ""
    log = start + _side_by_side(dict(zip(fronts, (one, two))))
    events = _by_function(log)
    assert {name: (event["occurrences"], event["access"]) for name, event in events.items()} == {
        "fill": (1, "write"), "drop": (1, "read"), "show": (2, "read"), "count": (1, "read")}
    # "show" follows from "fill" in one test and from "drop" in the other, whose blocks have the same address.
    assert _follows(events) == {"fill": None, "drop": None, "show": ("fill", "same_block"), "count": None}
    if start:
        assert [one["test"] for one in events["show"]["seen"]] == ["shelf / Shelf.Fills", "jars"]
    # The line numbers are those of the log as it is.
    lines = log.splitlines()
    assert all("ERROR: AddressSanitizer" in lines[event["line"] - 1] for event in events.values())


def test_one_time_in_front_of_each_line_changes_no_key():
    log = _error(7, "fill", 10, access="WRITE") + _error(7, "show", 20)
    timed = "".join(f"2026-01-02T03:04:05.678Z {line}\n" for line in log.splitlines())
    assert [event["crash_key"] for event in _by_function(timed).values()] == [event["crash_key"] for event in _by_function(log).values()]


def test_a_number_in_front_of_other_lines_is_left_alone():
    log = "3: the third line\n" + _error(7, "fill", 10)
    assert _by_function(log)["fill"]["line"] == 3


def test_processes_that_write_into_each_other_are_not_hidden():
    one, two = _error(7, "fill", 10).splitlines(), _error(8, "show", 20)
    report = crash_report.parse_log(("\n".join(one[:4]) + "\n" + two + "\n".join(one[4:]) + "\n").encode())
    assert any("wrote into each other's reports" in text for text in report["limitations"])
    report = crash_report.parse_log((_error(7, "fill", 10) + two).encode())
    assert not any("wrote into" in text for text in report["limitations"])


def test_valgrind_names_the_block_too():
    def error(what: str, function: str, line: int, address: str) -> str:
        return (f"==9== Invalid {what} of size 1\n==9==    at 0x1: {function} (shelf.c:{line})\n==9==    by 0x2: main (shelf.c:90)\n"
                f"==9==  Address {address} a block of size 1,008 alloc'd\n==9==    at 0x3: malloc (vg_replace_malloc.c:3)\n==9== \n")
    events = _by_function(error("write", "fill", 10, "0x4f0 is 0 bytes after") + error("read", "show", 20, "0x104 is 4 bytes inside")
                     + error("read", "far", 30, "0x2104 is 4 bytes inside"))
    assert _follows(events) == {"fill": None, "show": ("fill", "same_block"), "far": None}


def test_the_finding_and_the_summary_say_what_follows(tmp_path):
    log = "[ RUN      ] Shelf.Fills\n" + _error(7, "fill", 10, access="WRITE") + "[ RUN      ] Shelf.Shows\n" + _error(7, "show", 20)
    first, second = crash_report.log_findings(crash_report.parse_log(log.encode()), "x")
    assert "The test was Shelf.Fills." in first["message"] and "probably" not in first["message"]
    assert "It probably follows from the error at line 3, because it is in the same block of memory." in second["message"]
    assert first["severity"] == second["severity"] == "high"
    _triage(tmp_path, log.encode())
    (path,) = tmp_path.rglob("triage.md")
    text = path.read_text(encoding="utf-8")
    assert "line 3: it is in the same block of memory" in text and "Start with those that follow from no other: 1 of 2." in text


def test_an_error_that_comes_first_with_another_input_follows_from_nothing():
    after = crash_report.log_findings(crash_report.parse_log((_error(7, "fill", 10, access="WRITE") + _error(7, "show", 20)).encode()), "a")
    alone = crash_report.log_findings(crash_report.parse_log(_error(7, "show", 20).encode()), "b")
    for findings in (after + alone, alone + after):
        show = next(item for item in crash_report.join_findings(findings) if "show" in item["message"])
        assert (show["occurrences"], show["raw"]["probably_follows"], show["raw"]["after_another_error"]) == (2, None, False)


def test_a_finding_needs_no_other_report_to_say_what_it_follows_from():
    # A campaign on several cores lists only the last error of each process.
    report = crash_report.parse_log((_error(7, "fill", 10, access="WRITE") + _error(7, "show", 20)).encode())
    (finding,) = crash_report.log_findings({**report, "events": report["events"][1:]}, "x")
    assert "It probably follows from the error at line 2," in finding["message"]
