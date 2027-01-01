"""The reachability check: whether a saved crash is reachable in a real program. No image, no Docker."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "common"))
sys.path.insert(0, str(ROOT / "commands"))
sys.path.insert(0, str(ROOT / "tests"))

import answers  # noqa: E402

_spec = importlib.util.spec_from_file_location("reachability", ROOT / "scripts" / "reachability.py")
rc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rc)


# An invented program and library; no real finding. Allocator wrappers sit above the reader where the bug is.
ALLOC_REPORT = b"""==12==ERROR: AddressSanitizer: requested allocation size 0x4a000000 exceeds maximum supported size of 0x10000000
    #0 0x55 in __interceptor_malloc
    #1 0x66 in calloc
    #2 0x88 in parse_media_header /src/fmt/mediafmt.c:258:5
    #3 0x99 in read_media_header /src/fmt/mediafmt.c:600:9
    #4 0xaa in media_open /src/fmt/open.c:600:5
    #5 0xcc in scan_entry /app/scanner.c:710:8
    #6 0xdd in main /app/mediascan.c:1100:2
SUMMARY: AddressSanitizer: allocation-size-too-big
"""

CLEAN = b"started\nscan done\n"


def parse(raw):
    import crash_report
    return crash_report.parse_log(raw)


# The time option


def test_seconds_reads_units():
    assert rc.seconds("30") == 30
    assert rc.seconds("90s") == 90
    assert rc.seconds("2m") == 120
    assert rc.seconds("1h") == 3600


def test_seconds_rejects_nonsense():
    with pytest.raises(rc.Problem):
        rc.seconds("soon")


# Reading a crash


def test_fired_is_true_for_a_real_report_and_false_for_a_clean_run():
    assert rc.fired(parse(ALLOC_REPORT)) is True
    assert rc.fired(parse(CLEAN)) is False


def test_reached_function_skips_the_allocator_wrappers():
    # The innermost real frame, not __interceptor_malloc / malloc / calloc.
    assert rc.reached_function(["__interceptor_malloc", "x_malloc", "parse_media_header", "main"]) == "parse_media_header"
    assert rc.reached_function(["x_malloc"]) == "x_malloc" and rc.reached_function(["?"]) is None and rc.reached_function([]) is None


def test_stack_frames_are_function_file_line():
    report = parse(ALLOC_REPORT)
    frames = rc.stack_frames(rc.crash_lines(report, report["events"][0]))
    names = [f["function"] for f in frames]
    assert "parse_media_header" in names and "main" in names
    one = next(f for f in frames if f["function"] == "parse_media_header")
    assert one["file"] == "mediafmt.c" and one["line"] == 258


# The verdict


def verdict_of(original, now, symbol=None):
    """The verdict and the block for a program that prints `now`, after the original log."""
    first, why = rc.main_crash(original) if original else (None, "no original")
    verdict, block, gap, _ = rc.crashed(Path("06.bin"), parse(now), now.decode(), first, why, symbol)
    assert (gap is None) == (verdict == "reached") and bool(block["paths"]) == (verdict == "reached")
    return verdict, block, gap


def asan(kind, *frames, after=""):
    lines = "\n".join(f"    #{number} 0x{number + 16:x} in {frame}" for number, frame in enumerate(frames))
    return f"==7==ERROR: AddressSanitizer: {kind} on address 0x602000000014 at pc 0x55 bp 0x7f sp 0x7e\n{lines}\n{after}\n".encode()


OVER = "heap-buffer-overflow"
HARNESS = ("copy_labels /s/labels.c:40:5", "read_sheet /s/labels.c:60:3", "print_labels /s/labels.c:80:3",
           "LLVMFuzzerTestOneInput /s/fuzz.c:9:3", "main /x/FuzzerMain.cpp:20:1")
OFFICE = (*HARNESS[:3], "run_job /app/office.c:30:5", "main /app/office.c:90:2")


def test_reached_builds_the_block_with_a_proven_path():
    verdict, block, _ = verdict_of(ALLOC_REPORT, ALLOC_REPORT)
    assert verdict == rc.REACHED == block["verdict"] == "reached"
    assert block["comparison"]["result"] == "same"
    assert block["library_function"] == "parse_media_header"
    assert block["consumer_stack"] and block["tried"] == []
    assert block["paths"] and block["paths"][0]["proven"] is True


def test_a_crash_without_an_original_report_is_not_reached():
    verdict, block, gap = verdict_of(None, ALLOC_REPORT)
    assert verdict == "crash_unconfirmed" and gap["code"] == "CRASH_NOT_COMPARED"
    assert block["library_function"] == "parse_media_header"  # what was seen stays


def test_the_same_library_crash_below_other_callers_is_the_same():
    verdict, block, _ = verdict_of(asan(OVER, *HARNESS), asan(OVER, *OFFICE))
    assert verdict == "reached" and "labels.c:40" in block["comparison"]["reason"]


@pytest.mark.parametrize("now", [
    asan(OVER, "read_title /app/office.c:12:3", "run_job /app/office.c:30:5", "main /app/office.c:90:2"),
    asan("heap-use-after-free", "read_title /app/office.c:12:3", "run_job /app/office.c:30:5", "main /app/office.c:90:2"),
    # Below the same callers, but in another function of the library.
    asan(OVER, "copy_title /s/labels.c:20:5", *OFFICE[1:]),
])
def test_another_crash_is_never_proof(now):
    verdict, block, gap = verdict_of(asan(OVER, *HARNESS), now, symbol="copy_labels")
    assert verdict == "different_crash" and gap["code"] == "DIFFERENT_CRASH"
    assert "nothing about the original bug" in gap["message"]
    assert block["library_function"] in ("read_title", "copy_title") and block["stated_function"] == "copy_labels"


def reason_of(original, now):
    """Why nobody can tell whether two crashes are the same."""
    verdict, block, _ = verdict_of(original, now)
    assert verdict == "crash_unconfirmed", block["comparison"]
    return block["comparison"]["reason"]


WRITE, READ = "WRITE of size 1 at 0x602000000014 thread T0\n", "READ of size 1 at 0x602000000014 thread T0\n"


@pytest.mark.parametrize("now, why", [
    (asan(OVER, "copy_labels /s/labels.c:44:5", *OFFICE[1:]), "labels.c:44"),
    (asan(OVER, "copy_labels /s/labels.c:40:25", *OFFICE[1:]), "another place in the line"),
    (asan("heap-use-after-free", *OFFICE), "kind of failure does not"),
    (asan("stack-buffer-overflow", *OFFICE), "stack-buffer-overflow"),
    (asan(OVER, "read_sheet /s/labels.c:60:3", *OFFICE[2:]), "another way"),
    # Other callers, another line of a caller, or a library function that only one of them went through.
    (asan(OVER, OFFICE[0], "read_title /app/office.c:7:1", "main /app/office.c:90:2"), "another way"),
    (asan(OVER, OFFICE[0], OFFICE[1], "print_titles /s/labels.c:99:3", *OFFICE[3:]), "another way"),
    (asan(OVER, OFFICE[0], "read_sheet /s/labels.c:61:3", *OFFICE[2:]), "another way"),
    (asan(OVER, OFFICE[0], OFFICE[1], *OFFICE[3:]), "another way"),
    (asan(OVER, "copy_labels", *OFFICE[1:]), "no line numbers"),
    (asan(OVER, OFFICE[0], "read_sheet", *OFFICE[2:]), "no line numbers"),
    (asan(OVER), "does not name the function"),
    (b"==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014 at pc 0x55 bp 0x7f sp 0x7e\n"
     b"    #0 0x4f1a  (/app/office+0x4f1a)\n    #1 0x4f2b  (/app/office+0x4f2b)\n", "does not name the function"),
])
def test_what_cannot_be_told_apart_is_said(now, why):
    assert why in reason_of(asan(OVER, *HARNESS), now)
    # The name a person typed never looks like one that was seen.
    _, block, _ = verdict_of(asan(OVER, *HARNESS), now, symbol="copy_labels")
    assert block["stated_function"] == "copy_labels"
    if "does not name" in why:
        assert block["library_function"] is None


def test_a_read_is_not_a_write():
    def report(access):
        return asan(OVER, *OFFICE).replace(b"    #0", access.encode() + b"    #0", 1)
    assert "a READ and the other a WRITE" in reason_of(report(READ), report(WRITE))
    assert verdict_of(report(READ), report(READ))[0] == "reached"
    assert "only one report says" in reason_of(report(READ), asan(OVER, *OFFICE))
    # A program that shows its progress writes over its own line.
    for progress in (b"1%\r2%\r3%\r", b"1%\r2%\r\x0c3%\r\n", b"\x1b[31m1%\r\x1b[0m\n"):
        assert "a READ and the other a WRITE" in reason_of(report(READ), progress + report(WRITE))
        assert "a READ and the other a WRITE" in reason_of(progress + report(READ), report(WRITE))
    assert "a READ and the other a WRITE" in reason_of(report(READ), report(WRITE).replace(b"WRITE of", b"4%\rWRITE of"))


def test_the_memory_that_was_missed_is_compared():
    def report(side):
        return asan(OVER, *OFFICE, after=f"0x602000000014 is located 1 bytes {side} 8-byte region [0x602000000010,0x602000000018)")
    # Older versions say it in other words.
    assert verdict_of(report("after"), report("to the right of"))[0] == "reached"
    assert "one was after the memory and the other before it" in reason_of(report("after"), report("before"))
    assert "one was before the memory and the other after it" in reason_of(report("to the left of"), report("after"))

    def variable(side):
        return asan("stack-buffer-overflow", *OFFICE, after=f"    [32, 40) 'title' (line 12) <== Memory access at offset 40 {side} this variable\n    [64, 72) 'name' (line 13)")
    assert verdict_of(variable("overflows"), variable("overflows"))[0] == "reached"
    assert "one was after" in reason_of(variable("overflows"), variable("underflows"))

    def globals_near(*near):
        return asan("global-buffer-overflow", *OFFICE, after="\n".join(
            f"0x5 is located 4 bytes {side} global variable '{name}' defined in '/s/labels.c:3' (0x5) of size 8" for side, name in near))
    # The order is up to the compiler, and so is what else is near.
    one = globals_near(("after", "colors"), ("before", "sizes"))
    assert verdict_of(one, globals_near(("before", "sizes"), ("before", "fonts")))[0] == "reached"
    assert verdict_of(one, globals_near(("before", "colors"), ("before", "sizes")))[0] == "reached"
    assert "one was before sizes and the other after it" in reason_of(one, globals_near(("after", "sizes")))

    def segv(address):
        return asan("x", *OFFICE).replace(b"x on address 0x602000000014 at pc", f"SEGV on unknown address{address} (pc".encode())
    assert verdict_of(segv(" 0x000000000000"), segv(" 0x000000000010"))[0] == "reached"
    for address in (" 0x414141414141", ""):  # no address at all for one that x86 does not allow
        assert "only one used an address near 0" in reason_of(segv(" 0x000000000000"), segv(address))
        assert "only one used an address near 0" in reason_of(segv(" 0x000000000000"), b"1%\r2%\r" + segv(address))
    assert verdict_of(segv(" 0x000000000000"), b"1%\r2%\r3%\n" + segv(" 0x000000000000"))[0] == "reached"


def test_a_function_that_only_one_stack_has_can_be_the_one_with_the_mistake():
    # A compiler can leave it out too, but no log shows that.
    assert "through print_labels (labels.c:80), and the harness through read_sheet" in reason_of(
        asan(OVER, *HARNESS), asan(OVER, OFFICE[0], *OFFICE[2:]))
    more = asan(OVER, OFFICE[0], "copy_pair /s/labels.c:71:1", *OFFICE[1:])
    assert "through copy_pair (labels.c:71), and the harness through read_sheet" in reason_of(asan(OVER, *HARNESS), more)
    assert "-fno-optimize-sibling-calls" in reason_of(asan(OVER, *HARNESS), more)
    other = asan(OVER, OFFICE[0], "read_title /s/labels.c:71:1", *RUN)
    assert "-fno-optimize-sibling-calls" not in reason_of(asan(OVER, *HARNESS), other)


def test_columns_count_only_if_both_reports_have_them():
    # GCC prints none.
    assert verdict_of(asan(OVER, *HARNESS), asan(OVER, *(frame.rsplit(":", 1)[0] for frame in OFFICE)))[0] == "reached"
    # Two calls of one function on the same line.
    assert "another way" in reason_of(asan(OVER, *HARNESS), asan(OVER, OFFICE[0], "read_sheet /s/labels.c:60:33", *OFFICE[2:]))


def test_a_function_that_the_harness_calls_itself_can_be_a_helper():
    direct = asan(OVER, HARNESS[0], *HARNESS[3:])
    assert "the harness calls it by itself, and the program through read_sheet" in reason_of(direct, asan(OVER, *OFFICE))
    assert verdict_of(direct, asan(OVER, OFFICE[0], "run_job /app/office.c:30:5", "main /app/office.c:90:2"))[0] == "reached"
    assert "through run_job (job.c:30)" in reason_of(direct, asan(OVER, OFFICE[0], "run_job /app/job.c:30:5", OFFICE[4]))


def test_a_harness_named_like_a_file_of_the_library():
    way = ("read_byte /s/src/read.c:3:9", "read_body /s/src/labels.c:3:5", "read_labels /s/src/labels.c:4:5")
    harness = asan(OVER, *way, "LLVMFuzzerTestOneInput /s/fuzz/labels.c:3:5", FUZZ[1])
    assert "another way" in reason_of(harness, asan(OVER, way[0], "probe_labels /s/src/labels.c:5:5", *RUN))
    assert verdict_of(harness, asan(OVER, *way, *RUN))[0] == "reached"


def test_clang_and_gcc_name_one_function_in_two_ways():
    def crash(name, line=16):
        return asan(OVER, f"{name} /s/labels.cc:{line}:5", *OFFICE[2:])
    # By its line, and by the last part of its name.
    assert "the same compiler" in reason_of(crash("labels::Sheet::operator[](int)"), crash("operator[]"))
    reason_of(crash("labels::Sheet::operator[](int)"), crash("operator[]", 17))
    reason_of(crash("labels::Sheet::convert()"), crash("operator int"))  # by its line alone
    assert verdict_of(crash("labels::Sheet::convert()"), crash("operator int", 17))[0] == "different_crash"


def test_a_stack_without_lines_can_hide_functions():
    # The compiler put the library into main(), and there is no debug information to say so.
    assert "no line numbers" in reason_of(asan(OVER, *HARNESS), asan(OVER, "main (/app/office+0x99)"))
    assert "no line numbers" in reason_of(asan(OVER, "LLVMFuzzerTestOneInput (/s/fuzz+0x99)"), asan(OVER, *OFFICE))


def test_a_frame_without_a_name_can_hide_the_function_they_share():
    named = asan(OVER, "count_pages /app/office.c:30:5", *OFFICE[3:])
    hidden = named.replace(b" in count_pages /app/office.c:30:5", b" in count_pages /app/office.c:30:5\n    #9 0x9  (/app/office+0x99)")
    assert verdict_of(asan(OVER, *HARNESS), named)[0] == "different_crash"
    assert "no name" in reason_of(asan(OVER, *HARNESS), hidden)


def test_a_data_race_has_two_places():
    def race(second):
        first = "\n".join(f"    #{number} {frame} (office+0x9)" for number, frame in enumerate(HARNESS))
        return (f"WARNING: ThreadSanitizer: data race (pid=7)\n  Write of size 4 at 0x7b04 by thread T1:\n{first}\n\n"
                f"  Previous write of size 4 at 0x7b04 by main thread:\n    #0 {second} /s/labels.c:90:1 (office+0x9)\n"
                "    #1 main /s/labels.c:95:1 (office+0x9)\n\nSUMMARY: ThreadSanitizer: data race\n").encode()
    crash = rc.main_crash(race("add_sheet"))[0]
    assert "two places" in rc.compare(crash, crash)[1]
    assert verdict_of(race("add_sheet"), race("add_sheet"))[0] == "crash_unconfirmed"


def test_a_harness_can_have_functions_of_its_own_but_must_be_seen_whole():
    door = "check_footer /s/labels.c:99:5"
    entry = ("LLVMFuzzerTestOneInput /s/fuzz.c:9:3", "main /x/FuzzerMain.cpp:20:1")
    office = asan(OVER, door, *OFFICE[3:])
    assert verdict_of(asan(OVER, door, "feed /s/fuzz.c:5:1", *entry), office)[0] == "reached"
    assert "another way" in reason_of(asan(OVER, door, "feed /s/feed.c:5:1", *entry), office)
    # The program calls the function by itself, and the harness came there through the library.
    assert "another way" in reason_of(asan(OVER, door, HARNESS[2], *entry), office)
    assert "followed down" in reason_of(asan(OVER, door), office)
    assert "followed down" in reason_of(asan(OVER, door, "__libc_start_main ../csu/libc-start.c:360:3"), office)
    assert "another way" in reason_of(asan(OVER, *HARNESS), asan(OVER, OFFICE[0], OFFICE[1]))  # the program's stack is cut short
    # What is missing can also be what the two have in common.
    assert "a part is missing" in reason_of(asan(OVER, "read_title /s/a.c:1"), office)


def request(size, *frames):
    return asan("x", "malloc", *frames).replace(
        b"x on address 0x602000000014 at pc 0x55 bp 0x7f sp 0x7e",
        f"requested allocation size {size:#x} exceeds maximum supported size of 0x10000000".encode())


GIB, ROOM, SHELF = 1 << 30, "make_room /s/shelf.c:22:7", "add_shelf /s/shelf.c:51:2"
PAGE, PRINT = "lay_out_page /s/page.c:64:9", "print_page /s/page.c:92:4"
FUZZ = ("LLVMFuzzerTestOneInput /s/fuzz.c:9:3", "main /x/FuzzerMain.cpp:20:1")
RUN = OFFICE[3:]


@pytest.mark.parametrize("now, same", [
    (request(GIB, ROOM, SHELF, PAGE, PRINT, *RUN), True),
    # SPT's own limit says it in other words than AddressSanitizer.
    (request(GIB, ROOM, SHELF, PAGE, PRINT, *RUN).replace(
        b"==ERROR: AddressSanitizer: requested allocation size 0x40000000 exceeds maximum supported size of 0x10000000",
        b"==SPT: huge allocation of 1073741824 bytes, the limit is 268435456 bytes"), True),
    # A compiler can leave out a wrapper, or it was never there.
    (request(GIB, SHELF, PAGE, PRINT, *RUN), False),
    # The same wrappers, called for something else, or from another line, or for another size.
    (request(GIB, ROOM, SHELF, "add_picture /s/picture.c:18:3", PRINT, *RUN), False),
    (request(GIB, ROOM, SHELF, "lay_out_page /s/page.c:67:9", PRINT, *RUN), False),
    (request(2 * GIB, ROOM, SHELF, PAGE, PRINT, *RUN), False),
])
def test_common_helpers_do_not_make_two_requests_the_same(now, same):
    verdict, block, _ = verdict_of(request(GIB, ROOM, SHELF, PAGE, PRINT, *FUZZ), now)
    assert verdict == ("reached" if same else "crash_unconfirmed"), block["comparison"]


def test_a_helper_that_the_harness_calls_itself_is_not_enough():
    assert "calls it by itself" in reason_of(request(GIB, ROOM, *FUZZ), request(GIB, ROOM, PAGE, *RUN))
    assert "both call it directly" in reason_of(request(GIB, ROOM, *FUZZ), request(GIB, ROOM, *RUN))
    # Unless it is the same program from end to end.
    assert verdict_of(request(GIB, ROOM, *RUN), request(GIB, ROOM, *RUN))[0] == "reached"


def aborts(*frames):
    # glibc with debug information, whose own frames have files too.
    way = ("__pthread_kill_implementation nptl/pthread_kill.c:44:76", "raise signal/raise.c:26:13", "abort stdlib/abort.c:79:7",
           "__assert_fail_base assert/assert.c:96:3", "__assert_fail assert/assert.c:105:3")
    lines = "\n".join(f"    #{number} 0x{number + 16:x} in {frame}" for number, frame in enumerate((*way, *frames)))
    return f"==7==ERROR: AddressSanitizer: ABRT on unknown address 0x7 (pc 0x7f bp 0x7 sp 0x7 T0)\n{lines}\n".encode()


def test_a_common_way_to_abort_does_not_make_two_failures_the_same():
    first = aborts("add_label /s/labels.c:7:3", *RUN)
    assert verdict_of(first, first)[0] == "reached"
    verdict, block, _ = verdict_of(first, aborts("add_title /s/labels.c:9:3", *RUN))
    assert verdict == "different_crash" and block["library_function"] == "add_title"


def test_a_use_after_free_has_two_places():
    def report(*freed, run=RUN):
        after = "freed by thread T0 here:\n" + "\n".join(
            f"    #{number} 0x9 in {frame}" for number, frame in enumerate(("free", *freed)))
        return asan("heap-use-after-free", *HARNESS[:3], *run, after=after)
    clear = "clear_page /s/labels.c:78:1"
    drop, other = "drop_sheet /s/labels.c:70:1", "drop_title /s/labels.c:75:1"
    # The harness frees it itself: that can be its own mistake.
    assert "the same call freed it" in reason_of(report(drop, *FUZZ, run=FUZZ), report(drop, clear, *RUN))
    assert verdict_of(report(drop, clear, *FUZZ, run=FUZZ), report(drop, clear, *RUN))[0] == "reached"
    assert "the same call freed it" in reason_of(report(drop, clear, *FUZZ, run=FUZZ), report(other, clear, *RUN))
    assert "the same call freed it" in reason_of(report(drop, run=FUZZ), report(drop, *RUN))
    # Without lines, two calls of the same functions look like one.
    unlined = ("drop_sheet", "clear_page")
    assert "the same call freed it" in reason_of(report(*unlined, *FUZZ, run=FUZZ), report(*unlined, *RUN))
    assert "only one report" in reason_of(report(drop, *FUZZ, run=FUZZ), asan("heap-use-after-free", *OFFICE))
    for kind in ("heap-use-after-free", "attempting double-free"):
        assert "do not say who freed" in reason_of(*[asan(kind, *OFFICE)] * 2)


def test_memory_of_a_function_that_returned_was_freed_by_nobody():
    after = "Address 0x7ffc is located in stack of thread T0 at offset 32 in frame\n    #0 0x9 in make_title /s/labels.c:20:1"
    for kind in ("stack-use-after-scope", "stack-use-after-return"):
        assert verdict_of(asan(kind, *HARNESS, after=after), asan(kind, *OFFICE, after=after))[0] == "reached"


def overflows(*cycle):
    frames = "\n".join(f"    #{number} 0x5 in {cycle[number % len(cycle)]}" for number in range(40))
    return f"==7==ERROR: AddressSanitizer: stack-overflow on address 0x7ffc (pc 0x5 bp 0x7 sp 0x7 T0)\n{frames}\n".encode()


def test_an_endless_recursion_is_known_by_its_calls():
    value, group, items = "value /s/p.c:10:1", "group /s/p.c:20:1", "value /s/p.c:12:1"
    assert verdict_of(overflows(value, group), overflows(group, value))[0] == "reached"
    assert "not through the same calls" in reason_of(overflows(value, group), overflows(items, group))
    # Another call on the same line. GCC prints no columns to see that.
    assert "not through the same calls" in reason_of(overflows(value, group), overflows("value /s/p.c:10:30", group))
    assert verdict_of(overflows(value, group), overflows("value /s/p.c:10", "group /s/p.c:20"))[0] == "reached"
    # The log has only the top of such a stack. Another recursion of the program can be below.
    assert "a part is missing" in reason_of(overflows(value, group), overflows("walk /app/office.c:5:1"))
    assert "kind of failure does not" in reason_of(overflows(value, group), asan("SEGV", value, *RUN))
    assert "not through the same calls" in reason_of(overflows("value", "group"), overflows("value", "group"))
    # What called the recursion is no part of it.
    entered = overflows(value, group).replace(b"in value /s/p.c:10:1", b"in start /app/a.c:1:1", 1)
    assert verdict_of(entered, overflows(value, group))[0] == "reached"
    # A big array uses up the stack in one call. What called it is no recursion.
    assert verdict_of(asan("stack-overflow", *HARNESS), asan("stack-overflow", *OFFICE))[0] == "reached"
    assert "another way" in reason_of(asan("stack-overflow", *HARNESS), asan("stack-overflow", OFFICE[0], *RUN[1:]))


def test_main_is_another_function_in_each_program():
    one = asan(OVER, "main /s/main.c:9:3")
    assert verdict_of(one, one)[0] == "reached"  # it is the same program
    assert "main.c:9 before and other.c:9 now" in reason_of(one, asan(OVER, "main /s/other.c:9:3"))


def test_the_stack_is_the_one_of_the_crash_only():
    # ASan goes on with who allocated the memory. That is not on the way to the crash.
    more = "allocated by thread T0 here:\n    #0 0x9 in malloc\n    #1 0x8 in new_sheet /s/labels.c:70:1\n    #2 0x7 in main /app/office.c:90:2"
    report = asan(OVER, *OFFICE, after=more)
    verdict, block, _ = verdict_of(report, report)
    assert verdict == "reached"
    assert "new_sheet" not in json.dumps(block) and len(block["consumer_stack"]) == len(OFFICE)


UBSAN = ("/app/office.c:5:3: runtime error: signed integer overflow: 1 + 2147483647 cannot be represented in type 'int'\n"
         "    #0 0x1 in add /app/office.c:5:3\n    #1 0x2 in main /app/office.c:90:2\n\n").encode()


def test_all_errors_of_the_program_are_compared():
    # A harmless error comes first in every run. The original crash is still found behind it, and shown.
    verdict, block, _ = verdict_of(asan(OVER, *HARNESS), UBSAN + asan(OVER, *OFFICE))
    assert verdict == "reached" and block["library_function"] == "copy_labels"
    # The harmless error of both runs does not make two crashes the same.
    other = asan(OVER, "read_title /app/office.c:12:3", "run_job /app/office.c:30:5", "main /app/office.c:90:2")
    assert verdict_of(UBSAN + asan(OVER, *HARNESS), UBSAN + other)[0] == "different_crash"


def test_an_original_log_must_name_its_crash():
    # One error that did not stop the program can come before a crash without a report.
    assert "ended the program" in reason_of(UBSAN, UBSAN)
    title = asan(OVER, "read_title /app/office.c:12:3", *RUN)
    assert "several crashes" in reason_of(title + asan(OVER, *HARNESS), asan(OVER, *OFFICE))
    invalid = b"==7== Invalid read of size 1\n==7==    at 0x1: read_title (office.c:12)\n==7==    by 0x2: main (office.c:90)\n==7== \n"
    assert "several crashes" in rc.main_crash(invalid + asan(OVER, *OFFICE))[1]


def test_errors_that_are_not_listed_leave_it_open(monkeypatch):
    report = parse(asan(OVER, "read_title /app/office.c:12:3", *RUN))
    first, _ = rc.main_crash(asan(OVER, *HARNESS))
    assert rc.match(first, "", report, "")[2] == "different"
    assert rc.match(first, "", {**report, "events_omitted": 1}, "")[2] == "not_comparable"


# The original report


def test_an_original_with_more_errors_than_listed_does_not_name_its_crash(monkeypatch):
    whole = parse(asan(OVER, *HARNESS))
    monkeypatch.setattr(rc.crash_report, "parse_log", lambda raw: {**whole, "events_omitted": 1})
    assert "several crashes" in rc.main_crash(asan(OVER, *HARNESS))[1]


def replay(tmp_path, *rows):
    path = tmp_path / "replay-result.json"
    path.write_text(json.dumps({"results": rows}), encoding="utf-8")
    return path


def test_a_log_is_about_one_input(tmp_path):
    log = tmp_path / "crash.log"
    log.write_bytes(b'{"harness": "starts"}\n' + asan(OVER, *HARNESS))
    found, why = rc.Original(log, 1).crash("0" * 64)
    assert (found.function, found.place, why) == ("copy_labels", "labels.c:40", "")
    with pytest.raises(rc.Problem, match="the log of one crash"):
        rc.Original(log, 2)


@pytest.mark.parametrize("text", ["", "all fine\n", "{", "[1]", '{"a":' * 100_000, '{"results": 5}', "{}", '{"crashes": []}', '{"events": []}'])
def test_a_file_that_is_no_crash_report_is_refused(tmp_path, text):
    path = tmp_path / "original"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(rc.Problem) as caught:
        rc.Original(path, 1)
    assert caught.value.code == "ORIGINAL_INVALID"
    assert "log" in str(caught.value) and ("does not have the stacks" in str(caught.value)) == ("[]" in text)


def test_what_is_no_file_is_refused(tmp_path):
    rc.os.mkfifo(tmp_path / "pipe")
    for path in (tmp_path / "absent", tmp_path, tmp_path / "pipe"):
        with pytest.raises(rc.Problem) as caught:
            rc.Original(path, 1)
        assert caught.value.code == "NO_ORIGINAL"


def test_a_replay_names_its_inputs(tmp_path):
    row = {"input_sha256": "a" * 64, "status": "still_repro", "stderr": asan(OVER, *HARNESS).decode(), "stdout": ""}
    original = rc.Original(replay(
        tmp_path, row, {**row, "input_sha256": "b" * 64, "stderr": "\ud800", "stdout": row["stderr"]},
        {**row, "input_sha256": "c" * 64, "status": "not_reproduced"}, {**row, "input_sha256": "d" * 64, "stderr": 5},
        5, {"input_sha256": 5, "status": "still_repro"}), 9)
    for sha in "ab":
        found, why = original.crash(sha * 64)
        assert found.function == "copy_labels" and why == ""
    assert original.crash("c" * 64) == (None, "replay-result.json has no crash of this input")
    assert original.crash("d" * 64)[0] is None and "no crash report" in original.crash("d" * 64)[1]


def test_no_path_found_is_not_safe_and_makes_a_gap():
    verdict, block, gap = rc.missed(Path("07.bin"), False, 0, "", None, None, ["ran: x"])
    assert verdict == rc.NO_PATH
    assert block["verdict"] == "no_path_found"
    assert block["consumer_stack"] == [] and block["paths"] == []
    assert gap is not None and gap["code"] == "NO_PATH_FOUND"
    assert "not" in gap["message"].lower() and "safe" in gap["message"].lower()


def test_not_in_build_when_the_registration_symbol_is_absent(monkeypatch):
    monkeypatch.setattr(rc, "has_symbol", lambda program, symbol: False)
    verdict, block, gap = rc.missed(Path("06.bin"), False, 0, "prog", "parse_media_header",
                                   "mediascan_register_rare_format", ["ran: x"])
    assert verdict == rc.NOT_IN_BUILD
    assert block["verdict"] == "not_in_build"
    assert any("mediascan_register_rare_format" in line for line in block["tried"])
    # not_in_build carries a structured caveat so a report cannot turn it into a plain "not affected".
    assert gap is not None and gap["code"] == "RUNTIME_LOAD_NOT_COVERED"
    assert any("dlopen" in line for line in block["tried"])


def test_a_slow_run_without_a_report_is_no_path_not_reached():
    verdict, block, _ = rc.missed(Path("h.bin"), True, -1, "", None, None, ["ran: x"])
    assert verdict == rc.NO_PATH
    assert any("did not finish" in line for line in block["tried"])


def test_a_typed_name_is_not_a_measurement():
    _, block, _ = rc.missed(Path("h.bin"), False, 0, "", "typed_name", None, ["ran: x"])
    assert block["library_function"] is None and block["stated_function"] == "typed_name" and block["comparison"] is None


def test_cannot_check_the_build_falls_back_to_no_path(monkeypatch):
    # A stripped binary: nm reads nothing, so not_in_build must not be claimed.
    monkeypatch.setattr(rc, "has_symbol", lambda program, symbol: None)
    verdict, block, _ = rc.missed(Path("06.bin"), False, 0, "prog", None, "mediascan_register_rare_format", ["ran: x"])
    assert verdict == rc.NO_PATH
    assert any("could not read the symbol table" in line for line in block["tried"])


def test_a_crash_without_a_sanitizer_report_is_flagged_not_a_clean_miss():
    # Exit 139 (SIGSEGV) with no readable report: the program crashed but we cannot place it. Not no_path_found-as-safe.
    verdict, block, gap = rc.missed(Path("c.bin"), False, 139, "prog", None, None, ["ran: ./rel {input}"])
    assert verdict == rc.NO_PATH
    assert gap is not None and gap["code"] == "CRASH_NO_REPORT"
    assert any("no sanitizer report" in line for line in block["tried"])


def test_a_crash_without_a_report_never_reads_as_not_in_build(monkeypatch):
    # Even if the registration symbol is absent, a visible crash must not be reported as a reassuring not_in_build.
    monkeypatch.setattr(rc, "has_symbol", lambda program, symbol: False)
    verdict, _, gap = rc.missed(Path("c.bin"), False, 134, "prog", None, "marker", ["ran: x"])
    assert verdict == rc.NO_PATH and gap["code"] == "CRASH_NO_REPORT"


def test_a_timeout_gets_its_own_gap_not_a_did_not_reach_message():
    _, _, gap = rc.missed(Path("h.bin"), True, -1, "prog", None, None, ["ran: x"])
    assert gap is not None and gap["code"] == "TIMED_OUT"
    assert "did not reach" not in gap["message"]


def test_has_symbol_finds_a_marker_defined_in_a_linked_library(monkeypatch, tmp_path):
    # The vulnerable code and its marker can live in a .so the program links: absence from the exe is not "not built".
    prog = tmp_path / "prog"
    prog.write_text("x")
    monkeypatch.setattr(rc, "_defined_symbols", lambda path: {"marker"} if str(path).endswith(".so") else {"main"})
    monkeypatch.setattr(rc, "_shared_libraries", lambda program: (["/lib/librare.so"], "ok"))
    assert rc.has_symbol(str(prog), "marker") is True


def test_has_symbol_is_unknown_when_a_linked_library_cannot_be_read(monkeypatch, tmp_path):
    # Dynamically linked, symbol not in the exe, and a library's table cannot be read -> unknown, never "not built".
    prog = tmp_path / "prog"
    prog.write_text("x")
    monkeypatch.setattr(rc, "_defined_symbols", lambda path: {"main"} if not str(path).endswith(".so") else None)
    monkeypatch.setattr(rc, "_shared_libraries", lambda program: (["/lib/librare.so"], "ok"))
    assert rc.has_symbol(str(prog), "marker") is None


def test_has_symbol_not_in_build_only_when_static_and_absent(monkeypatch, tmp_path):
    # A fully static program with the marker absent is a sound "not built in".
    prog = tmp_path / "prog"
    prog.write_text("x")
    monkeypatch.setattr(rc, "_defined_symbols", lambda path: {"main"})
    monkeypatch.setattr(rc, "_shared_libraries", lambda program: ([], "static"))
    assert rc.has_symbol(str(prog), "marker") is False


def test_has_symbol_unknown_when_libraries_cannot_be_enumerated(monkeypatch, tmp_path):
    prog = tmp_path / "prog"
    prog.write_text("x")
    monkeypatch.setattr(rc, "_defined_symbols", lambda path: {"main"})
    monkeypatch.setattr(rc, "_shared_libraries", lambda program: ([], "error"))
    assert rc.has_symbol(str(prog), "marker") is None


def test_has_symbol_unknown_when_a_program_can_load_code_at_runtime(monkeypatch, tmp_path):
    # The symbol is in neither the exe nor its linked libs, but the program imports dlopen, so it may load it: unknown.
    prog = tmp_path / "prog"
    prog.write_text("x")
    monkeypatch.setattr(rc, "_defined_symbols", lambda path: {"main"})
    monkeypatch.setattr(rc, "_shared_libraries", lambda program: (["/lib/libc.so"], "ok"))
    monkeypatch.setattr(rc, "_loads_plugins", lambda program: True)
    assert rc.has_symbol(str(prog), "marker") is None


def test_has_symbol_not_in_build_when_no_plugins_and_absent(monkeypatch, tmp_path):
    # Dynamically linked, all libs readable and absent, and the program cannot load code at run time -> sound not_in_build.
    prog = tmp_path / "prog"
    prog.write_text("x")
    monkeypatch.setattr(rc, "_defined_symbols", lambda path: {"main"})
    monkeypatch.setattr(rc, "_shared_libraries", lambda program: (["/lib/libc.so"], "ok"))
    monkeypatch.setattr(rc, "_loads_plugins", lambda program: False)
    assert rc.has_symbol(str(prog), "marker") is False


def test_defined_symbols_strips_version_suffixes(monkeypatch, tmp_path):
    # A stripped library lists versioned names (foo@@LIB_1.0); the bare name must still match.
    lib = tmp_path / "libx.so"
    lib.write_text("x")

    class Done:
        returncode = 0
        stdout = "0000000000001000 T risky_registered@@LIBX_1.0\n0000000000002000 T plain_sym\n"
        stderr = ""

    monkeypatch.setattr(rc.subprocess, "run", lambda *a, **k: Done())
    syms = rc._defined_symbols(str(lib))
    assert "risky_registered" in syms and "plain_sym" in syms


def test_launch_failure_keeps_recipe_failed_even_when_the_symbol_is_absent(monkeypatch):
    # A recipe that never started the program must stay RECIPE_FAILED, not become a reassuring not_in_build.
    monkeypatch.setattr(rc, "has_symbol", lambda program, symbol: False)
    verdict, _, gap = rc.missed(Path("c.bin"), False, 127, "prog", None, "marker", ["ran: ./missing x"])
    assert verdict == rc.NO_PATH and gap["code"] == "RECIPE_FAILED"


def test_shared_libraries_unresolved_dependency_is_not_a_clean_absence(monkeypatch, tmp_path):
    # ldd printing "=> not found" means a dependency could not be resolved, so absence cannot be concluded.
    prog = tmp_path / "prog"
    prog.write_text("x")

    class Done:
        returncode = 0
        stdout = "\tlibrare.so => not found\n\tlibc.so.6 => /lib64/libc.so.6 (0x00007f)\n"
        stderr = ""

    monkeypatch.setattr(rc.subprocess, "run", lambda *a, **k: Done())
    paths, status = rc._shared_libraries(str(prog))
    assert status == "error" and paths == []


# The static shortlist


def test_trace_paths_marks_candidates_possible_and_keeps_gaps(monkeypatch, tmp_path):
    traced = {"data": {"paths": [{"steps": [
        {"function": "media_open", "path": "open.c", "line": 600, "through": None},
        {"function": "read_media_header", "path": "mediafmt.c", "line": 600, "through": "media_reader.read_header"},
    ]}], "gaps": [{"code": "function-pointer", "message": "a table of readers"}]}}

    class Done:
        stdout = json.dumps(traced)
        stderr = ""

    monkeypatch.setattr(rc.subprocess, "run", lambda *a, **k: Done())
    paths, gaps = rc.trace_paths(tmp_path, "proj", "HEAD", "read_media_header", tmp_path)
    assert paths and paths[0]["proven"] is False
    assert paths[0]["chain"][1]["through_pointer"] == "media_reader.read_header"
    assert any(g["code"] == "FUNCTION_POINTER" for g in gaps)


def test_trace_paths_never_raises_when_the_tracer_breaks(monkeypatch, tmp_path):
    class Done:
        stdout = "not json"
        stderr = "boom"

    monkeypatch.setattr(rc.subprocess, "run", lambda *a, **k: Done())
    paths, gaps = rc.trace_paths(tmp_path, "proj", "", "f", tmp_path)
    assert paths == [] and gaps and gaps[0]["code"] == "TRACE_FAILED"


# The run recipe


def test_run_recipe_gives_absolute_paths_and_captures_output(tmp_path):
    crash = tmp_path / "c.bin"
    crash.write_bytes(b"payload-bytes")
    work = tmp_path / "work"
    work.mkdir()
    log = tmp_path / "out.log"
    # {input}/{dir} are absolute, so the recipe can use them from any directory.
    recipe = "cat {input}; echo dir-is $(basename {dir})"
    code, timed_out, raw = rc.run_recipe(recipe, crash, work, dict(rc.os.environ), 10, log, tmp_path)
    assert code == 0 and not timed_out
    assert b"payload-bytes" in raw and b"dir-is work" in raw


def test_run_recipe_runs_in_the_users_directory_so_a_relative_program_resolves(tmp_path):
    # A program invoked as ./prog must resolve against the directory the user launched spt from, not the scratch dir.
    proj = tmp_path / "proj"
    proj.mkdir()
    prog = proj / "prog"
    prog.write_text("#!/bin/sh\ncat \"$1\"\n")
    prog.chmod(0o755)
    crash = tmp_path / "c.bin"
    crash.write_bytes(b"hello-from-relative")
    work = tmp_path / "work"
    work.mkdir()
    code, timed_out, raw = rc.run_recipe("./prog {input}", crash, work, dict(rc.os.environ), 10,
                                         tmp_path / "o.log", proj)
    assert code == 0 and not timed_out and b"hello-from-relative" in raw


def test_run_recipe_times_out_without_hanging(tmp_path):
    crash = tmp_path / "c.bin"
    crash.write_bytes(b"x")
    work = tmp_path / "w"
    work.mkdir()
    code, timed_out, _ = rc.run_recipe("cat {input}; sleep 30", crash, work, dict(rc.os.environ), 1,
                                       tmp_path / "l.log", tmp_path)
    assert timed_out is True


def test_a_recipe_that_cannot_start_the_program_is_not_evidence(tmp_path):
    # Exit 127 (command not found) must not pass silently as no_path_found: it is flagged as RECIPE_FAILED.
    verdict, block, gap = rc.missed(Path("06.bin"), False, 127, "", None, None, ["ran: ./missing x"])
    assert verdict == rc.NO_PATH
    assert gap is not None and gap["code"] == "RECIPE_FAILED"
    assert any("not have started" in line for line in block["tried"])


# The command line and the answer envelope


def test_the_recipe_must_use_a_placeholder(capsys):
    code = rc.main(["--cases", "x", "--run", "./prog fixed-file"])
    assert code == 2
    printed = json.loads(capsys.readouterr().out)
    assert printed["status"] == "error" and printed["error"]["code"] == "RUN_RECIPE"


def test_missing_cases_is_a_clean_error(capsys, tmp_path):
    code = rc.main(["--cases", str(tmp_path / "nope"), "--run", "cat {input}"])
    assert code == 1
    printed = json.loads(capsys.readouterr().out)
    assert printed["schema"] == "spt.answer/1" and printed["error"]["code"] == "NO_CASES"


def test_end_to_end_answer_validates_against_the_schema(tmp_path, capsys):
    good = tmp_path / "good.bin"
    good.write_bytes(b"not a crash")
    code = rc.main(["--cases", str(good), "--run", "cat {input} >/dev/null", "--timeout", "5",
                    "--output", str(tmp_path / "out"), "--json"])
    assert code == 0
    printed = json.loads(capsys.readouterr().out)
    # The seven-key envelope and the spt.reachability/2 data both hold.
    answers.check(printed)
    assert printed["data_schema"] == "spt.reachability/2"
    assert printed["data"]["counts"]["no_path_found"] == 1
    assert printed["data"]["static_shortlist"] == []  # no repo traced, but the key is always present
    finding = printed["data"]["findings"][0]
    assert finding["reachability"]["verdict"] == "no_path_found"
    # Nothing fired, so the crash fields are null, not an "unknown" placeholder.
    assert finding["crash_key"] is None and finding["crash_type"] is None


@pytest.mark.parametrize("original, verdict, status", [
    ("same", "reached", "ok"), ("other", "different_crash", "partial"), (None, "crash_unconfirmed", "partial")])
def test_a_crash_answers_in_the_promised_form(tmp_path, capsys, original, verdict, status):
    logs = {"same": asan(OVER, *HARNESS), "other": asan(OVER, "check_footer /s/labels.c:99:5", *HARNESS[3:])}
    case, printed = tmp_path / "case\x1b[31m.bin", tmp_path / "printed"
    case.write_bytes(b"x")
    printed.write_bytes(asan(OVER, *OFFICE))
    arguments = ["--cases", str(case), "--run", f"cat {printed}; test -f {{input}}; exit 134", "--symbol", "typed_name",
                 "--output", str(tmp_path / "out")]
    if original:
        (tmp_path / "original.log").write_bytes(logs[original])
        arguments += ["--original", str(tmp_path / "original.log")]
    assert rc.main([*arguments, "--json"]) == 0
    found = json.loads(capsys.readouterr().out)
    answers.check(found)
    assert found["status"] == status and found["data"]["counts"][verdict] == 1
    record = found["data"]["findings"][0]
    assert record["reachability"]["verdict"] == verdict
    assert record["input_sha256"] == hashlib.sha256(b"x").hexdigest()
    assert (record["original"] or {}).get("function") == {"same": "copy_labels", "other": "check_footer", None: None}[original]
    assert record["crash_key"]["stacks"] == [["copy_labels", "read_sheet", "print_labels"]]
    # A person reads the same, and the name of a file cannot act on the terminal.
    assert rc.main(arguments) == 0
    text = capsys.readouterr().out
    assert rc.WORDS[verdict].split(",")[0] in text and "\x1b[31m" not in text


def test_a_cut_stack_is_read_again_in_the_slow_way(tmp_path, capsys):
    # The fast way goes from the wrapper straight to where the C library starts the program.
    short = request(GIB, ROOM, "__libc_start_main ../csu/libc-start.c:360:3")
    whole = request(GIB, ROOM, PAGE, *RUN)
    for name, text in (("short", short), ("whole", whole), ("original.log", whole)):
        (tmp_path / name).write_bytes(text)
    case = tmp_path / "case.bin"
    case.write_bytes(b"x")
    # Each run gets a new folder, also when the command is repeated: a file of the run before would end this one.
    recipe = (f"test ! -e {{dir}}/seen || exit 0; touch {{dir}}/seen; case $ASAN_OPTIONS in "
              f"*fast_unwind_on_malloc=0*) cat {tmp_path}/whole;; *) cat {tmp_path}/short;; esac; exit 1")
    arguments = ["--cases", str(case), "--run", recipe, "--output", str(tmp_path / "out"), "--json"]
    for _ in range(2):
        assert rc.main([*arguments, "--original", str(tmp_path / "original.log")]) == 0
        record = json.loads(capsys.readouterr().out)["data"]["findings"][0]
        assert record["reachability"]["verdict"] == "reached" and record["log"] == "logs/0001-whole-stack.log"
    assert rc.main(arguments) == 0  # nothing to compare with, so no second run
    assert json.loads(capsys.readouterr().out)["data"]["findings"][0]["log"] == "logs/0001.log"
    # A second run without a crash does not take away the first.
    (tmp_path / "whole").write_bytes(b"")
    assert rc.main([*arguments, "--original", str(tmp_path / "original.log")]) == 0
    assert json.loads(capsys.readouterr().out)["data"]["findings"][0]["log"] == "logs/0001.log"


def test_a_cut_stack_of_a_free_is_read_again_too():
    def cut(*freed):
        log = asan("heap-use-after-free", *OFFICE, after="freed by thread T0 here:\n    #0 0x9 in free\n" + "\n".join(
            f"    #{number} 0x9 in {frame}" for number, frame in enumerate(freed, 1)))
        return rc._cut_short(parse(log), log.decode())
    assert cut("drop_sheet /s/labels.c:70:1") and not cut("drop_sheet /s/labels.c:70:1", *RUN)


def test_why_a_program_has_no_limit_is_said(monkeypatch, tmp_path):
    program, runtime, folder = tmp_path / "office", tmp_path / "libasan.so.5", tmp_path / "scratch"
    folder.mkdir()
    # The program can name the option too. Only the runtime has it as a word of its own.
    program.write_bytes(b"\x7fELF __asan_init max_allocation_size_mb=1024")
    runtime.write_bytes(b"\x7fELF allocator_may_return_null")
    monkeypatch.setattr(rc, "_shared_libraries", lambda path: ([str(runtime)], "ok"))
    monkeypatch.setattr(rc, "_which", lambda name: "")

    def why(recipe="./office {input}", program=program, folder=folder):
        environment, reason = rc.allocation_limit(program, recipe, 256, folder)
        assert environment == {}
        return reason
    assert "no C compiler" in why()
    monkeypatch.setattr(rc, "_which", lambda name: "/bin/false")
    assert "could not be built" in why()
    assert "TMPDIR" in why(folder=None)
    for name in ("my scratch", "my:scratch"):  # LD_PRELOAD splits there
        assert "a space or a colon" in why(folder=tmp_path / name)
    # A newer runtime has a limit, and needs no compiler.
    runtime.write_bytes(b"\x7fELF\0max_allocation_size_mb\0")
    assert why() == ""
    assert "sets ASAN_OPTIONS itself" in why("ASAN_OPTIONS=detect_leaks=0 ./office {input}")
    program.write_bytes(b"\x7fELF")
    assert "no AddressSanitizer" in why()
    assert "can't be read" in why(program=tmp_path / "absent")
    assert "without --program" in why(program=None)
    assert "takes it away" in rc.allocation_limit(program, "", 0, folder)[1]


def test_no_folder_for_temporary_files_is_no_reason_to_stop(monkeypatch, tmp_path, capsys):
    def none(**_):
        raise FileNotFoundError(2, "No usable temporary directory found")
    monkeypatch.setattr(rc.tempfile, "TemporaryDirectory", none)
    (tmp_path / "case").write_text("x")
    assert rc.main(["--cases", str(tmp_path / "case"), "--run", "cat {input}", "--output", str(tmp_path / "out"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["data"]["counts"]["no_path_found"] == 1


BIG = """#include <stdio.h>
#include <stdlib.h>
static char *make_room(size_t rows) { return malloc(rows << 20); }
static char *lay_out_page(size_t rows) { char *page = make_room(rows); return page ? page + 1 : 0; }
int main(void) { char *page = lay_out_page(600); puts(page ? "done" : "refused"); return 0; }
"""


@pytest.mark.skipif(not shutil.which("gcc"), reason="needs gcc")
def test_an_old_runtime_gets_a_limit_in_every_kind_of_recipe(monkeypatch, tmp_path, capsys):
    (tmp_path / "page.c").write_text(BIG)
    program = tmp_path / "page"
    subprocess.run(["gcc", "-g", "-O0", "-fsanitize=address", "-o", str(program), str(tmp_path / "page.c")], check=True)
    monkeypatch.setattr(rc, "_shared_libraries", lambda path: ([], "ok"))  # so the runtime counts as one without a limit
    case = tmp_path / "case.bin"
    case.write_bytes(b"x")
    log = tmp_path / "original.log"

    def answer_for(recipe):
        arguments = ["--cases", str(case), "--run", f"test -e {{input}}; {recipe}", "--program", str(program),
                     "--max-allocation-mb", "512", "--output", str(tmp_path / "my out"), "--json"]
        assert rc.main([*arguments, *(["--original", str(log)] if log.exists() else [])]) == 0
        given = json.loads(capsys.readouterr().out)
        answers.check(given)
        return given["data"]["findings"][0]["reachability"]["verdict"], [gap["code"] for gap in given["gaps"]], given["gaps"]
    assert answer_for(program)[0] == "crash_unconfirmed"
    log.write_bytes((tmp_path / "my out/logs/0001.log").read_bytes())
    assert b"SPT: huge allocation of 629145600 bytes" in log.read_bytes()
    for recipe in (program, f"echo x | {program} | cat", f"{program} & wait",
                   f"ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=0 {program}"):
        assert answer_for(recipe)[:2] == ("reached", [])
    # The program must still run if it can't have the library, and the answer says so.
    for recipe, why in ((f"ASAN_OPTIONS=detect_leaks=0 {program}", "Add verify_asan_link_order=0"),
                        (f"env -i ASAN_OPTIONS=detect_leaks=0 {program}", "was not loaded"), (f"LD_PRELOAD= ASAN_OPTIONS=detect_leaks=0 {program}", "was not loaded")):
        verdict, codes, gaps = answer_for(recipe)
        assert (verdict, codes) == ("no_path_found", ["NO_PATH_FOUND", "ALLOCATION_NOT_LIMITED"]) and why in gaps[1]["message"]
        assert "done" in (tmp_path / "my out/logs/0001.log").read_text()


def test_a_missed_huge_request_is_no_quiet_miss_without_a_limit(tmp_path, capsys):
    case = tmp_path / "case.bin"
    case.write_bytes(b"x")
    huge, other = request(GIB, PAGE, *RUN), asan(OVER, *HARNESS)
    (tmp_path / "now").write_bytes(other)
    for name, log, recipe, codes in (
            ("huge", huge, "test -e {input}", ["NO_PATH_FOUND", "ALLOCATION_NOT_LIMITED"]),
            ("other", other, "test -e {input}", ["NO_PATH_FOUND"]),
            # It got the memory, went on, and crashed elsewhere.
            ("later", huge, f"test -e {{input}}; cat {tmp_path}/now; exit 1", ["DIFFERENT_CRASH", "ALLOCATION_NOT_LIMITED"]),
            ("same", other, f"test -e {{input}}; cat {tmp_path}/now; exit 1", [])):
        (tmp_path / name).write_bytes(log)
        assert rc.main(["--cases", str(case), "--run", recipe, "--original", str(tmp_path / name),
                        "--output", str(tmp_path / "out"), "--json"]) == 0
        given = json.loads(capsys.readouterr().out)
        answers.check(given)
        assert [gap["code"] for gap in given["gaps"]] == codes


def test_an_output_folder_that_cannot_be_made_is_an_answer(tmp_path, capsys):
    (tmp_path / "file").write_text("x")
    assert rc.main(["--cases", str(tmp_path / "file"), "--run", "cat {input}", "--output", str(tmp_path / "file"), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "OUTPUT"


@pytest.mark.skipif(os.geteuid() == 0, reason="root may enter every folder")
def test_a_folder_in_path_that_the_user_may_not_enter_is_passed_over(monkeypatch, tmp_path):
    closed, tools = tmp_path / "closed", tmp_path / "tools"
    for folder in (closed, tools):
        folder.mkdir()
        (folder / "a-tool").write_text("#!/bin/sh\n")
        (folder / "a-tool").chmod(0o755)
    monkeypatch.setenv("PATH", f"{closed}{os.pathsep}{tools}")
    closed.chmod(0)
    try:
        assert rc._which("a-tool") == str(tools / "a-tool") and rc._which("another") == ""
    finally:
        closed.chmod(0o755)
