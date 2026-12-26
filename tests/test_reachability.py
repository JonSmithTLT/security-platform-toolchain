"""The reachability check: whether a saved crash is reachable in a real program. No image, no Docker."""

from __future__ import annotations

import importlib.util
import json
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
    assert rc.reached_function(parse(ALLOC_REPORT)) == "parse_media_header"


def test_stack_frames_are_function_file_line():
    frames = rc.stack_frames(parse(ALLOC_REPORT))
    names = [f["function"] for f in frames]
    assert "parse_media_header" in names and "main" in names
    one = next(f for f in frames if f["function"] == "parse_media_header")
    assert one["file"] == "mediafmt.c" and one["line"] == 258


# The verdict


def test_reached_builds_the_block_with_a_proven_path():
    verdict, block, gap = rc.judge(Path("06.bin"), parse(ALLOC_REPORT), False, 0, "", None, None, ["ran: x"])
    assert verdict == rc.REACHED
    assert block["verdict"] == "reached"
    assert block["library_function"] == "parse_media_header"
    assert block["consumer_stack"] and block["tried"] == []
    assert block["paths"] and block["paths"][0]["proven"] is True
    assert gap is None


def test_no_path_found_is_not_safe_and_makes_a_gap():
    verdict, block, gap = rc.judge(Path("07.bin"), parse(CLEAN), False, 0, "", None, None, ["ran: x"])
    assert verdict == rc.NO_PATH
    assert block["verdict"] == "no_path_found"
    assert block["consumer_stack"] == [] and block["paths"] == []
    assert gap is not None and gap["code"] == "NO_PATH_FOUND"
    assert "not" in gap["message"].lower() and "safe" in gap["message"].lower()


def test_not_in_build_when_the_registration_symbol_is_absent(monkeypatch):
    monkeypatch.setattr(rc, "has_symbol", lambda program, symbol: False)
    verdict, block, gap = rc.judge(Path("06.bin"), parse(CLEAN), False, 0, "prog", "parse_media_header",
                                   "mediascan_register_rare_format", ["ran: x"])
    assert verdict == rc.NOT_IN_BUILD
    assert block["verdict"] == "not_in_build"
    assert any("mediascan_register_rare_format" in line for line in block["tried"])
    # not_in_build carries a structured caveat so a report cannot turn it into a plain "not affected".
    assert gap is not None and gap["code"] == "RUNTIME_LOAD_NOT_COVERED"
    assert any("dlopen" in line for line in block["tried"])


def test_a_slow_run_without_a_report_is_no_path_not_reached():
    verdict, block, _ = rc.judge(Path("h.bin"), parse(CLEAN), True, -1, "", None, None, ["ran: x"])
    assert verdict == rc.NO_PATH
    assert any("did not finish" in line for line in block["tried"])


def test_cannot_check_the_build_falls_back_to_no_path(monkeypatch):
    # A stripped binary: nm reads nothing, so not_in_build must not be claimed.
    monkeypatch.setattr(rc, "has_symbol", lambda program, symbol: None)
    verdict, block, _ = rc.judge(Path("06.bin"), parse(CLEAN), False, 0, "prog", None, "mediascan_register_rare_format", ["ran: x"])
    assert verdict == rc.NO_PATH
    assert any("could not read the symbol table" in line for line in block["tried"])


def test_a_crash_without_a_sanitizer_report_is_flagged_not_a_clean_miss():
    # Exit 139 (SIGSEGV) with no readable report: the program crashed but we cannot place it. Not no_path_found-as-safe.
    verdict, block, gap = rc.judge(Path("c.bin"), parse(CLEAN), False, 139, "prog", None, None, ["ran: ./rel {input}"])
    assert verdict == rc.NO_PATH
    assert gap is not None and gap["code"] == "CRASH_NO_REPORT"
    assert any("no sanitizer report" in line for line in block["tried"])


def test_a_crash_without_a_report_never_reads_as_not_in_build(monkeypatch):
    # Even if the registration symbol is absent, a visible crash must not be reported as a reassuring not_in_build.
    monkeypatch.setattr(rc, "has_symbol", lambda program, symbol: False)
    verdict, _, gap = rc.judge(Path("c.bin"), parse(CLEAN), False, 134, "prog", None, "marker", ["ran: x"])
    assert verdict == rc.NO_PATH and gap["code"] == "CRASH_NO_REPORT"


def test_a_timeout_gets_its_own_gap_not_a_did_not_reach_message():
    _, _, gap = rc.judge(Path("h.bin"), parse(CLEAN), True, -1, "prog", None, None, ["ran: x"])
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
    verdict, _, gap = rc.judge(Path("c.bin"), parse(CLEAN), False, 127, "prog", None, "marker", ["ran: ./missing x"])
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
    verdict, block, gap = rc.judge(Path("06.bin"), parse(CLEAN), False, 127, "", None, None, ["ran: ./missing x"])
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
    # The seven-key envelope and the spt.reachability/1 data both hold.
    answers.check(printed)
    assert printed["data_schema"] == "spt.reachability/1"
    assert printed["data"]["counts"]["no_path_found"] == 1
    assert printed["data"]["static_shortlist"] == []  # no repo traced, but the key is always present
    finding = printed["data"]["findings"][0]
    assert finding["reachability"]["verdict"] == "no_path_found"
    # Nothing fired, so the crash fields are null, not an "unknown" placeholder.
    assert finding["crash_key"] is None and finding["crash_type"] is None
