"""Offline unit tests for commands/qa_tools.py, qa_native.py, qa_protocol.py, and QA pipelines."""

from __future__ import annotations

import io
import json
import os
import re
import resource
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import jobs
import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import crash_report  # noqa: E402
import job_answers  # noqa: E402
import qa_native  # noqa: E402
import qa_protocol  # noqa: E402
import qa_tools  # noqa: E402


def _load_schema(name: str) -> dict:
    return json.loads((ROOT / "schemas" / name).read_text(encoding="utf-8"))


def test_engine_registry_has_libfuzzer_afl_and_deferred_honggfuzz():
    assert qa_tools.get_engine_spec("libfuzzer").status == "first-class"
    assert qa_tools.get_engine_spec("afl").status == "first-class"
    with pytest.raises(qa_tools.UnsupportedEngineError) as exc:
        qa_tools.get_engine_spec("honggfuzz")
    assert exc.value.code == "ENGINE_DEFERRED"
    with pytest.raises(qa_tools.UnsupportedEngineError) as exc2:
        qa_tools.get_engine_spec("nonexistent")
    assert exc2.value.code == "ENGINE_UNKNOWN"


def test_parse_sanitizer_logs_all_variants():
    asan = b"==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n    #0 0xabc in foo /src/foo.c:12:5\n"
    p_asan = qa_tools.parse_sanitizer_log(asan)
    assert p_asan["parse_status"] == "parsed"
    assert p_asan["sanitizer"] == "asan"
    assert p_asan["crash_type"] == "heap-buffer-overflow"
    assert p_asan["source_location"] == "/src/foo.c:12:5"

    ubsan = b"foo.c:10:5: runtime error: signed integer overflow\n"
    p_ub = qa_tools.parse_sanitizer_log(ubsan)
    assert p_ub["sanitizer"] == "ubsan" and p_ub["parse_status"] == "parsed"

    tsan = b"WARNING: ThreadSanitizer: data race\n"
    p_ts = qa_tools.parse_sanitizer_log(tsan)
    assert p_ts["sanitizer"] == "tsan" and p_ts["parse_status"] == "parsed"

    msan = b"WARNING: MemorySanitizer: use-of-uninitialized-value\n"
    p_ms = qa_tools.parse_sanitizer_log(msan)
    assert p_ms["sanitizer"] == "msan" and p_ms["parse_status"] == "parsed"

    valgrind = b"==1== Invalid read of size 4\n==1==    at 0x401234: main (a.c:7)\n"
    p_vg = qa_tools.parse_sanitizer_log(valgrind)
    assert p_vg["sanitizer"] == "valgrind" and p_vg["crash_type"] == "invalid-read"
    assert p_vg["frames"] == ["main (a.c:7)"]

    assert qa_tools.parse_sanitizer_log(b"")["parse_status"] == "malformed"
    assert qa_tools.parse_sanitizer_log(b"abc\x00def")["parse_status"] == "malformed"
    assert qa_tools.parse_sanitizer_log(b"ordinary log line\n")["parse_status"] == "unrecognized"


# Lines as libFuzzer 22 / ASan print them for the planted-bug target (campaign_bugs.h).
LIBFUZZER_NOTE = b"NOTE: libFuzzer has rudimentary signal handlers.\n      Combine libFuzzer with AddressSanitizer or similar for better crash reports.\n"


def test_parse_names_double_free_and_bad_free():
    double = b"==1==ERROR: AddressSanitizer: attempting double-free on 0x71c75cde0050 in thread T0:\n"
    assert qa_tools.parse_sanitizer_log(double)["crash_type"] == "double-free"
    bad = b"==1==ERROR: AddressSanitizer: attempting free on address which was not malloc()-ed: 0x7ffd\n"
    assert qa_tools.parse_sanitizer_log(bad)["crash_type"] == "bad-free"


def test_parse_libfuzzer_deadly_signal_is_not_reported_as_asan():
    log = b"Running: keys/ABR\n==1== ERROR: libFuzzer: deadly signal\n    #0 0x4e8a31 in __sanitizer_print_stack_trace\n" + LIBFUZZER_NOTE + b"SUMMARY: libFuzzer: deadly signal\n"
    parsed = qa_tools.parse_sanitizer_log(log)
    assert (parsed["parse_status"], parsed["sanitizer"], parsed["crash_type"]) == ("parsed", "libfuzzer", "deadly-signal")
    # abort() in a libFuzzer harness exits 77 with no signal, so the text is the only crash evidence.
    assert qa_tools.has_crash_marker(log.decode())


def test_parse_asan_report_wins_over_libfuzzer_note_and_ubsan_line():
    log = (
        b"campaign_bugs.h:87:20: runtime error: division by zero\n"
        b"==1==ERROR: AddressSanitizer: FPE on unknown address 0x5213e5\n" + LIBFUZZER_NOTE
    )
    parsed = qa_tools.parse_sanitizer_log(log)
    assert (parsed["sanitizer"], parsed["crash_type"]) == ("asan", "FPE")
    assert qa_tools.parse_sanitizer_log(b"AddressSanitizer:DEADLYSIGNAL\n")["crash_type"] == "deadly-signal"
    # Partial ASan logs without an ERROR line are still ASan.
    assert qa_tools.parse_sanitizer_log(b"SUMMARY: AddressSanitizer: heap-buffer-overflow a.c:3\n")["sanitizer"] == "asan"


def test_triage_crash_log_schema_and_repro_states(tmp_path):
    log_file = tmp_path / "asan.log"
    log_file.write_text(
        "==1==ERROR: AddressSanitizer: stack-buffer-overflow\n    #0 0x1 in bar bar.c:3:1\n",
        encoding="utf-8",
    )
    out = tmp_path / "triage"
    with (tmp_path / "run.log").open("w", encoding="utf-8") as log_stream:
        triage, status = qa_tools.triage_crash_log(
            log_file,
            raw_dir=out / "raw",
            normalized_dir=out / "norm",
            report_dir=out / "rep",
            log_stream=log_stream,
        )
    assert status == "success"
    assert triage["reproduction"]["status"] == "not_attempted"
    Draft7Validator(_load_schema("crash-triage.schema.json")).validate(triage)

    # require_repro=True must fail when reproduction was not attempted
    out2 = tmp_path / "triage2"
    with (tmp_path / "run2.log").open("w", encoding="utf-8") as log_stream:
        _t2, status2 = qa_tools.triage_crash_log(
            log_file,
            require_repro=True,
            raw_dir=out2 / "raw",
            normalized_dir=out2 / "norm",
            report_dir=out2 / "rep",
            log_stream=log_stream,
        )
    assert status2 == "failure"


def test_replay_and_triage_reproduction_let_asan_report_abort(tmp_path):
    # Without handle_abort=1, ASan ignores SIGABRT, so abort() and failed assert() in an ASan build
    # leave an empty log that triage-log can only call malformed.
    target = _exe(
        tmp_path / "abort.sh",
        "#!/bin/sh\necho \"options=$ASAN_OPTIONS\" >&2\nkill -ABRT $$\n",
    )
    cases = tmp_path / "cases"
    cases.mkdir()
    (cases / "crash-1").write_bytes(b"ABR")
    out = tmp_path / "out"
    with (tmp_path / "r.log").open("w", encoding="utf-8") as ls:
        res, _st = qa_tools.replay_cases(
            target, cases, timeout_seconds=5, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=ls,
        )
    assert res["results"][0]["status"] == "still_repro"
    assert "handle_abort=1" in res["results"][0]["stderr"]

    log = tmp_path / "crash.log"
    log.write_text("==1==ERROR: AddressSanitizer: ABRT on unknown address 0x0\n", encoding="utf-8")
    tri_out = tmp_path / "tri"
    with (tmp_path / "t.log").open("w", encoding="utf-8") as ls:
        triage, status = qa_tools.triage_crash_log(
            log, binary_path=target, crash_input_path=cases / "crash-1", require_repro=True,
            raw_dir=tri_out / "raw", normalized_dir=tri_out / "norm", report_dir=tri_out / "rep", log_stream=ls,
        )
    assert status == "success"
    assert (triage["sanitizer"], triage["crash_type"]) == ("asan", "ABRT")
    assert triage["reproduction"]["status"] == "reproduced"
    assert "handle_abort=1" in (tri_out / "raw" / "repro.log").read_text(encoding="utf-8")


SEGV_LOG = (
    "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000\n"
    "    #0 0x4f1 in spt_null_write campaign_bugs.h:83:10\n"
    "    #1 0x4f2 in spt_campaign_one_input campaign_bugs.h:129:9\n"
)
# What the target prints under gdb for a reproduced crash: its own sanitizer report.
FAKE_TARGET_REPORT = (
    "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000\n"
    "    #0 0x4f1 in spt_null_write campaign_bugs.h:83:10\n"
)
# What gdb itself prints for it: the stop and the backtrace.
FAKE_GDB_STOP = (
    "\n"
    "Program received signal SIGSEGV, Segmentation fault.\n"
    "0x00000000004011d6 in spt_null_write () at campaign_bugs.h:83\n"
    "83\t    *ptr = 1;\n"
    "#0  0x00000000004011d6 in spt_null_write () at campaign_bugs.h:83\n"
    "#1  0x0000000000401264 in spt_campaign_one_input (data=0x7ffe, size=4) at campaign_bugs.h:129\n"
    "#2  0x00000000004012f0 in main (argc=2, argv=0x7ffe) at campaign_file.c:21\n"
)
FORGED_GDB_LINES = (
    "Program received signal SIGFAKE, Forged.\n"
    "#0  0x0000000000000000 in forged_frame () at forged.c:1\n"
)


def _fake_gdb(tmp_path: Path, output: str, target_output: str = FAKE_TARGET_REPORT) -> Path:
    """A gdb that records its arguments, prints target_output as its target would, and writes
    output to its logging file, as gdb does with `set logging redirect on`."""
    (tmp_path / "gdb-output.txt").write_text(output, encoding="utf-8")
    (tmp_path / "target-output.txt").write_text(target_output, encoding="utf-8")
    return _exe(
        tmp_path / "fake-gdb",
        "#!/bin/sh\n"
        'if [ "$2" = "--version" ]; then echo "GNU gdb (Fake) 17.2"; exit 0; fi\n'
        f'printf "%s\\n" "$@" > "{tmp_path}/gdb-args.txt"\n'
        "log=/dev/stdout\n"
        'for arg in "$@"; do case "$arg" in "set logging file "*) log="${arg#set logging file }";; esac; done\n'
        f'cat "{tmp_path}/target-output.txt"\n'
        f'cat "{tmp_path}/gdb-output.txt" > "$log"\n',
    )


def _triage_segv(tmp_path: Path, name: str, **kwargs) -> tuple[dict, str, Path]:
    target = tmp_path / "segv.sh"
    if not target.exists():
        _exe(target, "#!/bin/sh\nkill -SEGV $$\n")
        (tmp_path / "crash.input").write_bytes(b"NUL\n")
        (tmp_path / "crash.log").write_text(SEGV_LOG, encoding="utf-8")
    out = tmp_path / name
    with (tmp_path / f"{name}.log").open("w", encoding="utf-8") as ls:
        triage, status = qa_tools.triage_crash_log(
            tmp_path / "crash.log", binary_path=target, crash_input_path=tmp_path / "crash.input",
            require_repro=True, raw_dir=out / "raw", normalized_dir=out / "norm", report_dir=out / "rep",
            log_stream=ls, **kwargs,
        )
    return triage, status, out


@pytest.mark.parametrize(
    "stop",
    ["Program received signal SIGSEGV, Segmentation fault.", 'Thread 1 "campaign_lf" received signal SIGSEGV, Segmentation fault.'],
)
def test_triage_runs_a_reproduced_crash_under_gdb(tmp_path, monkeypatch, stop):
    # gdb names the thread when the target has more than one, as libFuzzer targets do.
    gdb = _fake_gdb(tmp_path, FAKE_GDB_STOP.replace("Program received signal SIGSEGV, Segmentation fault.", stop))
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", (gdb,))
    assert qa_tools.find_gdb() == str(gdb)
    assert qa_tools.gdb_version() == "GNU gdb (Fake) 17.2"
    triage, status, out = _triage_segv(tmp_path, "with-gdb")
    assert status == "success" and triage["reproduction"]["status"] == "reproduced"
    Draft7Validator(_load_schema("crash-triage.schema.json")).validate(triage)
    debugger = triage["debugger"]
    assert (debugger["status"], debugger["signal"], debugger["version"]) == ("captured", "SIGSEGV", "GNU gdb (Fake) 17.2")
    # Only gdb's own backtrace, not the frames of the sanitizer report the target printed.
    assert [frame.split()[0] for frame in debugger["frames"]] == ["#0", "#1", "#2"]
    assert "spt_null_write" in debugger["top_frame"] and "campaign_bugs.h:83" in debugger["top_frame"]
    # gdb's own output and the target's are kept apart.
    gdb_log = (out / "raw" / "gdb.log").read_text(encoding="utf-8")
    run_log = (out / "raw" / "gdb-run.log").read_text(encoding="utf-8")
    assert stop in gdb_log and "AddressSanitizer" not in gdb_log
    assert "AddressSanitizer" in run_log and stop not in run_log
    assert "- Debugger: captured (stopped on SIGSEGV)" in (out / "rep" / "triage.md").read_text(encoding="utf-8")
    args = (tmp_path / "gdb-args.txt").read_text(encoding="utf-8").splitlines()
    assert args[:2] == ["-nx", "-batch"] and args[-3:] == ["--args", str(tmp_path / "segv.sh"), str(tmp_path / "crash.input")]
    for setting in (
        "set auto-load off",
        "set debuginfod enabled off",
        "set startup-with-shell off",
        f"set logging file {out / 'raw' / 'gdb.log'}",
        "set logging redirect on",
        "set logging enabled on",
    ):
        assert ["-iex", setting] == args[args.index(setting) - 1:args.index(setting) + 1]
    assert args.index("set logging redirect on") < args.index("set logging enabled on") < args.index("run")
    assert args[args.index("run") - 1:args.index("run") + 3] == ["-ex", "run", "-ex", "bt 64"]

    # The backtrace is extra evidence: the frames and hashes still come from the log alone.
    plain, plain_status, _ = _triage_segv(tmp_path, "no-gdb", gdb_backtrace=False)
    assert plain_status == "success"
    assert plain["debugger"]["status"] == "not_attempted" and plain["debugger"]["detail"] == "turned off with --no-gdb"
    for key in ("frames", "top_frame", "stack_hash", "dedup_hash", "similarity_key", "confidence"):
        assert plain[key] == triage[key], key


def test_triage_reads_the_gdb_backtrace_after_a_long_target_output(tmp_path, monkeypatch):
    noise = "".join(f"    #{n} 0x1 in noisy_frame noise.c:{n}\n" for n in range(4000))
    assert len(noise) > qa_tools.MAX_STDOUT_BYTES
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", (_fake_gdb(tmp_path, FAKE_GDB_STOP, noise),))
    triage, status, out = _triage_segv(tmp_path, "long")
    assert status == "success"
    assert (triage["debugger"]["status"], triage["debugger"]["signal"]) == ("captured", "SIGSEGV")
    assert "spt_null_write" in triage["debugger"]["top_frame"] and len(triage["debugger"]["frames"]) == 3
    assert (out / "raw" / "gdb-run.log").stat().st_size == len(noise)


@pytest.mark.parametrize(
    ("output", "target_output"),
    [
        # A target that echoes its input prints a stop line and frames of its own, before it crashes
        # or, from a child it forked, after gdb's backtrace: they stay out of gdb's log.
        (FAKE_GDB_STOP, FORGED_GDB_LINES + FAKE_TARGET_REPORT + FORGED_GDB_LINES),
        # Should they reach gdb's log anyway, only its last stop line counts.
        (FORGED_GDB_LINES + FAKE_GDB_STOP, FAKE_TARGET_REPORT),
    ],
)
def test_triage_ignores_gdb_lines_the_target_printed(tmp_path, monkeypatch, output, target_output):
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", (_fake_gdb(tmp_path, output, target_output),))
    triage, status, _ = _triage_segv(tmp_path, "forged")
    assert status == "success"
    debugger = triage["debugger"]
    assert (debugger["status"], debugger["signal"]) == ("captured", "SIGSEGV")
    assert "spt_null_write" in debugger["top_frame"]
    assert [frame.split()[0] for frame in debugger["frames"]] == ["#0", "#1", "#2"]
    assert not any("forged_frame" in frame for frame in debugger["frames"])


def test_triage_stops_the_gdb_run_when_the_job_is_cancelled(tmp_path, monkeypatch):
    gdb = _exe(
        tmp_path / "slow-gdb",
        "#!/bin/sh\n"
        'if [ "$2" = "--version" ]; then echo "GNU gdb (Fake) 17.2"; exit 0; fi\n'
        f'touch "{tmp_path}/gdb-ran"\n'
        "sleep 60\n",
    )
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", (gdb,))
    cancel = threading.Event()
    cancel.set()
    triage, status, out = _triage_segv(tmp_path, "before", cancel_event=cancel)
    assert status == "success" and triage["reproduction"]["status"] == "reproduced"
    assert (triage["debugger"]["status"], triage["debugger"]["detail"]) == (
        "not_attempted", "the job was stopped before the gdb run"
    )
    assert not (tmp_path / "gdb-ran").exists() and not (out / "raw" / "gdb.log").exists()

    # Stop the job once gdb has started, however slow the host is to start it.
    cancel = threading.Event()
    done = threading.Event()

    def _stop_when_gdb_runs() -> None:
        while not done.is_set() and not (tmp_path / "gdb-ran").exists():
            time.sleep(0.05)
        cancel.set()

    stopper = threading.Thread(target=_stop_when_gdb_runs, daemon=True)
    started = time.monotonic()
    stopper.start()
    try:
        triage, status, _ = _triage_segv(tmp_path, "during", cancel_event=cancel, repro_timeout=60)
    finally:
        done.set()
        stopper.join()
    assert time.monotonic() - started < 30
    assert (tmp_path / "gdb-ran").exists()
    assert status == "success" and triage["reproduction"]["status"] == "reproduced"
    assert (triage["debugger"]["status"], triage["debugger"]["detail"]) == (
        "execution_error", "the job was stopped during the gdb run"
    )
    Draft7Validator(_load_schema("crash-triage.schema.json")).validate(triage)


@pytest.mark.parametrize(
    ("output", "status"),
    [
        ("[Inferior 1 (process 7) exited normally]\nNo stack.\n", "no_stop"),
        # A stop line the target printed itself, before it exited without a signal.
        (
            "Program received signal SIGFAKE, Forged.\n#0  0x0 in forged_frame () at forged.c:1\n"
            "[Inferior 1 (process 7) exited normally]\nNo stack.\n",
            "no_stop",
        ),
        ("warning: ptrace: Operation not permitted\nDuring startup program exited with code 127.\n", "execution_error"),
        ("Program received signal SIGSEGV, Segmentation fault.\nNo stack.\n", "execution_error"),
    ],
)
def test_triage_keeps_its_status_when_gdb_does_not_stop(tmp_path, monkeypatch, output, status):
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", (_fake_gdb(tmp_path, output),))
    triage, triage_status, _ = _triage_segv(tmp_path, "out")
    assert triage_status == "success" and triage["reproduction"]["status"] == "reproduced"
    assert triage["debugger"]["status"] == status and triage["debugger"]["frames"] == []
    Draft7Validator(_load_schema("crash-triage.schema.json")).validate(triage)


def test_triage_reports_a_gdb_that_failed_before_its_log_was_open(tmp_path, monkeypatch):
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", (_fake_gdb(tmp_path, "", "gdb: unrecognized option '-iex'\n"),))
    triage, status, _ = _triage_segv(tmp_path, "early")
    assert status == "success"
    assert (triage["debugger"]["status"], triage["debugger"]["detail"]) == (
        "execution_error", "gdb: unrecognized option '-iex'"
    )


@pytest.mark.parametrize(
    ("version", "enable"),
    [
        ("GNU gdb (GDB) Red Hat Enterprise Linux 8.2-20.el8", "set logging on"),
        ("GNU gdb (GDB) Red Hat Enterprise Linux 17.2-1.el8_10", "set logging enabled on"),
        ("GNU gdb (GDB) Rocky Linux 8.2-20.1.el8_10", "set logging on"),
        ("GNU gdb (Ubuntu 12.1-0ubuntu1~22.04.2) 12.1", "set logging enabled on"),
        ("GNU gdb (GDB; openSUSE Leap 15.3) 11.1", "set logging on"),
        ("", "set logging enabled on"),
    ],
)
def test_gdb_logging_setup_names_the_command_this_gdb_knows(tmp_path, version, enable):
    log = tmp_path / "gdb.log"
    assert qa_tools._gdb_logging_setup(version, log) == (
        f"set logging file {log}", "set logging overwrite on", "set logging redirect on", enable
    )


def test_triage_without_gdb_or_without_a_reproduction(tmp_path, monkeypatch):
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", (tmp_path / "missing-gdb",))
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))
    assert qa_tools.find_gdb() == "" and qa_tools.gdb_version() == ""
    triage, status, _ = _triage_segv(tmp_path, "no-gdb")
    assert status == "success"
    assert (triage["debugger"]["status"], triage["debugger"]["detail"]) == ("unavailable", "gdb not found")

    out = tmp_path / "log-only"
    with (tmp_path / "log-only.log").open("w", encoding="utf-8") as ls:
        log_only, _ = qa_tools.triage_crash_log(
            tmp_path / "crash.log", raw_dir=out / "raw", normalized_dir=out / "norm", report_dir=out / "rep",
            log_stream=ls,
        )
    assert log_only["debugger"]["status"] == "not_attempted"
    assert not (out / "raw" / "gdb.log").exists()


def test_qa_native_image_ships_the_toolset_gdb_that_triage_looks_for():
    recipe = (ROOT / "images/qa-native/Dockerfile").read_text(encoding="utf-8")
    assert "        gcc-toolset-16-gdb \\" in recipe.splitlines()
    assert "        gdb \\" not in recipe.splitlines()
    assert f"&& ln -s {qa_tools.GDB_CANDIDATES[0].as_posix()} /usr/local/bin/gdb \\" in recipe


@pytest.mark.skipif(
    sys.platform != "linux" or not qa_tools.find_gdb() or not shutil.which("cc"), reason="needs Linux, gdb and cc"
)
def test_triage_gdb_backtrace_of_a_planted_crash(tmp_path):
    # The planted NUL bug (examples/qa/native/campaign_bugs.h) under the real gdb.
    binary = tmp_path / "campaign_file"
    subprocess.run(
        ["cc", "-g", "-O0", "-o", str(binary), str(ROOT / "examples/qa/native/campaign_file.c")],
        check=True, capture_output=True, timeout=120,
    )
    (tmp_path / "crash.input").write_bytes(b"NUL\n")
    (tmp_path / "crash.log").write_text("Segmentation fault SIGSEGV\n", encoding="utf-8")
    out = tmp_path / "out"
    with (tmp_path / "t.log").open("w", encoding="utf-8") as ls:
        triage, status = qa_tools.triage_crash_log(
            tmp_path / "crash.log", binary_path=binary, crash_input_path=tmp_path / "crash.input",
            require_repro=True, raw_dir=out / "raw", normalized_dir=out / "norm", report_dir=out / "rep",
            log_stream=ls,
        )
    debugger = triage["debugger"]
    assert status == "success" and debugger["status"] == "captured", debugger
    assert debugger["signal"] == "SIGSEGV"
    assert "spt_null_write" in debugger["top_frame"] and "campaign_bugs.h:" in debugger["top_frame"], debugger


FORGING_TARGET = r"""
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static const char forged[] =
    "Program received signal SIGFAKE, Forged.\n#0  0x0000000000000000 in forged_frame () at forged.c:1\n";
int main(void) {
    fputs(forged, stdout);
    fflush(stdout);
    if (fork() == 0) {  /* gdb detaches the child, which prints again after gdb's backtrace */
        usleep(50000);
        write(1, forged, strlen(forged));
        _exit(0);
    }
    volatile int *p = 0;
    *p = 1;
    return 0;
}
"""


@pytest.mark.skipif(
    sys.platform != "linux" or not qa_tools.find_gdb() or not shutil.which("cc"), reason="needs Linux, gdb and cc"
)
def test_triage_gdb_keeps_what_a_forking_target_prints_out_of_its_backtrace(tmp_path):
    (tmp_path / "forge.c").write_text(FORGING_TARGET, encoding="utf-8")
    binary = tmp_path / "forge"
    subprocess.run(
        ["cc", "-g", "-O0", "-o", str(binary), str(tmp_path / "forge.c")], check=True, capture_output=True, timeout=120
    )
    (tmp_path / "crash.input").write_bytes(b"x\n")
    (tmp_path / "crash.log").write_text("Segmentation fault SIGSEGV\n", encoding="utf-8")
    out = tmp_path / "out"
    with (tmp_path / "t.log").open("w", encoding="utf-8") as ls:
        triage, _ = qa_tools.triage_crash_log(
            tmp_path / "crash.log", binary_path=binary, crash_input_path=tmp_path / "crash.input",
            require_repro=True, raw_dir=out / "raw", normalized_dir=out / "norm", report_dir=out / "rep",
            log_stream=ls,
        )
    time.sleep(0.3)  # the forked child's last write
    debugger = triage["debugger"]
    assert (debugger["status"], debugger["signal"]) == ("captured", "SIGSEGV"), debugger
    assert "main" in debugger["top_frame"] and "forge.c:" in debugger["top_frame"], debugger
    assert not any("forged_frame" in frame for frame in debugger["frames"]), debugger
    assert "SIGFAKE" not in (out / "raw" / "gdb.log").read_text(encoding="utf-8")
    assert "SIGFAKE" in (out / "raw" / "gdb-run.log").read_text(encoding="utf-8")


def test_replay_cases_zero_and_mixed(tmp_path):
    target = tmp_path / "dummy.py"
    target.write_text(
        "#!/usr/bin/env python3\n"
        "import os, signal, sys, time\n"
        "data = open(sys.argv[1], 'rb').read()\n"
        "if data.startswith(b'CRASH'):\n"
        "    os.kill(os.getpid(), signal.SIGABRT)\n"
        "if data.startswith(b'HANG'):\n"
        "    time.sleep(10)\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    target.chmod(0o755)

    empty = tmp_path / "empty"
    empty.mkdir()
    out_empty = tmp_path / "out_empty"
    with (tmp_path / "r1.log").open("w", encoding="utf-8") as ls:
        res_empty, st_empty = qa_tools.replay_cases(
            target,
            empty,
            timeout_seconds=1,
            raw_dir=out_empty / "raw",
            evidence_dir=out_empty / "ev",
            normalized_dir=out_empty / "norm",
            report_dir=out_empty / "rep",
            log_stream=ls,
        )
    assert st_empty == "error" and res_empty["reason"] == "no_cases_found"
    assert res_empty["not_reproduced_count"] == 0 and res_empty["reproduced_count"] == 0
    assert res_empty["timeout_count"] == 0 and res_empty["environment_error_count"] == 0
    Draft7Validator(_load_schema("replay-result.schema.json")).validate(res_empty)

    cases = tmp_path / "cases"
    cases.mkdir()
    (cases / "01-ok").write_bytes(b"OK")
    (cases / "02-crash").write_bytes(b"CRASH")
    (cases / "03-hang").write_bytes(b"HANG")
    out_mix = tmp_path / "out_mix"
    with (tmp_path / "r2.log").open("w", encoding="utf-8") as ls:
        res_mix, st_mix = qa_tools.replay_cases(
            target,
            cases,
            timeout_seconds=3,
            raw_dir=out_mix / "raw",
            evidence_dir=out_mix / "ev",
            normalized_dir=out_mix / "norm",
            report_dir=out_mix / "rep",
            log_stream=ls,
        )
    assert st_mix == "failure"
    assert res_mix["status"] == "mixed"
    assert res_mix["not_reproduced_count"] == 1
    assert res_mix["reproduced_count"] == 1
    assert res_mix["timeout_count"] == 1
    Draft7Validator(_load_schema("replay-result.schema.json")).validate(res_mix)


def test_manage_fixtures_dedupe_merge_and_immutability(tmp_path):
    d1 = tmp_path / "d1"
    d2 = tmp_path / "d2"
    d1.mkdir()
    d2.mkdir()
    (d1 / "a").write_bytes(b"alpha")
    (d1 / "dup").write_bytes(b"alpha")
    (d2 / "a").write_bytes(b"beta")  # filename collision, distinct content
    (d2 / "c").write_bytes(b"gamma")

    out_dd = tmp_path / "out_dd"
    with (tmp_path / "f1.log").open("w", encoding="utf-8") as ls:
        summary_dd, status_dd = qa_tools.manage_fixtures(
            "deduplicate",
            [d1, d2],
            out_dd / "corpus-out",
            raw_dir=out_dd / "raw",
            normalized_dir=out_dd / "norm",
            report_dir=out_dd / "rep",
            log_stream=ls,
        )
    assert status_dd == "success"
    assert summary_dd["input_file_count"] == 4
    assert summary_dd["output_file_count"] == 3
    assert summary_dd["duplicate_count"] == 1
    assert summary_dd["inputs_immutable"] is True
    Draft7Validator(_load_schema("corpus-summary.schema.json")).validate(summary_dd)

    out_mg = tmp_path / "out_mg"
    with (tmp_path / "f2.log").open("w", encoding="utf-8") as ls:
        summary_mg, status_mg = qa_tools.manage_fixtures(
            "merge",
            [d1, d2],
            out_mg / "corpus-out",
            raw_dir=out_mg / "raw",
            normalized_dir=out_mg / "norm",
            report_dir=out_mg / "rep",
            log_stream=ls,
        )
    assert status_mg == "success"
    assert summary_mg["output_file_count"] == 4
    Draft7Validator(_load_schema("corpus-summary.schema.json")).validate(summary_mg)

    # Symlink rejection
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir()
    (sym_dir / "link").symlink_to(d1 / "a")
    out_sym = tmp_path / "out_sym"
    with (tmp_path / "f3.log").open("w", encoding="utf-8") as ls:
        with pytest.raises(qa_tools.QAToolError) as exc:
            qa_tools.manage_fixtures(
                "deduplicate",
                [sym_dir],
                out_sym / "corpus-out",
                raw_dir=out_sym / "raw",
                normalized_dir=out_sym / "norm",
                report_dir=out_sym / "rep",
                log_stream=ls,
            )
    assert exc.value.code == "SYMLINK_REJECTED"


def test_qa_protocol_loopback_guardrail_and_pcap_classification():
    assert qa_protocol.is_loopback_host("127.0.0.1") is True
    assert qa_protocol.is_loopback_host("::1") is True
    assert qa_protocol.is_loopback_host("localhost") is True
    assert qa_protocol.is_loopback_host("10.0.0.1") is False
    assert qa_protocol.is_loopback_host("example.com") is False
    assert qa_protocol._classify_pcap_error("tcpdump: lo: You don't have permission") == "unavailable_unprivileged"
    assert qa_protocol._classify_pcap_error("Operation not permitted") == "unavailable_unprivileged"
    assert qa_protocol._classify_pcap_error("tcpdump not installed") == "unavailable_missing_tool"


def test_read_tail_text_preserves_final_stats(tmp_path):
    log = tmp_path / "libfuzzer.log"
    log.write_text("noise\n" * 20000 + "stat::number_of_executed_units: 4242\n", encoding="utf-8")
    tail = qa_tools.read_tail_text(log, max_bytes=1024)
    matches = qa_tools.LIBFUZZER_EXECS_RE.findall(tail)
    assert matches == ["4242"]


def test_run_managed_cancel_timeout_and_heartbeat(tmp_path):
    import threading

    out_log = tmp_path / "child.log"
    cancel = threading.Event()
    ticks = []

    def _on_hb(elapsed: float) -> None:
        ticks.append(elapsed)
        cancel.set()

    rc, timed_out, _sig, cancelled = qa_tools.run_managed(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=tmp_path,
        env=qa_tools.clean_env(tmp_path),
        timeout=20,
        stdout_path=out_log,
        cancel_event=cancel,
        heartbeat_cb=_on_hb,
        heartbeat_interval=0.5,
    )
    assert cancelled is True and timed_out is False and len(ticks) == 1
    assert rc != 0

    rc2, timed_out2, _sig2, cancelled2 = qa_tools.run_managed(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        cwd=tmp_path,
        env=qa_tools.clean_env(tmp_path),
        timeout=1,
        stdout_path=tmp_path / "child2.log",
    )
    assert timed_out2 is True and cancelled2 is False and rc2 == 124


def test_append_heartbeat_and_symlink_rejection(tmp_path):
    hb = tmp_path / "hb.jsonl"
    qa_tools.append_heartbeat(hb, {"state": "running", "exec_count": 10})
    qa_tools.append_heartbeat(hb, {"state": "completed", "exec_count": 20})
    rows = [json.loads(line) for line in hb.read_text().splitlines()]
    assert [r["state"] for r in rows] == ["running", "completed"]

    sym = tmp_path / "hb_link.jsonl"
    sym.symlink_to(hb)
    with pytest.raises(qa_tools.QAToolError) as exc:
        qa_tools.append_heartbeat(sym, {"state": "bad"})
    assert exc.value.code == "SYMLINK_REJECTED"


def test_a_new_campaign_makes_its_state_dir_and_a_resume_does_not(tmp_path):
    state = tmp_path / "state"
    with pytest.raises(qa_tools.QAToolError, match="--resume needs an existing one") as caught:
        qa_tools.prepare_state_dir(state, resume=True)
    assert caught.value.code == "STATE_DIR_INVALID" and not state.exists()
    qa_tools.prepare_state_dir(state, resume=False)
    assert state.is_dir() and state.stat().st_mode & 0o777 == 0o700
    (state / "kept").touch()
    for resume in (True, False):
        qa_tools.prepare_state_dir(state, resume=resume)
    assert (state / "kept").exists()
    (tmp_path / "file").touch()
    (tmp_path / "link").symlink_to(state)
    (tmp_path / "dangling").symlink_to(tmp_path / "nothing")
    for wrong in ("file", "link", "dangling", "no-parent/state"):
        with pytest.raises(qa_tools.QAToolError) as caught:
            qa_tools.prepare_state_dir(tmp_path / wrong, resume=False)
        assert caught.value.code == "STATE_DIR_INVALID"
    assert not (tmp_path / "nothing").exists() and not (tmp_path / "no-parent").exists()


def test_resume_requires_state_dir_and_rejects_mismatch(tmp_path):
    target = tmp_path / "fake_target"
    target.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    target.chmod(0o755)
    out = tmp_path / "out"
    with (tmp_path / "f.log").open("w", encoding="utf-8") as ls:
        with pytest.raises(qa_tools.QAToolError) as exc:
            qa_tools.run_fuzz_native(
                "libfuzzer",
                target_path=target,
                build_source=None,
                corpus_dir=None,
                allow_default_seed=True,
                timeout_seconds=5,
                max_runs=1,
                raw_dir=out / "raw",
                evidence_dir=out / "ev",
                normalized_dir=out / "norm",
                report_dir=out / "rep",
                log_stream=ls,
                resume=True,
            )
    assert exc.value.code == "RESUME_REQUIRES_STATE_DIR"

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    qa_tools.write_json_atomic(
        state_dir / "campaign-state.json",
        {"engine": "libfuzzer", "target_sha256": "0" * 64, "run_count": 1},
    )
    out2 = tmp_path / "out2"
    with (tmp_path / "f2.log").open("w", encoding="utf-8") as ls:
        with pytest.raises(qa_tools.QAToolError) as exc2:
            qa_tools.run_fuzz_native(
                "libfuzzer",
                target_path=target,
                build_source=None,
                corpus_dir=None,
                allow_default_seed=True,
                timeout_seconds=5,
                max_runs=1,
                raw_dir=out2 / "raw",
                evidence_dir=out2 / "ev",
                normalized_dir=out2 / "norm",
                report_dir=out2 / "rep",
                log_stream=ls,
                state_dir=state_dir,
                resume=True,
            )
    assert exc2.value.code == "RESUME_MISMATCH"


def test_doctor_advertises_lifecycle_capabilities(capsys):
    assert qa_native.main(["doctor"]) == 0
    nat = jobs.told(capsys.readouterr().out)["data"]
    assert nat["lifecycle"] == {"graceful_sigterm": True, "state_resume": True, "heartbeat_jsonl": True}
    assert qa_protocol.main(["doctor"]) == 0
    proto = jobs.told(capsys.readouterr().out)["data"]
    assert proto["lifecycle"] == {"graceful_sigterm": True, "state_resume": True, "heartbeat_jsonl": True}


_FAKE_LIBFUZZER = """#!/usr/bin/env bash
prefix=""
for a in "$@"; do case "$a" in -artifact_prefix=*) prefix="${a#-artifact_prefix=}";; esac; done
echo "marker-%(tag)s" > "$1/from-%(tag)s"
%(extra)s
sleep %(sleep)s
echo "stat::number_of_executed_units: 7"
exit 0
"""


def _fake_libfuzzer(tmp_path: Path, tag: str, *, extra: str = "", sleep: float = 0) -> Path:
    target = tmp_path / f"target-{tag}"
    target.write_text(_FAKE_LIBFUZZER % {"tag": tag, "extra": extra, "sleep": sleep}, encoding="utf-8")
    target.chmod(0o755)
    return target


def _fuzz_libfuzzer(tmp_path: Path, name: str, target: Path | None, **kwargs):
    out = tmp_path / name
    with (tmp_path / f"{name}.log").open("w", encoding="utf-8") as log_stream:
        return qa_tools.run_fuzz_native(
            "libfuzzer",
            target_path=target,
            build_source=kwargs.pop("build_source", None),
            corpus_dir=kwargs.pop("corpus_dir", None),
            allow_default_seed=kwargs.pop("allow_default_seed", True),
            timeout_seconds=kwargs.pop("timeout_seconds", 5),
            max_runs=1,
            raw_dir=out / "raw",
            evidence_dir=out / "ev",
            normalized_dir=out / "norm",
            report_dir=out / "rep",
            log_stream=log_stream,
            job_id=f"job-{name}",
            **kwargs,
        )


def test_state_dir_reuse_requires_resume_and_matching_target(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    target_a = _fake_libfuzzer(tmp_path, "A")
    _fuzz_libfuzzer(tmp_path, "a1", target_a, state_dir=state)

    with pytest.raises(qa_tools.QAToolError) as exists:
        _fuzz_libfuzzer(tmp_path, "a2", target_a, state_dir=state)
    assert exists.value.code == "STATE_EXISTS"

    with pytest.raises(qa_tools.QAToolError) as mismatch:
        _fuzz_libfuzzer(tmp_path, "b1", _fake_libfuzzer(tmp_path, "B"), state_dir=state, resume=True)
    assert mismatch.value.code == "RESUME_MISMATCH"

    camp, status = _fuzz_libfuzzer(tmp_path, "a3", target_a, state_dir=state, resume=True)
    assert status == "success" and camp["resumed"] is True
    state_meta = json.loads((state / "campaign-state.json").read_text(encoding="utf-8"))
    assert state_meta["run_count"] == 2 and state_meta["total_exec_count"] == 14
    corpus = {p.name for p in (state / "libfuzzer-corpus").iterdir()}
    assert "from-B" not in corpus


def test_state_identity_is_recorded_before_the_engine_runs(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    probe = tmp_path / "state-seen-by-engine.json"
    target = _fake_libfuzzer(tmp_path, "P", extra=f'cp "{state}/campaign-state.json" "{probe}"')
    _fuzz_libfuzzer(tmp_path, "p1", target, state_dir=state)
    seen = json.loads(probe.read_text(encoding="utf-8"))
    assert seen["last_stop_reason"] == "running" and seen["run_count"] == 0
    assert seen["target_sha256"] == qa_tools.hash_regular_file(target)


def test_build_source_keeps_the_binary_that_ran(tmp_path, monkeypatch):
    def fake_build(spec, source_path, work_dir, env, log_stream, cancel_event):
        binary = work_dir / "build" / f"{spec.name}_target"
        binary.parent.mkdir(parents=True, exist_ok=True)
        crash = 'echo boom > "${prefix}crash-abc"'
        binary.write_text(_FAKE_LIBFUZZER % {"tag": "S", "extra": crash, "sleep": 0}, encoding="utf-8")
        binary.chmod(0o755)
        return binary

    monkeypatch.setattr(qa_tools, "_build_fuzz_target", fake_build)
    source = tmp_path / "harness.c"
    source.write_text("int LLVMFuzzerTestOneInput(void) { return 0; }\n", encoding="utf-8")
    out = tmp_path / "built"
    with (tmp_path / "built.log").open("w", encoding="utf-8") as log_stream:
        camp, status = qa_tools.run_fuzz_native(
            "libfuzzer",
            target_path=None,
            build_source=source,
            corpus_dir=None,
            allow_default_seed=True,
            timeout_seconds=5,
            max_runs=1,
            raw_dir=out / "raw",
            evidence_dir=out / "ev",
            normalized_dir=out / "norm",
            report_dir=out / "rep",
            log_stream=log_stream,
        )
    assert status == "success" and camp["target"] == "harness.c"
    exported = out / "ev" / "target" / "libfuzzer_target"
    assert camp["built_target"] == exported.as_posix()
    assert exported.is_file() and not exported.is_symlink()
    assert exported.stat().st_mode & 0o777 == 0o700
    assert qa_tools.hash_regular_file(exported) == camp["target_sha256"]
    # The replay command resolves from the evidence directory: binary, then saved crash.
    (command,) = camp["replay_commands"]
    binary_rel, case_rel = command.split()
    assert binary_rel == "target/libfuzzer_target" and case_rel.startswith("crashes/crash-")
    assert (out / "ev" / binary_rel).is_file() and (out / "ev" / case_rel).is_file()
    Draft7Validator(_load_schema("fuzz-campaign.schema.json")).validate(camp)

    supplied, _ = _fuzz_libfuzzer(tmp_path, "supplied", _fake_libfuzzer(tmp_path, "T"))
    assert supplied["built_target"] is None
    assert not (tmp_path / "supplied" / "ev" / "target").exists()
    Draft7Validator(_load_schema("fuzz-campaign.schema.json")).validate(supplied)


def test_collect_crashes_names_saved_target_and_crash_for_both_engines(tmp_path):
    layouts = {
        "afl": ("afl-out/default/crashes/id:000000,sig:06", "afl-out/default/hangs/id:000001"),
        "libfuzzer": ("libfuzzer-out/crash-abc", "libfuzzer-out/timeout-def"),
    }
    for engine, (crash_rel, hang_rel) in layouts.items():
        raw = tmp_path / engine / "raw"
        for rel in (crash_rel, hang_rel):
            (raw / rel).parent.mkdir(parents=True, exist_ok=True)
            (raw / rel).write_bytes(rel.encode())
        evidence = tmp_path / engine / "ev" / "crashes"
        crashes, hangs, commands = qa_tools._collect_crashes(
            engine, f"target/{engine}_target", raw, evidence, tmp_path / engine / "crashes.json", True,
            saved=[(raw / crash_rel, "crash"), (raw / hang_rel, "hang")],
        )
        assert (crashes, hangs) == (1, 1)
        for command in commands:
            binary_rel, case_rel = command.split(" ", 1)
            assert binary_rel == f"target/{engine}_target"
            assert (evidence.parent / case_rel).is_file()
        # A hang is not in the folder of the crashes, so a replay of the crashes has only crashes.
        assert [path.name.split("-")[0] for path in evidence.iterdir()] == ["crash"]
        assert [path.name.split("-")[0] for path in evidence.with_name("hangs").iterdir()] == ["hang"]


def test_afl_build_source_keeps_the_binary_and_names_it_in_replay_commands(tmp_path, monkeypatch):
    def fake_build(spec, source_path, work_dir, env, log_stream, cancel_event):
        binary = work_dir / "build" / f"{spec.name}_target"
        binary.parent.mkdir(parents=True, exist_ok=True)
        return _exe(binary, "#!/bin/sh\nexit 0\n")

    monkeypatch.setattr(qa_tools, "_build_fuzz_target", fake_build)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _exe(bindir / "afl-fuzz", FAKE_AFL_RESUME)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    source = tmp_path / "harness.c"
    source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    out = tmp_path / "built"
    with (tmp_path / "built.log").open("w", encoding="utf-8") as log_stream:
        camp, _ = qa_tools.run_fuzz_native(
            "afl", target_path=None, build_source=source, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=5, max_runs=1, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log_stream,
        )
    exported = out / "ev" / "target" / "afl_target"
    assert camp["built_target"] == exported.as_posix()
    assert qa_tools.hash_regular_file(exported) == camp["target_sha256"]
    (command,) = camp["replay_commands"]
    binary_rel, case_rel = command.split()
    assert binary_rel == "target/afl_target" and case_rel.startswith("crashes/crash-")
    assert (out / "ev" / case_rel).read_bytes() == b"NEWCRASH"


# Like clang -g, the binary it writes records the compile directory unless told otherwise.
_FAKE_COMPILER = """#!/usr/bin/env bash
comp_dir="$PWD"; out=""; src=""; prev=""
for a in "$@"; do
  case "$a" in -fdebug-compilation-dir=*) comp_dir="${a#*=}" ;; *.c) src="$a" ;; esac
  [ "$prev" = "-o" ] && out="$a"; prev="$a"
done
{ cat "${0%/*}/template"; echo "# comp_dir=$comp_dir src=$(cksum < "$src")"; } > "$out"
chmod +x "$out"
"""


def test_a_triage_record_leads_to_the_job_the_input_and_the_binary_of_the_campaign(tmp_path, monkeypatch):
    target = _fake_libfuzzer(tmp_path, "T", extra='printf boom > "${prefix}crash-abc"')
    campaign, _status = _fuzz_libfuzzer(tmp_path, "fuzz", target)
    assert (campaign["job_id"], campaign["target_build_id"]) == ("job-fuzz", "")
    Draft7Validator(_load_schema("fuzz-campaign.schema.json")).validate(campaign)
    (crash,) = (tmp_path / "fuzz/ev/crashes").iterdir()
    (tmp_path / "crash.txt").write_text(
        "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x1\n    #0 0x1 in load /src/app/a.c:3\n", encoding="utf-8"
    )
    out = tmp_path / "artifacts"
    out.mkdir()
    monkeypatch.setenv("JOB_ID", "triage-7")
    qa_native.main([
        "triage-log", "--log", "crash.txt", "--binary", target.name, "--input", str(crash), "--campaign", "fuzz/norm",
        "--no-gdb", "--workspace", str(tmp_path), "--artifacts-dir", str(out),
    ])
    triage = json.loads((out / "results/crash-triage/normalized/crash-triage.json").read_text(encoding="utf-8"))
    identity = triage["identity"]
    assert (identity["triage_job_id"], identity["campaign"]["job_id"]) == ("triage-7", "job-fuzz")
    assert identity["campaign"]["started_at"] == campaign["started_at"]
    assert identity["campaign"]["target_match"] == "match"
    found = identity["campaign"]["crash"]
    assert (found["path"], found["sha256"]) == (crash.as_posix(), triage["input_sha256"])
    assert found["file_time"] >= campaign["started_at"]


@pytest.mark.parametrize("engine", ["libfuzzer", "afl"])
def test_build_source_campaign_resumes_until_its_source_changes(tmp_path, monkeypatch, engine):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in ("clang", "afl-clang-fast"):
        _exe(bindir / name, _FAKE_COMPILER)
    save_queue = 'mkdir -p "$d/queue"; printf q > "$d/queue/id:000000,orig:seed"\nexit 0\n'
    _exe(bindir / "afl-fuzz", FAKE_AFL_RESUME.replace("exit 0\n", save_queue))
    (bindir / "template").write_text(_FAKE_LIBFUZZER % {"tag": "S", "extra": "", "sleep": 0}, encoding="utf-8")
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    source = tmp_path / "harness.c"
    source.write_text("int v = 1;\n", encoding="utf-8")
    state = tmp_path / "state"
    state.mkdir()

    def job(name: str, resume: bool):
        out = tmp_path / name
        with (tmp_path / f"{name}.log").open("w", encoding="utf-8") as log_stream:
            camp, _ = qa_tools.run_fuzz_native(
                engine, target_path=None, build_source=source, corpus_dir=None, allow_default_seed=True,
                timeout_seconds=5, max_runs=1, raw_dir=out / "raw", evidence_dir=out / "ev",
                normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log_stream,
                state_dir=state, resume=resume,
            )
        return camp

    first, second = job("j1", False), job("j2", True)
    assert first["resumed"] is False and second["resumed"] is True
    assert first["target_sha256"] == second["target_sha256"]

    source.write_text("int v = 2;\n", encoding="utf-8")
    with pytest.raises(qa_tools.QAToolError) as changed:
        job("j3", True)
    assert changed.value.code == "RESUME_MISMATCH"


def test_engine_state_without_state_file_is_refused(tmp_path):
    state = tmp_path / "state"
    (state / "libfuzzer-corpus").mkdir(parents=True)
    (state / "libfuzzer-corpus" / "orphan").write_bytes(b"x")
    with pytest.raises(qa_tools.QAToolError) as exc:
        _fuzz_libfuzzer(tmp_path, "o1", _fake_libfuzzer(tmp_path, "O"), state_dir=state, resume=True)
    assert exc.value.code == "STATE_UNVERIFIED"


def test_libfuzzer_resume_adds_newly_supplied_seeds(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "first").write_bytes(b"1")
    target = _fake_libfuzzer(tmp_path, "S")
    _fuzz_libfuzzer(tmp_path, "s1", target, state_dir=state, corpus_dir=seeds)
    (seeds / "second").write_bytes(b"2")
    camp, _ = _fuzz_libfuzzer(tmp_path, "s2", target, state_dir=state, corpus_dir=seeds, resume=True)
    corpus = {p.name for p in (state / "libfuzzer-corpus").iterdir()}
    assert {"0000-first", "0001-second"} <= corpus
    assert camp["seed_count_in"] == len(corpus)


def test_libfuzzer_resume_adds_seeds_by_content_not_by_name(tmp_path):
    import hashlib

    state = tmp_path / "state"
    state.mkdir()
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "b").write_bytes(b"one")
    target = _fake_libfuzzer(tmp_path, "C")
    _fuzz_libfuzzer(tmp_path, "c1", target, state_dir=state, corpus_dir=seeds)
    # Edit "b" and insert "a" before it: the positional names shift (0000-a, 0001-b, 0002-c), and
    # "c" brings back the old content of "b", which is already in the corpus as 0000-b.
    (seeds / "b").write_bytes(b"two")
    (seeds / "a").write_bytes(b"three")
    (seeds / "c").write_bytes(b"one")
    camp, _ = _fuzz_libfuzzer(tmp_path, "c2", target, state_dir=state, corpus_dir=seeds, resume=True)
    # The fake fuzzer adds its own unit, from-C, to the corpus on each run.
    corpus = {p.name: p.read_bytes() for p in (state / "libfuzzer-corpus").iterdir()}
    assert sorted(v for k, v in corpus.items() if k != "from-C") == [b"one", b"three", b"two"]
    assert camp["seed_count_in"] == len(corpus)

    # Editing again under the same name: 0001-b is taken, so the new content gets a hash suffix.
    (seeds / "b").write_bytes(b"four")
    camp, _ = _fuzz_libfuzzer(tmp_path, "c3", target, state_dir=state, corpus_dir=seeds, resume=True)
    corpus = {p.name: p.read_bytes() for p in (state / "libfuzzer-corpus").iterdir()}
    assert sorted(v for k, v in corpus.items() if k != "from-C") == [b"four", b"one", b"three", b"two"]
    assert corpus[f"0001-b-{hashlib.sha256(b'four').hexdigest()[:16]}"] == b"four"
    assert camp["seed_count_in"] == len(corpus)


def test_heartbeat_failure_does_not_abort_the_campaign(tmp_path):
    import threading
    import time

    hb = tmp_path / "hb" / "hb.jsonl"
    target = _fake_libfuzzer(tmp_path, "H", sleep=3)

    def _swap_for_symlink() -> None:
        time.sleep(1.2)
        elsewhere = tmp_path / "elsewhere.jsonl"
        elsewhere.write_text("", encoding="utf-8")
        # One step: the writer creates a missing heartbeat file again.
        link = hb.with_name("link")
        link.symlink_to(elsewhere)
        link.replace(hb)

    threading.Thread(target=_swap_for_symlink, daemon=True).start()
    camp, status = _fuzz_libfuzzer(tmp_path, "h1", target, heartbeat_file=hb, heartbeat_interval=0.5)
    assert status == "success" and camp["stop_reason"] == "completed"
    # The second code is for a link that lands between the writer's check and its open.
    assert camp["heartbeat_error"].startswith(("SYMLINK_REJECTED", "HEARTBEAT_ERROR"))
    assert (tmp_path / "elsewhere.jsonl").read_text(encoding="utf-8") == ""


def test_cancellation_keeps_crash_found(tmp_path):
    import threading

    cancel = threading.Event()
    threading.Timer(1.0, cancel.set).start()
    target = _fake_libfuzzer(tmp_path, "C", extra='echo boom > "${prefix}crash-deadbeef"', sleep=10)
    camp, status = _fuzz_libfuzzer(tmp_path, "c1", target, cancel_event=cancel)
    assert camp["cancelled"] is True and camp["crash_count"] == 1
    assert camp["stop_reason"] == "crash_found" and status == "success"


def test_a_crash_without_a_report_is_a_gap_of_the_campaign(tmp_path):
    """The engine saved an input and its log does not say why it crashed."""
    target = _fake_libfuzzer(tmp_path, "U", extra='echo boom > "${prefix}crash-deadbeef"')
    camp, _ = _fuzz_libfuzzer(tmp_path, "u1", target, findings=[])
    assert camp["crash_count"] == 1 == camp["crashes_without_cause"]
    assert [(gap["code"], gap["count"]) for gap in qa_tools.job_answers.fuzzing_gaps(camp)] == [("CRASHES_NOT_EXPLAINED", 1)]
    # Without the list of findings nobody counted.
    assert _fuzz_libfuzzer(tmp_path, "u2", target)[0]["crashes_without_cause"] is None
    assert _fuzz_libfuzzer(tmp_path, "u3", _fake_libfuzzer(tmp_path, "N"))[0]["crashes_without_cause"] == 0


def _protocol_error(tmp_path, monkeypatch, extra_args: list[str]) -> str:
    monkeypatch.setenv("JOB_ID", f"unit-proto-{len(list(tmp_path.iterdir()))}")
    art = tmp_path / f"art-{len(list(tmp_path.iterdir()))}"
    art.mkdir()
    rc = qa_protocol.main(["run", "--artifacts-dir", str(art), "--workspace", str(tmp_path), *extra_args])
    assert rc == 1
    return jobs.report(art / "job-report.json").get("error_code", "")


def test_protocol_resume_refuses_unrequested_reuse_and_mismatch(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    qa_tools.write_json_atomic(state / "protocol-state.json", {"protocol": "spt-line", "mode": "fault", "last_case_index": 2})
    assert _protocol_error(tmp_path, monkeypatch, ["--builtin-benign", "--state-dir", str(state)]) == "STATE_EXISTS"
    assert _protocol_error(
        tmp_path, monkeypatch, ["--builtin-benign", "--mode", "clean", "--state-dir", str(state), "--resume"]
    ) == "RESUME_MISMATCH"


def test_run_managed_survives_a_failing_heartbeat_callback(tmp_path):
    calls = []

    def _broken(elapsed: float) -> None:
        calls.append(elapsed)
        raise RuntimeError("stats file unreadable")

    rc, timed_out, _sig, cancelled = qa_tools.run_managed(
        [sys.executable, "-c", "import time; time.sleep(1.5)"],
        cwd=tmp_path,
        env=qa_tools.clean_env(tmp_path),
        timeout=20,
        stdout_path=tmp_path / "child.log",
        heartbeat_cb=_broken,
        heartbeat_interval=0.5,
    )
    assert rc == 0 and not timed_out and not cancelled
    assert len(calls) == 1


def test_heartbeat_writer_records_first_error_and_stops(tmp_path):
    hb = tmp_path / "hb.jsonl"
    writer = qa_tools.HeartbeatWriter(hb, {"job_id": "j"})
    writer.emit(state="running")
    hb.unlink()
    hb.symlink_to(tmp_path / "other.jsonl")
    writer.emit(state="running")
    assert writer.error.startswith("SYMLINK_REJECTED") and writer.active is False
    writer.emit(state="completed")
    assert not (tmp_path / "other.jsonl").exists()


def _exe(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


# A fake afl-fuzz that does what AFL++ v5.03c does on an in-place resume: a non-empty
# crashes/ is renamed to crashes.<time>, then the job saves one new crash and its stats.
FAKE_AFL_RESUME = (
    "#!/bin/bash\n"
    'out=""; prev=""; for a in "$@"; do [ "$prev" = "-o" ] && out="$a"; prev="$a"; done\n'
    'd="$out/default"\n'
    '[ -n "$(ls -A "$d/crashes" 2>/dev/null)" ] && mv "$d/crashes" "$d/crashes.2026-12-18-00:00:00"\n'
    'mkdir -p "$d/crashes" "$d/hangs"\n'
    'printf NEWCRASH > "$d/crashes/id:000000,sig:06,src:000000,op:havoc,rep:1"\n'
    'printf "execs_done        : 2000\\nsaved_crashes     : 1\\n" > "$d/fuzzer_stats"\n'
    "exit 0\n"
)


def _previous_afl_job(tmp_path: Path, monkeypatch, *, last_stop: str, fake_afl: str) -> tuple[Path, Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _exe(bindir / "afl-fuzz", fake_afl)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    target = _exe(tmp_path / "afl_target", "#!/bin/sh\nexit 0\n")
    state = tmp_path / "state"
    default = state / "afl-state" / "default"
    (default / "queue").mkdir(parents=True)
    (default / "queue" / "id:000000,orig:seed0").write_bytes(b"A\n")
    (default / "crashes").mkdir()
    (default / "crashes" / "id:000000,sig:11,src:000000,op:havoc,rep:1").write_bytes(b"OLDCRASH")
    (default / "fuzzer_stats").write_text("execs_done        : 1234\nsaved_crashes     : 1\n", encoding="utf-8")
    qa_tools.write_json_atomic(
        state / "campaign-state.json",
        {
            "schema_version": qa_tools.SCHEMA_VERSION,
            "engine": "afl",
            "target": target.name,
            "target_sha256": qa_tools.hash_regular_file(target),
            "run_count": 1,
            "total_exec_count": 1234,
            "last_job_id": "job-prev",
            "last_stop_reason": last_stop,
        },
    )
    return state, target


def _afl_job(tmp_path: Path, name: str, target: Path, state: Path, **kwargs):
    out = tmp_path / name
    with (tmp_path / f"{name}.log").open("w", encoding="utf-8") as log:
        campaign, _status = qa_tools.run_fuzz_native(
            "afl", target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=5, max_runs=None, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log, job_id=f"job-{name}",
            state_dir=state, resume=True, **kwargs,
        )
    found = sorted(p.read_bytes() for p in (out / "ev" / "crashes").iterdir())
    return campaign, found


def test_afl_job_stopped_before_the_engine_runs_reports_no_earlier_findings(tmp_path, monkeypatch):
    import threading

    state, target = _previous_afl_job(
        tmp_path, monkeypatch, last_stop="crash_found", fake_afl="#!/bin/sh\necho SHOULD-NOT-RUN >&2\nexit 99\n"
    )
    cancel = threading.Event()
    cancel.set()
    campaign, found = _afl_job(tmp_path, "j2", target, state, cancel_event=cancel)
    assert (campaign["cancelled"], campaign["stop_reason"]) == (True, "cancelled")
    assert (campaign["crash_count"], campaign["exec_count"], found) == (0, 0, [])


def test_afl_resume_reports_only_this_jobs_findings(tmp_path, monkeypatch):
    state, target = _previous_afl_job(tmp_path, monkeypatch, last_stop="crash_found", fake_afl=FAKE_AFL_RESUME)
    campaign, found = _afl_job(tmp_path, "j2", target, state)
    assert campaign["resumed"] is True and campaign["exec_count"] == 2000
    assert (campaign["crash_count"], found) == (1, [b"NEWCRASH"])


def test_afl_resume_reports_findings_a_killed_job_never_reported(tmp_path, monkeypatch):
    state, target = _previous_afl_job(tmp_path, monkeypatch, last_stop="running", fake_afl=FAKE_AFL_RESUME)
    (old,) = (state / "afl-state/default/crashes").iterdir()
    os.utime(old, (1767323045, 1767323045))
    campaign, found = _afl_job(tmp_path, "j2", target, state)
    assert (campaign["crash_count"], found) == (2, [b"NEWCRASH", b"OLDCRASH"])
    # file_time is the time of the engine's file, not of the copy.
    crashes = json.loads((tmp_path / "j2/norm/crashes.json").read_text(encoding="utf-8"))
    Draft7Validator(_load_schema("crashes.schema.json")).validate(crashes)
    times = {Path(item["path"]).read_bytes(): item["file_time"] for item in crashes["crashes"]}
    assert times[b"OLDCRASH"] == "2026-01-02T03:04:05+00:00"
    assert times[b"NEWCRASH"] >= campaign["started_at"]
    names = sorted(p.name for p in (tmp_path / "j2" / "raw" / "afl-out" / "default" / "crashes").iterdir())
    assert any(name.endswith(",from-killed-job") for name in names)


def test_afl_run_that_dies_early_is_reported_even_with_findings(tmp_path, monkeypatch):
    # AFL++ runs its whole -V budget; one that exits after a moment with a crash saved has died,
    # and the campaign must say so instead of looking like a normal crash_found run.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _exe(bindir / "afl-fuzz", FAKE_AFL_RESUME)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    target = _exe(tmp_path / "afl_target", "#!/bin/sh\nexit 0\n")
    out = tmp_path / "j1"
    hb = tmp_path / "hb.jsonl"
    with (tmp_path / "j1.log").open("w", encoding="utf-8") as log:
        campaign, status = qa_tools.run_fuzz_native(
            "afl", target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=60, max_runs=None, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log, job_id="job-j1",
            heartbeat_file=hb,
        )
    assert (campaign["stop_reason"], status, campaign["crash_count"]) == ("crash_found", "success", 1)
    assert campaign["ended_early"] is True and campaign["planned_seconds"] == 60
    assert campaign["engine_seconds"] < 55 and campaign["exit_code"] == 0
    assert "stopped by itself" in (tmp_path / "j1.log").read_text(encoding="utf-8")
    assert "Ended early" in (out / "rep" / "fuzz-summary.md").read_text(encoding="utf-8")
    last = jobs.beats(hb)[-1]
    assert last["ended_early"] is True and last["state"] == "crash_found"
    Draft7Validator(_load_schema("fuzz-campaign.schema.json")).validate(campaign)


# A fake afl-fuzz that runs until SIGTERM like the real one without -V: on SIGTERM it writes its
# stats and exits 0. Its "target" is a child in the same process group; afl-fuzz must be signalled
# alone (the real one stops its target itself), so the target records any SIGTERM it receives.
FAKE_AFL_UNTIL_TERM = (
    "#!/bin/bash\n"
    'out=""; prev=""; for a in "$@"; do [ "$prev" = "-o" ] && out="$a"; prev="$a"; done\n'
    'printf "%s\\n" "$@" > "$out/../afl-args"\n'
    'mkdir -p "$out/default/crashes" "$out/default/hangs" "$out/default/queue"\n'
    'echo "[*] Entering queue cycle 1"\n'
    "bash -c 'trap \"echo TERM > $0/../target-got-term\" TERM; echo $$ > $0/../target-pid; "
    "while :; do sleep 0.1; done' \"$out\" &\n"
    'trap \'printf "execs_done        : 4242\\n" > "$out/default/fuzzer_stats"; exit 0\' TERM\n'
    "while :; do sleep 0.1; done\n"
)


def test_afl_campaign_ends_at_its_budget_on_the_monotonic_clock(tmp_path, monkeypatch):

    bindir = tmp_path / "bin"
    bindir.mkdir()
    _exe(bindir / "afl-fuzz", FAKE_AFL_UNTIL_TERM)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    target = _exe(tmp_path / "afl_target", "#!/bin/sh\nexit 0\n")
    out = tmp_path / "j1"
    with (tmp_path / "j1.log").open("w", encoding="utf-8") as log:
        campaign, status = qa_tools.run_fuzz_native(
            "afl", target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=2, max_runs=None, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log, job_id="job-j1",
        )
    args = (out / "raw" / "afl-args").read_text(encoding="utf-8").split()
    assert "-V" not in args  # AFL++'s -V reads the wall clock
    assert (campaign["stop_reason"], status, campaign["exec_count"]) == ("completed", "success", 4242)
    assert campaign["ended_early"] is False and 2 <= campaign["engine_seconds"] < 10
    assert not (out / "raw" / "target-got-term").exists()  # only afl-fuzz was sent SIGTERM
    pid = int((out / "raw" / "target-pid").read_text(encoding="utf-8"))
    assert _gone_or_zombie(pid)  # and the rest of its group was killed


def _gone_or_zombie(pid: int, wait_seconds: float = 3.0) -> bool:
    """A killed process whose parent has not reaped it yet is a zombie: dead, but still listed."""
    import os
    import time

    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            if stat[stat.rindex(")") + 2] == "Z":
                return True
        except (OSError, ValueError, IndexError):
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.1)


def _afl_budget_job(tmp_path: Path, monkeypatch, fake_afl: str, timeout_seconds: int = 2):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _exe(bindir / "afl-fuzz", fake_afl)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    target = _exe(tmp_path / "afl_target", "#!/bin/sh\nexit 0\n")
    out = tmp_path / "j1"
    with (tmp_path / "j1.log").open("w", encoding="utf-8") as log:
        campaign, status = qa_tools.run_fuzz_native(
            "afl", target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=timeout_seconds, max_runs=None, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log, job_id="job-j1",
        )
    return campaign, status, (tmp_path / "j1.log").read_text(encoding="utf-8")


def test_afl_stopped_while_calibrating_is_not_a_completed_campaign(tmp_path, monkeypatch):
    # Without the fuzzing loop's first line, the budget ran out before that.
    fake = FAKE_AFL_UNTIL_TERM.replace('echo "[*] Entering queue cycle 1"\n', "")
    campaign, status, log = _afl_budget_job(tmp_path, monkeypatch, fake)
    assert (campaign["stop_reason"], status) == ("timeout", "error")
    said = "AFL++ did not fuzz, because its time was over before it began. Give it more time."
    assert campaign["limitations"] == [said] and said in log


# What AFL++ 5.03c does with the inputs that it begins with, and what it says in its log, tried with the one in the image. The start of an input says what
# the target does with it: "boom" crashes it, in another way for each other first word, "half" crashes only the build of core-02, "slow" takes too long, and
# "lazy" takes 300 ms. With "late" AFL++ is busy until somebody stops it, but only once.
FAKE_AFL_SEEDS = r"""#!/usr/bin/env python3
import json, os, shutil, signal, sys, time
from pathlib import Path
words, new_crash = sys.argv[1:sys.argv.index("--")], "AFL_CRASHING_SEEDS_AS_NEW_CRASH" in os.environ
out, given, limit = (words[words.index(name) + 1] if name in words else "" for name in ("-o", "-i", "-t"))
name = next((words[at + 1] for at, word in enumerate(words) if word in ("-M", "-S")), "default")
home, busy = Path(out, name), Path(os.environ["AFL_TMPDIR"], ".cur_input")
if busy.exists() or words.count("-t") > 1:
    sys.exit("[-] PROGRAM ABORT : AFL_TMPDIR already has an existing temporary input file, or: Multiple -t options not supported")
busy.touch()
for sub in ("queue", "crashes", "hangs"):
    if sub != "queue" and given == "-" and (home / sub).is_dir() and any((home / sub).iterdir()):
        (home / sub).rename(home / f"{sub}.{time.time_ns()}")
    (home / sub).mkdir(parents=True, exist_ok=True)
if "-M" in words:
    (home / "is_main_node").touch()
if given == "-":
    limit = limit or next((line.split()[-1] for line in (home / "fuzzer_stats").read_text().splitlines() if "exec_timeout" in line), "") if (home / "fuzzer_stats").exists() else limit
else:
    for number, seed in enumerate(sorted(Path(given).iterdir())):
        shutil.copyfile(seed, home / "queue" / f"id:{number:06d},time:0,execs:0,orig:{seed.name}")
queue = [item for item in sorted((home / "queue").iterdir()) if item.stat().st_size]
fast, known = home / "fastresume.bin", {"files": 0}
if given == "-" and fast.exists():
    known = json.loads(fast.read_text())
    fast.unlink()

def outcome(text):
    if text[:4] == "boom" or text[:4] == "half" and name == "core-02":
        return "crash"
    return "timeout" if text[:4] == "slow" or text[:4] == "lazy" and int(limit or 1000) < 300 else ""

def save(sub, place, text, how):
    # Only what goes another way than all before.
    if (word := text.split()[0]) in known["ways"]:
        return False
    known["ways"].append(word)
    (home / sub / f"id:{len(known['ways']) - 1:06d},sig:11,src:{place:06d},time:1,execs:1,{how}").write_text(text)
    return True

def stats(edges=None):
    lazy = any(queue[place].read_text()[:4] == "lazy" for place in known["tried"])
    (home / "fuzzer_stats").write_text(f"execs_done        : 4242\nedges_found       : {known['edges'] if edges is None else edges}\nexec_timeout      : {limit or (320 if lazy else 40)}\n")

def end(*_):
    stats()
    fast.write_text(json.dumps(known))
    busy.unlink()
    sys.exit(0)

resumes = known["files"] == len(queue)
known = known if resumes else {"files": len(queue), "tried": [], "off": [], "ways": [], "edges": 0}
signal.signal(signal.SIGTERM, end)
if resumes:
    print("[+] Will perform FAST RESUME", flush=True)
for place in [] if resumes else sorted(range(len(queue)), reverse=given == "-"):
    item, text = queue[place], queue[place].read_text()
    print(f"\x1b[1;94m[*] \x1b[0mAttempting dry run with '{item.name}'...", flush=True)
    if text[:4] == "late" and not (once := Path(sys.argv[0]).with_name(f"{text}-{name}")).exists():
        once.touch()
        time.sleep(60)
    known["tried"].append(place)
    what = outcome(text)
    warning = f"[!] WARNING: Test case '{item.name}' results in a {what}"
    if not what:
        known["edges"] = 42
        print("    len = 4, map size = 28, exec speed = 1439 us, hash = cb269368cd0509c0", flush=True)
    elif what == "timeout" and "-t" in words:
        print("[!] WARNING: Test case results in a timeout (skipping)", flush=True)
    elif what == "timeout" and "AFL_IGNORE_SEED_PROBLEMS" not in os.environ:
        sys.exit(f"[-] PROGRAM ABORT : Test case '{item.name}' results in a timeout")
    else:
        print(warning + (", as AFL_CRASHING_SEEDS_AS_NEW_CRASH is set, saving as a new crash" if what == "crash" and new_crash else ", skipping"), flush=True)
    if what == "timeout" or what == "crash" and (not new_crash or save("crashes", place, text, f"op:dry_run,pos:0,orig:{item.name.partition(',orig:')[2]}")):
        known["off"].append(place)
if len(known["off"]) == len(queue) and not resumes:
    sys.exit("[-] PROGRAM ABORT : We need at least one valid input seed that does not crash!")
# The first time it always writes that it reached nothing. With a slow program it takes seconds before it writes again.
stats(edges=0)
for place in set(range(len(queue))) - {*known["off"], *known["tried"]}:
    # It changes also the inputs that it did not try, and then it finds what is near to them.
    text = queue[place].read_text()
    if what := outcome(text):
        save("crashes" if what == "crash" else "hangs", place, text + " changed", "op:havoc,rep:1")
    else:
        known["edges"] = 42
cycle = 0
while True:
    cycle += 1
    print(f"[*] Entering queue cycle {cycle}", flush=True)
    if "-E" in words and known["edges"]:
        end()
    time.sleep(0.05)
"""
# The code that an input reaches, for a campaign on several cores.
FAKE_SHOWMAP_SEEDS = """#!/bin/bash
for a in "$@"; do [ "$prev" = -o ] && map="$a"; prev="$a"; done
case "$(cat "$prev")" in
    boomer*) echo 1:1 > "$map"; exit 2;;
    boom*|half*) echo 2:1 > "$map"; exit 2;;
    slow*) echo 3:1 > "$map"; exit 1;;
esac
echo 4:1 > "$map"
"""


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    """Runs AFL++ with a stand-in that does as it does with these inputs."""
    import fuzz_cores
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _exe(bindir / "afl-fuzz", FAKE_AFL_SEEDS)
    _exe(bindir / "afl-showmap", FAKE_SHOWMAP_SEEDS)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/local/bin:/usr/bin:/bin")
    monkeypatch.setattr(fuzz_cores, "usable_cpus", lambda: (8, 8))
    monkeypatch.setattr(fuzz_cores, "memory", lambda: {"used": 1 << 30, "limit": 8 << 30, "free": 7 << 30})
    target = _exe(tmp_path / "afl_target", '#!/bin/bash\n[[ "$(cat "$1")" == boom* ]] && kill -SEGV $$\nexit 0\n')

    def job(name: str, seeds: dict[str, bytes], *, state: Path | None = None, **options):
        corpus, out = tmp_path / f"{name}-seeds", tmp_path / name
        corpus.mkdir()
        for seed, data in seeds.items():
            (corpus / seed).write_bytes(data)
        if state is not None:
            state.mkdir(exist_ok=True)
        findings: list = []
        with (tmp_path / f"{name}.log").open("w", encoding="utf-8") as log:
            campaign, status = qa_tools.run_fuzz_native(
                "afl", target_path=target, build_source=None, corpus_dir=corpus if seeds else None, allow_default_seed=True, max_runs=None, raw_dir=out / "raw",
                evidence_dir=out / "ev", normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log, job_id=f"job-{name}", state_dir=state,
                findings=findings, **{"timeout_seconds": 2, **options})
        Draft7Validator(json.loads((ROOT / "schemas/fuzz-campaign.schema.json").read_text(encoding="utf-8"))).validate(campaign)
        kept = {sub: sorted(item.read_bytes() for item in (out / "ev" / sub).glob("*")) for sub in ("crashes", "hangs")}
        # The stand-in for the target is a script, and every job with a state says what that means.
        said = [text for text in campaign["limitations"] if "shared libraries" not in text]
        left = json.loads((state / "campaign-state.json").read_text())["untried_inputs"] if state is not None else {}
        return SimpleNamespace(
            campaign=campaign, status=status, ended=(status, campaign["stop_reason"], campaign["fuzzed"]), kept=kept, said=said,
            left={name: [text.partition(",orig:")[2].partition("-")[2] for text in names] for name, names in left.items()},
            rules=sorted(item["rule_id"] for item in findings), summary=(out / "rep/fuzz-summary.md").read_text())
    return job


@pytest.mark.parametrize("seconds", [0.0, 0.5])   # With -t, AFL++ does not name the input in its warning.
def test_afl_goes_on_without_the_inputs_that_the_target_does_not_survive(seeded, tmp_path, seconds):
    import engine_options
    options = {"options": engine_options.EngineOptions(input_seconds=seconds)}
    first = seeded("one", {"a": b"good", "b": b"boom", "c": b"slow", "d": b"slow", "e": b"slower"}, state=tmp_path / "state", **options)
    assert (first.status, first.campaign["crash_count"], first.campaign["hang_count"], first.campaign["exec_count"]) == ("success", 1, 2, 4242)
    assert first.kept == {"crashes": [b"boom"], "hangs": [b"slow", b"slower"]} and not first.said and first.campaign["fuzzed"]
    assert [rule for rule in first.rules if rule.startswith("afl-")][-2:] == ["afl-hang"] * 2
    # They are reported once.
    again = seeded("two", {}, state=tmp_path / "state", resume=True, **options)
    assert again.campaign["resumed"] and (again.status, again.kept, again.rules) == ("success", {"crashes": [], "hangs": []}, [])


NOTHING = {"crashes": [], "hangs": []}
LEFT = "AFL++ has not yet tried {} of the {} inputs that this campaign began with. The next job goes on there."


def test_each_job_goes_on_where_the_last_one_ended_among_the_first_inputs(seeded, tmp_path):
    """No job had time for all of them, and each one began with the first again. So none of them ever fuzzed."""
    alone = seeded("alone", {"a": b"good", "b": b"slow", "c": b"late 0", "d": b"good"})
    assert alone.said == ["AFL++ did not fuzz, because its time was over before it had tried every input that it begins with. It got through 2 of 4, and 1 of these "
                          "does not end in time. Give it more time, or fewer or faster inputs."]
    state, seeds = tmp_path / "state", {"a": b"good", "b": b"late 1", "c": b"good", "d": b"late 2", "e": b"fine"}
    first = seeded("first", seeds, state=state)
    assert first.ended == ("error", "timeout", False) and first.left == {"default": ["b", "c", "d", "e"]}
    assert first.said == ["AFL++ did not fuzz, because its time was over before it had tried every input that it begins with. It got through 1 of 5. "
                          "The next job goes on from there. Start it again, or give it more time."]
    second = seeded("second", {}, state=state, resume=True, timeout_seconds=4, heartbeat_file=tmp_path / "beats.jsonl", heartbeat_interval=0.5)
    assert second.ended == ("success", "completed", True) and second.left == {"default": ["d", "e"]} and second.said == [LEFT.format(2, 5)]
    times = [beat["elapsed_seconds"] for beat in jobs.beats(tmp_path / "beats.jsonl")]
    assert times == sorted(times) and 2 < times[-2] < 5 and second.campaign["engine_seconds"] < 5.5   # One clock for both halves of the time.
    third = seeded("third", {}, state=state, resume=True)
    assert third.ended == ("success", "completed", True) and third.left == {} and not third.said
    assert seeded("fourth", {}, state=state, resume=True).ended == ("success", "completed", True) and not list(tmp_path.glob("fourth/raw/*first*"))


@pytest.mark.parametrize("cores", ["1", "2"])
def test_an_input_that_waited_for_a_later_job_is_told_once_and_stays_for_the_next_build(seeded, tmp_path, cores):
    """AFL++ itself would fuzz with it, and find the same crash once more in a later job."""
    seeds = {"a": b"good", "b": b"late 1", "c": b"boom", "d": b"slow", "e": b"boom again", "f": b"fine"}
    state, processes = tmp_path / "state", ["default", "core-02"][:int(cores)]
    first = seeded("first", seeds, state=state, cores=cores)
    assert first.ended == ("error", "timeout", False) and first.left == dict.fromkeys(processes, ["b", "c", "d", "e", "f"])
    second = seeded("second", {}, state=state, resume=True, cores=cores, timeout_seconds=6)
    assert second.ended == ("success", "crash_found", True) and not second.said and second.left == {}
    assert second.kept == {"crashes": [b"boom"], "hangs": [b"slow"]} and second.rules.count("afl-hang") == 1
    assert seeded("third", {}, state=state, resume=True, cores=cores).kept == NOTHING
    told = json.loads((state / "campaign-state.json").read_text())
    assert (told["total_crash_count"], told["total_hang_count"]) == (1, 1)
    repaired = seeded("repaired", {}, state=tmp_path / "repaired-state", from_campaign=state)
    assert repaired.campaign["from_campaign"]["input_count"] == 6 and set(seeds.values()) == {
        item.read_bytes() for item in (tmp_path / "repaired-state/afl-state/default/queue").iterdir()}


def test_a_campaign_that_stops_at_a_crash_goes_on_after_it(seeded, tmp_path):
    """Each job ended at the same crash again, and the campaign counted it each time."""
    state = tmp_path / "state"
    first = seeded("first", {"a": b"good", "b": b"boom", "c": b"late 1", "d": b"fine", "e": b"boomer", "f": b"late 2", "g": b"good"}, state=state, stop_at_crash=True, timeout_seconds=20)
    assert first.ended == ("success", "crash_found", False) and first.kept["crashes"] == [b"boom"] and first.said == [LEFT.format(5, 7)]
    second = seeded("second", {}, state=state, resume=True, stop_at_crash=True, timeout_seconds=20)
    assert second.ended == ("success", "crash_found", False) and second.kept["crashes"] == [b"boomer"] and second.said == [LEFT.format(2, 7)]
    assert first.campaign["engine_seconds"] < 10 and second.campaign["engine_seconds"] < 10 and not second.campaign["ended_early"]
    assert second.campaign["exec_count"] == 4242 and "- Executions: 4,242 " in second.summary   # Those of the tries. There were no others.
    third = seeded("third", {}, state=state, resume=True, stop_at_crash=True)
    assert third.ended == ("success", "completed", True) and third.kept == NOTHING and not third.said
    assert "- Earlier jobs of this campaign: 8,484 executions, 2 crashes and 0 hangs\n" in third.summary


@pytest.mark.parametrize("how", ["killed", "killed while it saved", "too short", "asked to end", "asked to end again", "older"])
def test_a_job_that_could_not_tell_what_its_inputs_do_leaves_that_to_the_next(seeded, tmp_path, monkeypatch, how):
    """A campaign tells it once, with its first job. If that one ended too early, nobody heard of the inputs that show a bug."""
    seeds, state = {"a": b"good", "b": b"slow", "c": b"late 1", "d": b"boom", "e": b"late 2", "f": b"fine"}, tmp_path / "state"
    late, rest = [tmp_path / f"bin/late {number}-default" for number in (1, 2)], {"crashes": [b"boom"], "hangs": []}
    asked = "AFL++ did not fuzz, because it was asked to end before it had tried every input that it begins with. It got through {} of 6, and 1 of these does not end in time. The next job goes on from there."

    def stopped(name, **more):
        stop = threading.Event()
        threading.Timer(1.5, stop.set).start()
        return seeded(name, state=state, cancel_event=stop, timeout_seconds=20, **more)
    if how.startswith("killed"):
        import fuzz_cores
        run = fuzz_cores.run

        def die(*args, **more):
            run(*args, **more)
            if how == "killed":
                (state / "afl-state/default/fastresume.bin").unlink()   # AFL++ writes it as it ends.
            raise RuntimeError("killed")
        with monkeypatch.context() as patch, pytest.raises(RuntimeError, match="killed"):
            patch.setattr(fuzz_cores, "run", die)
            seeded("first", seeds, state=state)
        late[1].touch()
        rest = {"crashes": [b"boom"], "hangs": [b"slow"]}
    elif how == "older":   # Its state says nothing of them. It told all of them in its first job.
        for file in late:
            file.touch()
        assert seeded("first", seeds, state=state).kept == {"crashes": [b"boom"], "hangs": [b"slow"]}
        told = json.loads((state / "campaign-state.json").read_text())
        assert told.pop("untried_inputs") == {}
        (state / "campaign-state.json").write_text(json.dumps(told))
        for file in late:   # Another try of all of them would take longer than this job.
            file.unlink()
        rest = NOTHING
    else:
        first = seeded("first", seeds, state=state) if how == "too short" else stopped("first", seeds=seeds)
        assert first.kept == {"crashes": [], "hangs": [b"slow"]} and first.campaign["cancelled"] == (how != "too short")
        assert first.said[-1] == asked.format(2) or how == "too short"
        if how == "asked to end again":
            again = stopped("again", seeds={}, resume=True)
            assert again.campaign["cancelled"] and again.kept == rest and not again.campaign["fuzzed"]
            assert again.said[-1] == asked.format(4).replace(", and 1 of these does not end in time", "")
            rest = NOTHING
        late[1].touch()
    second = seeded("second", {}, state=state, resume=True)
    assert (second.status, second.campaign["fuzzed"], second.kept, second.said, second.left) == ("success", True, rest, [], {})
    assert seeded("third", {}, state=state, resume=True).kept == NOTHING


@pytest.mark.parametrize("how", ["after a kill", "in a new process"])
def test_inputs_that_were_told_do_not_wait_for_a_later_job_again(seeded, tmp_path, how):
    """AFL++ tries all of them once more then, and that can take longer than the job too."""
    state, late, cores = tmp_path / "state", tmp_path / "bin/late 1-default", "1" if how == "after a kill" else "2"
    late.touch()
    # AFL++ gets to the crash before it is stopped in the second job. It goes backwards through a queue of its own.
    seeds = {"a": b"good", "b": b"fine", "c": b"late 1", "d": b"fine", "e": b"fine", "d" if cores == "1" else "b": b"boom"}
    first = seeded("first", seeds, state=state)
    assert first.kept["crashes"] == [b"boom"] and first.left == {}
    if how == "after a kill":
        (state / "afl-state/default/fastresume.bin").unlink()
        late.unlink()
    second = seeded("second", {}, state=state, resume=True, cores=cores)
    assert second.left == {} and second.kept == NOTHING and [re.findall(r"It got through .* from there\.", text) for text in second.said] == (
        [["It got through 2 of 5. The next job goes on from there."]] if cores == "1" else [])
    third = seeded("third", {}, state=state, resume=True, cores=cores)
    assert third.ended == ("success", "completed", True) and third.kept == NOTHING and not list(tmp_path.glob("third/raw/*first*"))


@pytest.mark.parametrize("seconds", [0.0, 0.5])
def test_an_input_that_waited_keeps_the_time_that_it_needs(seeded, tmp_path, seconds):
    """AFL++ gives each run as long as the inputs took that it tried. Without the others, that is too short for a slower one."""
    import engine_options
    options = {"state": tmp_path / "state", "options": engine_options.EngineOptions(input_seconds=seconds)}
    limit = lambda: re.search(r"exec_timeout *: (\d+)", (tmp_path / "state/afl-state/default/fuzzer_stats").read_text())[1]   # noqa: E731
    seeded("first", {"a": b"good", "b": b"late 1", "c": b"lazy"}, **options)
    assert limit() == ("500" if seconds else "40")
    for name in ("second", "third"):
        job = seeded(name, {}, resume=True, **options)
        assert job.ended == ("success", "completed", True) and job.kept == NOTHING and limit() == ("500" if seconds else "320")


def test_afl_keeps_the_old_inputs_that_a_build_does_not_survive_for_the_next(seeded, tmp_path):
    """An edit brings a crash and an endless loop. Of the old inputs, those that show them were left out, and lost to every later build."""
    old = {"id:000000,orig:a": b"good", "id:000001,src:000000": b"boom", "id:000002,src:000000": b"boomer", "id:000003,src:000000": b"slow", "id:000004,src:000001": b"fine"}
    earlier = _campaign(tmp_path, "afl", old)
    broken = seeded("broken", {"z": b"good"}, state=tmp_path / "broken-state", from_campaign=earlier)
    record = broken.campaign["from_campaign"]
    assert [record[name] for name in ("input_count", "used_count", "crash_count", "hang_count", "not_checked_count", "rejected")] == [5, 2, 2, 1, 0, []]
    assert broken.kept == {"crashes": [b"boom", b"boomer"], "hangs": [b"slow"]} and broken.campaign["seed_count_in"] == 6
    assert "- Inputs of the earlier campaign: 2 of 5 used, 2 crash this target, 1 do not end in time, 0 not checked" in broken.summary
    repaired = seeded("repaired", {}, state=tmp_path / "repaired-state", from_campaign=tmp_path / "broken-state")
    assert repaired.campaign["from_campaign"]["input_count"] == 5 and set(old.values()) == {
        item.read_bytes() for item in (tmp_path / "repaired-state/afl-state/default/queue").iterdir()}


@pytest.mark.parametrize(("seeds", "crashes", "hangs"), [
    ({"a": b"boom 1", "b": b"boom 2", "c": b"boom 3"}, 1, 0),   # AFL++ goes round without an input for its whole time.
    ({"a": b"boom", "b": b"slow"}, 1, 1), ({"a": b"slow"}, 0, 1),   # It gives up.
])
@pytest.mark.parametrize("cores", ["1", "2"])
def test_a_campaign_whose_inputs_all_fail_ends_soon_and_says_that_it_did_not_fuzz(seeded, tmp_path, cores, seeds, crashes, hangs):
    """It took its whole time, was ok and lacked nothing, and the next job found "nothing new"."""
    more = {"state": tmp_path / "state", "cores": cores, "timeout_seconds": 30}
    said = ["AFL++ did not fuzz, because every input that it begins with crashes the program or does not end in time. Repair that first, or start a new campaign "
            "with an input that the program survives. A slow program gets more time for each input with --input-timeout."]
    first = seeded("first", seeds, **more)
    assert first.ended == ("success", "crash_found" if crashes else "hang_found", False) and first.said == said
    assert (first.campaign["crash_count"], first.campaign["hang_count"]) == (crashes, hangs)
    again = seeded("again", {}, resume=True, **more)
    assert again.ended == ("error", "nothing_to_fuzz", False) and again.said == said and again.kept == NOTHING
    for job in (first, again):
        assert job.campaign["engine_seconds"] < 15 and not job.campaign["ended_early"]
    from scripts import run
    assert run.without_advice("fuzz", said[0]) == said[0].partition(" A slow program")[0].rstrip(".")


def test_the_answer_of_a_job_that_did_not_fuzz_says_so_and_what_to_do(seeded, tmp_path, monkeypatch):
    """It was "fuzzing afl timeout", and `spt run` left out the advice, which named an option that it does not have."""
    from scripts import run
    monkeypatch.setenv("JOB_ID", "one")
    for name in ("corpus", "state", "out"):
        (tmp_path / name).mkdir()
    (tmp_path / "corpus/a").write_bytes(b"late 1")
    assert qa_native.main(["fuzz", "--engine", "afl", "--target", str(tmp_path / "afl_target"), "--corpus", str(tmp_path / "corpus"), "--state-dir", str(tmp_path / "state"),
                           "--timeout", "1s", "--workspace", str(tmp_path), "--artifacts-dir", str(tmp_path / "out")]) == 1
    report = jobs.report(tmp_path / "out/job-report.json")
    assert (report["message"], report["error_code"], report["campaign"]["fuzzed"]) == ("AFL++ did not fuzz", "FUZZER_FAILED", False)
    advice = [run.without_advice("fuzz", gap["message"]) for gap in report["gaps"] if "AFL++" in gap["message"]]
    assert len(advice) == 1 and advice[0].endswith("It got through 0 of 1. The next job goes on from there. Start it again, or give it more time.")


def test_a_campaign_goes_on_if_one_of_its_builds_survives_an_input(seeded, tmp_path):
    job = seeded("one", {"a": b"half 1", "b": b"half 2"}, cores="2", timeout_seconds=4)
    assert job.ended == ("success", "crash_found", True) and not job.said and job.campaign["engine_seconds"] >= 4


def test_an_input_that_crashes_one_build_and_hangs_another_is_a_crash(tmp_path):
    logs = [tmp_path / name for name in ("one", "two", "none", "empty")]
    begins = "[*] Attempting dry run with 'id:000000,time:0,execs:0,orig:a'...\n"
    survived = "[*] Attempting dry run with 'id:000001,time:0,execs:0,orig:b'...\n    len = 4, map size = 28, exec speed = 1439 us, hash = cb269368cd0509c0\n"
    logs[0].write_text(begins + "[!] WARNING: Test case 'id:000000,time:0,execs:0,orig:a' results in a crash, skipping\n" + survived)
    # AFL++ was stopped at the last one, so nobody knows what it does.
    logs[1].write_text(begins + "[!] WARNING: Test case 'id:000000,time:0,execs:0,orig:a' results in a timeout, skipping\n[*] Attempting dry run with 'id:000002,time:0,execs:0,orig:c'...\n")
    logs[3].write_text("")
    expected = {"id:000000,time:0,execs:0,orig:a": "crash", "id:000001,time:0,execs:0,orig:b": ""}
    assert qa_tools._afl_tried(logs) == expected == qa_tools._afl_tried(logs[::-1])


def test_afl_killed_after_its_stop_grace_is_not_a_completed_campaign(tmp_path, monkeypatch):
    monkeypatch.setattr(qa_tools, "AFL_STOP_GRACE_SECONDS", 1.0)
    fake = (
        "#!/bin/bash\n"
        'out=""; prev=""; for a in "$@"; do [ "$prev" = "-o" ] && out="$a"; prev="$a"; done\n'
        'mkdir -p "$out/default"; printf "execs_done        : 9\\n" > "$out/default/fuzzer_stats"\n'
        'echo "[*] Entering queue cycle 1"\n'
        "trap '' TERM\n"
        "while :; do sleep 0.1; done\n"
    )
    campaign, status, log = _afl_budget_job(tmp_path, monkeypatch, fake)
    assert (campaign["stop_reason"], status, campaign["engine_signal"]) == ("timeout", "error", "SIGKILL")
    assert "was killed" in log


def test_libfuzzer_campaign_ends_at_its_budget_on_the_monotonic_clock(tmp_path):
    # libFuzzer reads -max_total_time on the wall clock, so it is only a far backstop: qa-native
    # sends SIGUSR1 at the budget, and libFuzzer finishes its input, prints its final stats and exits 0.
    # SIGTERM would stop it at once, even mid crash report, so this fake treats SIGTERM as a failure.
    target = _exe(
        tmp_path / "lf_until_term",
        "#!/bin/bash\n"
        'printf "%s\\n" "$@" > "$(dirname "$0")/lf-args"\n'
        "trap 'echo \"==1== libFuzzer: exiting as requested\"; "
        "echo \"stat::number_of_executed_units: 31337\"; exit 0' USR1\n"
        "trap 'echo GOT-SIGTERM; exit 72' TERM\n"
        "while :; do sleep 0.1; done\n",
    )
    out = tmp_path / "lf"
    with (tmp_path / "lf.log").open("w", encoding="utf-8") as log:
        campaign, status = qa_tools.run_fuzz_native(
            "libfuzzer", target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=2, max_runs=None, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log, job_id="job-lf",
        )
    args = (tmp_path / "lf-args").read_text(encoding="utf-8").split()
    assert "-max_total_time=64" in args  # the backstop, far past the 2 s budget
    assert (campaign["stop_reason"], status, campaign["exec_count"]) == ("completed", "success", 31337)
    assert campaign["ended_early"] is False and 2 <= campaign["engine_seconds"] < 8
    assert "GOT-SIGTERM" not in (out / "raw" / "libfuzzer.log").read_text(encoding="utf-8")


def test_libfuzzer_crash_reported_but_not_saved_is_an_error(tmp_path):
    # A libFuzzer killed while reporting a crash leaves the report in its log and no crash file.
    target = _exe(
        tmp_path / "lf_lost",
        "#!/bin/bash\n"
        "echo '==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1'\n"
        "echo 'stat::number_of_executed_units: 2'\n"
        "exit 72\n",
    )
    out = tmp_path / "lf"
    with (tmp_path / "lf.log").open("w", encoding="utf-8") as log:
        campaign, status = qa_tools.run_fuzz_native(
            "libfuzzer", target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=5, max_runs=None, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log, job_id="job-lf",
        )
    assert (campaign["stop_reason"], status, campaign["crash_count"]) == ("crash_unsaved", "error", 0)
    assert "no crash file was saved" in (tmp_path / "lf.log").read_text(encoding="utf-8")


def test_afl_started_fuzzing_finds_a_marker_across_chunks(tmp_path):
    log = tmp_path / "afl.log"
    log.write_bytes(b"x" * 10 + b"Entering queue cycle 1\n")
    assert qa_tools.afl_started_fuzzing(log, chunk_bytes=16) is True
    log.write_bytes(b"[*] Attempting dry run with 'id:000000'...\n" * 50)
    assert qa_tools.afl_started_fuzzing(log, chunk_bytes=16) is False
    assert qa_tools.afl_started_fuzzing(tmp_path / "missing.log") is False


def test_afl_that_exits_by_itself_without_a_run_limit_is_an_engine_error(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _exe(bindir / "afl-fuzz", '#!/bin/bash\nout=""; prev=""; for a in "$@"; do [ "$prev" = "-o" ] && out="$a"; prev="$a"; done\n'
         'mkdir -p "$out/default"; printf "execs_done        : 10\\n" > "$out/default/fuzzer_stats"\nexit 0\n')
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    target = _exe(tmp_path / "afl_target", "#!/bin/sh\nexit 0\n")
    out = tmp_path / "j1"
    with (tmp_path / "j1.log").open("w", encoding="utf-8") as log:
        campaign, status = qa_tools.run_fuzz_native(
            "afl", target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=60, max_runs=None, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log, job_id="job-j1",
        )
    assert (campaign["stop_reason"], status) == ("engine_error(exit=0)", "error")
    assert campaign["ended_early"] is True


@pytest.mark.parametrize(
    ("seconds", "kwargs", "early"),
    [
        (3.0, {}, True),
        (58.0, {}, False),  # within the grace
        (3.0, {"cancelled": True}, False),
        (3.0, {"max_runs": 1000}, False),
        (3.0, {"stopped_at_crash": True}, False),
        (0.5, {}, False),  # a 5 s budget: the 5 s grace covers it
    ],
)
def test_engine_ended_early(seconds, kwargs, early):
    planned = 5 if seconds == 0.5 else 60
    args = {"cancelled": False, "max_runs": None, "stopped_at_crash": False, **kwargs}
    assert qa_tools.engine_ended_early(seconds, planned, **args) is early


def test_failing_progress_callback_is_recorded_in_heartbeat_error(tmp_path, monkeypatch):
    target = _exe(tmp_path / "lf_target", "#!/bin/bash\nsleep 2\necho 'stat::number_of_executed_units: 7'\nexit 0\n")
    real = qa_tools.read_tail_text

    def flaky(path, max_bytes=0):
        if Path(path).name == "libfuzzer.log" and max_bytes == 32768:
            raise OSError("simulated stats read failure")
        return real(path, max_bytes=max_bytes)

    monkeypatch.setattr(qa_tools, "read_tail_text", flaky)
    hb = tmp_path / "hb.jsonl"
    out = tmp_path / "h"
    with (tmp_path / "h.log").open("w", encoding="utf-8") as log:
        campaign, _status = qa_tools.run_fuzz_native(
            "libfuzzer", target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=5, max_runs=1, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log,
            heartbeat_file=hb, heartbeat_interval=0.5, job_id="j",
        )
    assert campaign["heartbeat_error"].startswith("HEARTBEAT_ERROR: simulated stats read failure")
    assert "heartbeat disabled after failure" in (tmp_path / "h.log").read_text(encoding="utf-8")


def test_qa_native_cli_doctor_and_host_triage(tmp_path, monkeypatch, capsys):
    assert qa_native.main(["doctor"]) == 0
    doc = jobs.told(capsys.readouterr().out)["data"]
    assert doc["engines"]["honggfuzz"]["status"] == "deferred"

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "sample.log").write_text("runtime error: shift exponent\n", encoding="utf-8")
    out = tmp_path / "artifacts"
    out.mkdir()
    monkeypatch.setenv("JOB_ID", "unit-host-triage")
    rc = qa_native.main(
        ["triage-log", "--log", "sample.log", "--workspace", str(ws), "--artifacts-dir", str(out)]
    )
    assert rc == 0
    report = jobs.report(out / "job-report.json")
    assert report["triage"]["parse_status"] == "parsed" and report["job_id"] == "unit-host-triage"
    assert (out / "manifest.json").is_file()


def test_qa_native_cli_finds_gdb_off_path_and_can_skip_it(tmp_path, monkeypatch, capsys):
    gdb = _fake_gdb(tmp_path, FAKE_GDB_STOP)
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", (gdb,))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert qa_native.main(["doctor"]) == 0
    doc = jobs.told(capsys.readouterr().out)["data"]
    assert (doc["tools"]["gdb"], doc["gdb_version"]) == (str(gdb), "GNU gdb (Fake) 17.2")

    ws = tmp_path / "ws"
    ws.mkdir()
    _exe(ws / "segv.sh", "#!/bin/sh\nkill -SEGV $$\n")
    (ws / "crash.input").write_bytes(b"NUL\n")
    (ws / "crash.log").write_text(SEGV_LOG, encoding="utf-8")
    for name, extra, status in (("gdb", [], "captured"), ("no-gdb", ["--no-gdb"], "not_attempted")):
        out = tmp_path / name
        out.mkdir()
        monkeypatch.setenv("JOB_ID", f"unit-{name}")
        rc = qa_native.main([
            "triage-log", "--log", "crash.log", "--binary", "segv.sh", "--input", "crash.input", "--require-repro",
            *extra, "--workspace", str(ws), "--artifacts-dir", str(out),
        ])
        assert rc == 0
        triage = json.loads((out / "results/crash-triage/normalized/crash-triage.json").read_text(encoding="utf-8"))
        assert triage["debugger"]["status"] == status
        assert (out / "results/crash-triage/raw/gdb.log").exists() == (status == "captured")

    # The job's stop event reaches triage, so SIGTERM or Ctrl-C can end the gdb run.
    seen = {}
    real_triage = qa_tools.triage_crash_log

    def _triage(*args, **kwargs):
        seen["cancel_event"] = kwargs.get("cancel_event")
        return real_triage(*args, **kwargs)

    monkeypatch.setattr(qa_tools, "triage_crash_log", _triage)
    out = tmp_path / "event"
    out.mkdir()
    monkeypatch.setenv("JOB_ID", "unit-event")
    assert qa_native.main([
        "triage-log", "--log", "crash.log", "--binary", "segv.sh", "--input", "crash.input",
        "--workspace", str(ws), "--artifacts-dir", str(out),
    ]) == 0
    assert isinstance(seen["cancel_event"], threading.Event) and not seen["cancel_event"].is_set()


# A stand-in for a libFuzzer binary that is a real ELF program with its code in a shared library.
_ELF_TARGET = """
#include <stdio.h>
int common(void);
int main(int argc, char **argv) {
    (void)argc;
    char path[4096];
    snprintf(path, sizeof path, "%s/kept", argv[1]);
    FILE *f = fopen(path, "w");
    if (f) { fputs("x", f); fclose(f); }
    printf("stat::number_of_executed_units: %d\\n", common());
    return 0;
}
"""


def _elf_target(folder: Path, value: int, *, extra: str = "") -> Path:
    folder.mkdir(exist_ok=True)
    (folder / "common.c").write_text(f"int common(void) {{ return {value}; }}\n{extra}", encoding="utf-8")
    (folder / "main.c").write_text(_ELF_TARGET, encoding="utf-8")
    # The usual layout: the program names libcommon.so.1, which is a link to the real file.
    subprocess.run(["gcc", "-shared", "-fPIC", "-Wl,-soname,libcommon.so.1", "common.c", "-o", "libcommon.so.1.0"],
                   cwd=folder, check=True)
    link = folder / "libcommon.so.1"
    if not link.is_symlink():
        link.symlink_to("libcommon.so.1.0")
    if not (folder / "target").exists():
        subprocess.run(["gcc", "main.c", "libcommon.so.1.0", "-Wl,-rpath,$ORIGIN", "-o", "target"], cwd=folder, check=True)
    return folder / "target"


needs_gcc = pytest.mark.skipif(not (shutil.which("gcc") and shutil.which("ldd")), reason="needs gcc and ldd")


@needs_gcc
def test_resume_refuses_a_changed_shared_library(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    target = _elf_target(tmp_path / "build", 7)
    program = qa_tools.hash_regular_file(target)
    first, status = _fuzz_libfuzzer(tmp_path, "one", target, state_dir=state)
    assert status == "success" and first["limitations"] == []
    assert first["target_libraries"]["libcommon.so.1"] == qa_tools.hash_regular_file(
        tmp_path / "build/libcommon.so.1.0")
    assert any(name.startswith("libc.so") for name in first["target_libraries"])
    # The same libraries at another path are the same campaign.
    shutil.copytree(tmp_path / "build", tmp_path / "moved", symlinks=True)
    again, _ = _fuzz_libfuzzer(tmp_path, "two", tmp_path / "moved/target", state_dir=state, resume=True)
    assert again["resumed"] is True and again["limitations"] == []
    before = (state / "campaign-state.json").read_bytes()

    _elf_target(tmp_path / "build", 8)
    assert qa_tools.hash_regular_file(target) == program
    with pytest.raises(qa_tools.QAToolError) as changed:
        _fuzz_libfuzzer(tmp_path, "three", target, state_dir=state, resume=True)
    assert changed.value.code == "RESUME_MISMATCH" and ": libcommon.so.1 changed. " in str(changed.value)
    assert "--from-campaign" in str(changed.value)
    # A refusal leaves the campaign as it was, so the old library still resumes it.
    assert (state / "campaign-state.json").read_bytes() == before
    (tmp_path / "build/libcommon.so.1").unlink()
    with pytest.raises(qa_tools.QAToolError) as missing:
        _fuzz_libfuzzer(tmp_path, "four", target, state_dir=state, resume=True)
    assert missing.value.code == "RESUME_MISMATCH"


@needs_gcc
def test_a_state_without_libraries_is_taken_over_and_says_so(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    target = _elf_target(tmp_path / "build", 7)
    _fuzz_libfuzzer(tmp_path, "one", target, state_dir=state)
    file = state / "campaign-state.json"
    old = json.loads(file.read_text(encoding="utf-8"))
    del old["target_libraries"], old["target_args"]
    file.write_text(json.dumps(old), encoding="utf-8")
    camp, _ = _fuzz_libfuzzer(tmp_path, "two", target, state_dir=state, resume=True)
    assert camp["resumed"] is True and "did not record the shared libraries" in camp["limitations"][0]
    camp, _ = _fuzz_libfuzzer(tmp_path, "three", target, state_dir=state, resume=True)
    assert camp["limitations"] == []


def test_a_target_whose_libraries_cannot_be_listed_says_so(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    camp, _ = _fuzz_libfuzzer(tmp_path, "one", _fake_libfuzzer(tmp_path, "S"), state_dir=state)
    assert camp["target_libraries"] is None and "cannot be listed" in camp["limitations"][0]
    # Without a state directory there is nothing to resume, so nothing to say.
    camp, _ = _fuzz_libfuzzer(tmp_path, "two", _fake_libfuzzer(tmp_path, "T"))
    assert camp["limitations"] == []


def test_ldd_lines():
    text = ("\tlinux-vdso.so.1 (0x00007ffd)\n\tliba.so => /w/my dir/liba.so (0x00007f1)\n"
            "\tlibb.so => not found\n\t/lib64/ld-linux-x86-64.so.2 (0x00007f2)\n")
    assert [(m["name"], m["path"]) for m in qa_tools.LDD_LINE.finditer(text)] == [
        ("liba.so", "/w/my dir/liba.so"), ("libb.so", "not found"), (None, "/lib64/ld-linux-x86-64.so.2")]


def test_target_command_places_the_input():
    assert qa_tools.target_command("t", [], "in") == ["t", "in"]
    assert qa_tools.target_command("t", ["-m", "a b"], "in") == ["t", "-m", "a b", "in"]
    assert qa_tools.target_command("t", ["--file=@@", "-v"], "in") == ["t", "--file=in", "-v"]
    assert qa_tools.command_text("t", ["a b"], "in") == "t 'a b' in"


def test_target_arguments_reach_the_engine_and_the_state(tmp_path, monkeypatch):
    seen = tmp_path / "seen"
    target = _fake_libfuzzer(
        tmp_path, "G", extra=f'printf "%s\\n" "$@" > "{seen}"; echo boom > "${{prefix}}crash-abc"')
    state = tmp_path / "state"
    state.mkdir()
    camp, _ = _fuzz_libfuzzer(tmp_path, "one", target, state_dir=state, target_args=["--mode", "a b"])
    assert seen.read_text(encoding="utf-8").splitlines()[-3:] == ["-ignore_remaining_args=1", "--mode", "a b"]
    assert camp["target_args"] == ["--mode", "a b"]
    assert camp["replay_commands"] == ["target-G crash-1-crash-abc -ignore_remaining_args=1 --mode 'a b'"]
    with pytest.raises(qa_tools.QAToolError) as other:
        _fuzz_libfuzzer(tmp_path, "two", target, state_dir=state, resume=True, target_args=["--mode", "c"])
    assert other.value.code == "RESUME_MISMATCH" and "arguments ['--mode', 'a b']" in str(other.value)
    with pytest.raises(qa_tools.QAToolError) as bad:
        _fuzz_libfuzzer(tmp_path, "three", target, target_args=["@@"])
    assert bad.value.code == "BAD_ARGS"

    bindir = tmp_path / "bin"
    bindir.mkdir()
    _exe(bindir / "afl-fuzz", FAKE_AFL_RESUME.replace("exit 0\n", f'printf "%s\\n" "$@" > "{seen}-afl"\nexit 0\n'))
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    out = tmp_path / "afl"
    with (tmp_path / "afl.log").open("w", encoding="utf-8") as log_stream:
        camp, _ = qa_tools.run_fuzz_native(
            "afl", target_path=target, build_source=None, corpus_dir=None, allow_default_seed=True,
            timeout_seconds=5, max_runs=1, raw_dir=out / "raw", evidence_dir=out / "ev",
            normalized_dir=out / "norm", report_dir=out / "rep", log_stream=log_stream,
            target_args=["decode", "--in=@@"],
        )
    assert Path(f"{seen}-afl").read_text(encoding="utf-8").splitlines()[-4:] == ["--", str(target), "decode", "--in=@@"]
    # SPT ran the crash once more on the target, with the same arguments.
    first, second = seen.read_text(encoding="utf-8").splitlines()
    assert first == "decode" and second.startswith("--in=/") and "@@" not in second
    (command,) = camp["replay_commands"]
    assert command.startswith("target-G decode --in=crash-1-id_000000")


def test_replay_and_triage_pass_target_arguments(tmp_path, monkeypatch):
    monkeypatch.setenv("JOB_ID", "args")
    target = tmp_path / "tool"
    # Crashes only with the option, so a job that drops it reports "not_reproduced".
    _exe(target, '#!/bin/bash\n[ "$1" = "--strict" ] && [ -f "$2" ] && kill -SEGV $$\nexit 0\n')
    cases = tmp_path / "cases"
    cases.mkdir()
    (cases / "a").write_bytes(b"x")
    log = tmp_path / "crash.log"
    log.write_text("nothing\n", encoding="utf-8")
    for name, extra, status in (("r1", [], "not_reproduced"), ("r2", ["--target-arg=--strict"], "still_repro")):
        out = tmp_path / name
        out.mkdir()
        qa_native.main(["replay", "--target", str(target), "--cases", str(cases), "--workspace", str(tmp_path),
                        "--artifacts-dir", str(out), *extra])
        (path,) = out.glob("results/*/normalized/replay-result.json")
        (entry,) = json.loads(path.read_text(encoding="utf-8"))["results"]
        assert entry["status"] == status and entry["command"] == " ".join(["tool", *(["--strict"] if extra else []), "a"])
    out = tmp_path / "t1"
    out.mkdir()
    qa_native.main(["triage-log", "--log", str(log), "--binary", str(target), "--input", str(cases / "a"), "--no-gdb",
                    "--target-arg=--strict", "--workspace", str(tmp_path), "--artifacts-dir", str(out)])
    triage = json.loads((out / "results/crash-triage/normalized/crash-triage.json").read_text(encoding="utf-8"))
    assert triage["reproduction"]["status"] == "reproduced"


def _campaign(tmp_path: Path, engine: str, inputs: dict[str, bytes]) -> Path:
    """The state directory of an earlier campaign."""
    folder = tmp_path / f"earlier-{engine}"
    corpus = folder / {"afl": "afl-state/default/queue", "libfuzzer": "libfuzzer-corpus"}[engine]
    corpus.mkdir(parents=True)
    for name, data in inputs.items():
        (corpus / name).write_bytes(data)
    (folder / "campaign-state.json").write_text(
        json.dumps({"engine": engine, "target_sha256": "ab" * 32, "last_job_id": "job-old"}), encoding="utf-8")
    return folder


# Run on one file it is a check of a seed: "boom" crashes it, "slow" hangs it. Run on a folder it is a campaign.
_PICKY = """#!/bin/bash
if [ -f "$1" ]; then
  case "$(cat "$1")" in boom*) echo changed > "$1"; kill -SEGV $$ ;; slow*) exec sleep 30 ;; esac
  exit 0
fi
ls "$1" > "%s"
echo "stat::number_of_executed_units: 7"
"""


def test_a_new_build_starts_from_the_inputs_it_survives(tmp_path, monkeypatch):
    monkeypatch.setattr(qa_tools, "SEED_CHECK_SECONDS", 1)
    seen = tmp_path / "seen"
    target = tmp_path / "picky"
    _exe(target, _PICKY % seen)
    earlier = _campaign(tmp_path, "libfuzzer", {"a": b"good", "b": b"boom", "c": b"slow", "d": b"good", "e": b"fine"})
    before = {p: p.read_bytes() for p in earlier.rglob("*") if p.is_file()}
    state = tmp_path / "state"
    state.mkdir()
    findings: list = []
    camp, status = _fuzz_libfuzzer(tmp_path, "new", target, state_dir=state, from_campaign=earlier, findings=findings)
    assert status == "success" and camp["resumed"] is False and camp["default_seed_used"] is False
    record = camp["from_campaign"]
    assert (record["input_count"], record["used_count"], record["crash_count"], record["hang_count"],
            record["not_checked_count"]) == (4, 2, 1, 1, 0)
    assert (record["target_sha256"], record["last_job_id"]) == ("ab" * 32, "job-old")
    assert seen.read_text(encoding="utf-8").split() == ["campaign-000000-a", "campaign-000003-e"]
    assert [item["reason"] for item in record["rejected"]] == ["crash", "hang"]
    kept = [(tmp_path / "new" / item["file"].replace("evidence", "ev", 1)).read_bytes() for item in record["rejected"]]
    assert kept == [b"boom", b"slow"]  # as they were, although the target wrote to the file it got
    assert [item["rule_id"] for item in findings] == ["campaign-input-crash", "campaign-input-hang"]
    assert {p: p.read_bytes() for p in earlier.rglob("*") if p.is_file()} == before
    schema = json.loads((ROOT / "schemas/fuzz-campaign.schema.json").read_text(encoding="utf-8"))
    Draft7Validator(schema).validate(camp)
    # Later jobs resume the new campaign, and its state still says where it came from.
    camp, _ = _fuzz_libfuzzer(tmp_path, "next", target, state_dir=state, resume=True)
    assert camp["resumed"] is True and camp["from_campaign"] is None
    assert json.loads((state / "campaign-state.json").read_text())["from_campaign"]["last_job_id"] == "job-old"


def test_the_seed_check_ends_and_its_mistakes_are_refused(tmp_path, monkeypatch):
    target = tmp_path / "picky"
    _exe(target, _PICKY % (tmp_path / "seen"))
    earlier = _campaign(tmp_path, "afl", {"id:000000,orig:a": b"good", "id:000001,src:000000": b"boom"})

    def refused(name: str, **options) -> qa_tools.QAToolError:
        with pytest.raises(qa_tools.QAToolError) as caught:
            _fuzz_libfuzzer(tmp_path, name, target, **options)
        return caught.value

    assert refused("same", state_dir=earlier, from_campaign=earlier).code == "BAD_ARGS"
    assert refused("both", state_dir=earlier, resume=True, from_campaign=earlier).code == "BAD_ARGS"
    assert refused("none", from_campaign=tmp_path).code == "CAMPAIGN_MISSING"
    # An AFL++ campaign can feed a libFuzzer target.
    ran, _ = _fuzz_libfuzzer(tmp_path, "other", target, from_campaign=earlier)
    assert ran["from_campaign"]["engine"] == "afl" and ran["from_campaign"]["used_count"] == 1
    # A stopped job starts no campaign from half of the inputs.
    stop = threading.Event()
    stop.set()
    state = tmp_path / "state"
    state.mkdir()
    camp, status = _fuzz_libfuzzer(tmp_path, "stopped", target, from_campaign=earlier, cancel_event=stop, state_dir=state)
    assert status == "success" and camp["cancelled"] and camp["from_campaign"]["not_checked_count"] == 2
    assert set(camp) == set(ran) and camp["built_target"] is None
    assert not list(state.iterdir())  # so the same command can start again
    queue = earlier / "afl-state/default/queue"
    queue.rename(tmp_path / "elsewhere")
    queue.symlink_to(tmp_path / "elsewhere")
    assert refused("link", from_campaign=earlier).code == "SYMLINK_REJECTED"


@pytest.mark.parametrize("script, expected", [
    ("echo 'x.c:1:2: runtime error: signed integer overflow'; exit 0", ""),
    ("exit 77", "crash"),
    ("kill -ABRT $$", "crash"),
    ("sleep 30", "hang"),
])
def test_a_seed_is_judged_as_libfuzzer_would(tmp_path, script, expected):
    target = tmp_path / "target"
    _exe(target, f"#!/bin/bash\n{script}\n")
    assert qa_tools._check_seed([str(target)], tmp_path, qa_tools.clean_env(tmp_path), 1) == expected


def test_a_seed_that_hangs_leaves_no_process(tmp_path):
    target = tmp_path / "wrapper"
    _exe(target, f"#!/bin/bash\nsleep 60 & echo $! > {tmp_path}/pid\nwait\n")
    assert qa_tools._check_seed([str(target)], tmp_path, qa_tools.clean_env(tmp_path), 1) == "hang"
    status = Path("/proc") / (tmp_path / "pid").read_text().strip() / "status"
    for _ in range(50):
        try:
            if "State:\tZ" in status.read_text():
                break
        except (FileNotFoundError, ProcessLookupError):  # It is gone, perhaps between opening and reading.
            break
        time.sleep(0.1)
    else:
        pytest.fail("the child of the wrapper still runs")


def test_a_build_that_crashes_on_every_old_input_is_reported(tmp_path, monkeypatch):
    monkeypatch.setenv("JOB_ID", "regression")
    target = tmp_path / "broken"
    _exe(target, "#!/bin/bash\nkill -SEGV $$\n")
    earlier = _campaign(tmp_path, "libfuzzer", {"a": b"one", "b": b"two"})
    out = tmp_path / "out"
    out.mkdir()
    assert qa_native.main(["fuzz", "--engine", "libfuzzer", "--target", str(target), "--from-campaign", str(earlier),
                           "--workspace", str(tmp_path), "--artifacts-dir", str(out)]) == 1
    report = jobs.report(out / "job-report.json")
    assert report["error_code"] == "EMPTY_CORPUS" and "2 crash this target" in report["message"]
    result = json.loads((out / "results/fuzzing/tool-result.json").read_text(encoding="utf-8"))
    assert [item["rule_id"] for item in result["findings"]] == ["campaign-input-crash"] * 2
    assert result["summary"]["high"] == 2 and list(out.glob("results/fuzzing/normalized/*.sarif"))


def test_a_stop_during_the_seed_check_is_a_clean_end(tmp_path, monkeypatch):
    monkeypatch.setenv("JOB_ID", "stopped")
    target = tmp_path / "target"
    # The first input makes the job's own supervisor stop it.
    _exe(target, "#!/bin/bash\nkill -TERM $PPID\nsleep 0.2\nexit 0\n")
    earlier = _campaign(tmp_path, "libfuzzer", {"a": b"one", "b": b"two"})
    out, beats = tmp_path / "out", tmp_path / "beats.jsonl"
    out.mkdir()
    assert qa_native.main(["fuzz", "--engine", "libfuzzer", "--target", str(target), "--from-campaign", str(earlier),
                           "--heartbeat-file", str(beats), "--workspace", str(tmp_path),
                           "--artifacts-dir", str(out)]) == 0
    report = jobs.report(out / "job-report.json")
    assert (report["status"], report["cancelled"], report["stop_reason"]) == ("success", True, "cancelled")
    camp = json.loads((out / "results/fuzzing/normalized/fuzz-campaign.json").read_text(encoding="utf-8"))
    assert camp == report["campaign"] and camp["exec_count"] == 0 and "did not start" in camp["limitations"][0]
    schema = json.loads((ROOT / "schemas/fuzz-campaign.schema.json").read_text(encoding="utf-8"))
    Draft7Validator(schema).validate(camp)
    assert jobs.beats(beats)[-1]["state"] == "cancelled"
    assert (out / "manifest.json").is_file()


@pytest.mark.parametrize("stopped", [True, False])
def test_the_seed_check_keeps_the_binary_it_built(tmp_path, monkeypatch, stopped):
    def build(spec, source_path, work_dir, env, log_stream, cancel_event):
        binary = work_dir / "libfuzzer_target"
        _exe(binary, "#!/bin/bash\nkill -SEGV $$\n")
        return binary

    monkeypatch.setattr(qa_tools, "_build_fuzz_target", build)
    source = tmp_path / "harness.c"
    source.write_text("int x;\n", encoding="utf-8")
    stop = threading.Event()
    options = {"build_source": source, "cancel_event": stop, "allow_default_seed": False,
               "from_campaign": _campaign(tmp_path, "libfuzzer", {"a": b"one"})}
    kept = tmp_path / "job/ev/target/libfuzzer_target"
    if stopped:
        stop.set()
        camp, _ = _fuzz_libfuzzer(tmp_path, "job", None, **options)
        assert camp["built_target"] == kept.as_posix()
        assert qa_tools.hash_regular_file(kept) == camp["target_sha256"]
    else:
        # Every input crashes the new build, so its findings need the binary.
        with pytest.raises(qa_tools.QAToolError, match="can be a seed"):
            _fuzz_libfuzzer(tmp_path, "job", None, **options)
        assert kept.is_file()


@pytest.mark.parametrize("script", [True, False])
@pytest.mark.parametrize("name, argument, temporary, special", [
    ("target", "it's", "tmp", True), ("t$(touch x)", "-v", "tmp", True), ("target", "-v", "my tmp", True),
    ("jos\u00e9~1", "a b", "tmp", False),
])
def test_minimise_refuses_shell_characters_only_for_a_script(
    tmp_path, monkeypatch, script, name, argument, temporary, special
):
    (tmp_path / temporary).mkdir()
    monkeypatch.setattr(qa_tools.tempfile, "tempdir", str(tmp_path / temporary))
    target = tmp_path / name
    _exe(target, "#!/bin/bash\nexit 0\n")
    source = tmp_path / "corpus"
    source.mkdir()
    (source / "a").write_bytes(b"one")
    cmin = tmp_path / "afl-cmin"
    if script:
        _exe(cmin, "#!/bin/sh\nexit 0\n")
    monkeypatch.setattr(qa_tools.shutil, "which", lambda _name: str(cmin) if script else "/bin/echo")
    raw = tmp_path / "raw"
    raw.mkdir()
    with (tmp_path / "log").open("w", encoding="utf-8") as log_stream, pytest.raises(qa_tools.QAToolError) as caught:
        qa_tools.manage_fixtures("minimise", [source], tmp_path / "kept", target_path=target, target_args=[argument],
                                 raw_dir=raw, normalized_dir=tmp_path / "norm", report_dir=tmp_path / "rep",
                                 log_stream=log_stream)
    assert caught.value.code == ("BAD_ARGS" if script and special else "EMPTY_OUTPUT")
    if not script:  # echo stands in for the C program and prints what it was given
        assert f"{target} {argument} @@" in (raw / "afl-cmin.log").read_text(encoding="utf-8")


def test_minimise_names_its_option_when_the_time_is_up(tmp_path, monkeypatch):
    target, cmin = tmp_path / "target", tmp_path / "afl-cmin"
    _exe(target, "#!/bin/bash\nexit 0\n")
    _exe(cmin, "#!/bin/sh\nexec sleep 30\n")
    source = tmp_path / "corpus"
    source.mkdir()
    (source / "a").write_bytes(b"one")
    monkeypatch.setattr(qa_tools.shutil, "which", lambda _name: str(cmin))
    with (tmp_path / "log").open("w", encoding="utf-8") as log_stream, pytest.raises(qa_tools.QAToolError) as caught:
        qa_tools.manage_fixtures("minimise", [source], tmp_path / "kept", target_path=target, timeout_seconds=1,
                                 raw_dir=tmp_path / "raw", normalized_dir=tmp_path / "norm",
                                 report_dir=tmp_path / "rep", log_stream=log_stream)
    assert caught.value.code == "AFL_CMIN_FAILED" and "in 1 seconds" in str(caught.value) and "--timeout SECONDS" in str(caught.value)


def test_a_stopped_replay_ends_the_input_that_runs_and_keeps_the_others(tmp_path):
    target, cases = tmp_path / "target", tmp_path / "cases"
    _exe(target, '#!/bin/bash\n[[ $1 == *slow ]] && exec sleep 60\nexit 0\n')
    cases.mkdir()
    for name in ("a-fast", "b-slow", "c-fast"):
        (cases / name).write_bytes(b"x")
    cancel = threading.Event()
    timer = threading.Timer(2.0, cancel.set)
    timer.start()
    began = time.monotonic()
    with (tmp_path / "log").open("w", encoding="utf-8") as log_stream:
        result, _ = qa_tools.replay_cases(
            target, cases, timeout_seconds=10**7, raw_dir=tmp_path / "raw",
            evidence_dir=tmp_path / "ev", normalized_dir=tmp_path / "norm", report_dir=tmp_path / "rep",
            log_stream=log_stream, cancel_event=cancel)
    timer.join()
    assert time.monotonic() - began < 20
    assert result["cancelled"] is True and [item["input"] for item in result["results"]] == ["a-fast"]


def test_a_stopped_compile_ends(tmp_path, monkeypatch):
    clang = tmp_path / "bin/clang"
    clang.parent.mkdir()
    _exe(clang, "#!/bin/bash\nexec sleep 60\n")
    source = tmp_path / "x.c"
    source.write_text("int a;\n")
    cancel = threading.Event()
    cancel.set()
    env = {**os.environ, "PATH": f"{clang.parent}:{os.environ['PATH']}"}
    monkeypatch.setenv("PATH", env["PATH"])
    began = time.monotonic()
    with (tmp_path / "log").open("w", encoding="utf-8") as log_stream, pytest.raises(qa_tools.QAToolError) as caught:
        qa_tools._build_fuzz_target(qa_tools.get_engine_spec("libfuzzer"), source, tmp_path, env, log_stream, cancel)
    assert caught.value.code == "CANCELLED" and time.monotonic() - began < 20


def test_a_campaign_stopped_while_its_target_compiles_has_its_record(tmp_path, monkeypatch):
    clang = tmp_path / "bin/clang"
    clang.parent.mkdir()
    _exe(clang, "#!/bin/bash\nexec sleep 60\n")
    monkeypatch.setenv("PATH", f"{clang.parent}:{os.environ['PATH']}")
    source = tmp_path / "x.c"
    source.write_text("int a;\n")
    stop = threading.Event()
    stop.set()
    camp, status = _fuzz_libfuzzer(tmp_path, "compile", None, build_source=source, cancel_event=stop)
    assert (status, camp["cancelled"], camp["stop_reason"], camp["target"]) == ("success", True, "cancelled", "x.c")
    assert camp["limitations"] == ["The job was stopped while it compiled x.c, so the engine did not start."]
    schema = json.loads((Path(__file__).parents[1] / "schemas/fuzz-campaign.schema.json").read_text())
    Draft7Validator(schema).validate(camp)


def test_a_campaign_stopped_before_its_engine_starts_is_cancelled(tmp_path):
    target = tmp_path / "target"
    _exe(target, "#!/bin/bash\nexit 0\n")
    stop = threading.Event()
    stop.set()
    camp, status = _fuzz_libfuzzer(tmp_path, "early", target, cancel_event=stop)
    assert (status, camp["cancelled"], camp["stop_reason"]) == ("success", True, "cancelled")


def test_a_stopped_compile_ends_the_programs_that_it_started(tmp_path):
    seen = tmp_path / "seen"
    code = f"(while :; do echo x >> {seen}; sleep 0.05; done) & wait"

    def stop():
        if seen.exists():
            raise qa_tools.RunStopped

    with pytest.raises(qa_tools.RunStopped):
        qa_tools.run_bounded(["bash", "-c", code], cwd=tmp_path, env=os.environ.copy(), timeout=60,
                             stdout_path=tmp_path / "log", waiting=stop, own_group=True)
    size = seen.stat().st_size
    time.sleep(0.3)
    assert seen.stat().st_size == size


def test_a_log_that_grows_too_large_keeps_its_end(tmp_path, monkeypatch):
    monkeypatch.setattr(qa_tools, "KEPT_LOG_BYTES", 10)
    log = tmp_path / "log"
    with log.open("ab", buffering=0) as writer:
        writer.write(b"a" * 90 + b"0123456789")
        qa_tools.trim_log(log, 100)
        assert log.stat().st_size == 100 and not qa_tools.log_was_trimmed(log)
        writer.write(b"b")
        qa_tools.trim_log(log, 100)
        writer.write(b"later")
    assert log.read_bytes() == qa_tools.LOG_TRIMMED + b"\n123456789blater"
    assert qa_tools.log_was_trimmed(log)
    qa_tools.trim_log(tmp_path / "none", 1)


def _replay(tmp_path, code: str, names=("one",), **options):
    target, cases = tmp_path / "target", tmp_path / "cases"
    _exe(target, "#!/bin/bash\n" + code)
    cases.mkdir()
    for name in names:
        (cases / name).write_bytes(b"x")
    with (tmp_path / "log").open("w", encoding="utf-8") as log_stream:
        return qa_tools.replay_cases(
            target, cases, raw_dir=tmp_path / "raw", evidence_dir=tmp_path / "ev", normalized_dir=tmp_path / "norm",
            report_dir=tmp_path / "rep", log_stream=log_stream, **options)


def test_a_replay_keeps_the_start_and_the_end_of_a_long_output(tmp_path):
    code = ("[[ $1 == *quiet ]] && { echo few words; exit 0; }\n"
            "echo first; head -c 30M /dev/zero | tr '\\0' a; echo; echo last\necho short >&2\n")
    result, status = _replay(tmp_path, code, ("loud", "quiet"))
    loud, quiet = result["results"]
    log = tmp_path / "raw/case-0001.stdout.log"
    written = 30 * 2**20 + len("first\n\nlast\n")
    assert loud["output_cut"] == [{"file": "raw/case-0001.stdout.log", "size_bytes": written, "kept_bytes": log.stat().st_size}]
    text = log.read_bytes()
    assert text.startswith(b"first\naaa") and text.endswith(b"a\nlast\n")
    left_out = int(re.search(rb"\n\[SPT left out (\d+) bytes here\. --max-output-mb says how much is kept\]\n", text)[1])
    assert written - left_out == 20 * 2**20 and len(text) < 20 * 2**20 + 200
    # What fits stays as it was written.
    assert (tmp_path / "raw/case-0001.stderr.log").read_text() == "short\n" and quiet["output_cut"] == []
    assert (result["output_cut_count"], result["max_output_mb"], status) == (1, 20, "success")
    assert "- Output shortened: of 1 input, only the start and the end are kept" in (tmp_path / "rep/replay-summary.md").read_text()
    assert [(one["code"], one["count"]) for one in job_answers.replay_gaps(result)] == [("OUTPUT_SHORTENED", 1)]


def test_a_replay_can_end_after_some_inputs_that_take_too_long(tmp_path):
    """An endless loop shows with many inputs, and each takes the whole time limit."""
    code = "[[ $1 == *slow* ]] && sleep 30\nexit 0\n"
    result, status = _replay(tmp_path, code, ("1-good", "2-slow", "3-slow", "4-slow", "5-good"), timeout_seconds=1, max_timeouts=2)
    assert [row["input"] for row in result["results"]] == ["1-good", "2-slow", "3-slow"] and status == "failure"
    assert [result[name] for name in ("timeout_count", "not_run_count", "not_reproduced_count", "cancelled")] == [2, 2, 1, False]
    summary = (tmp_path / "rep/replay-summary.md").read_text()
    assert "- Not tried: 2, because 2 inputs before them did not finish in time" in summary and "Ctrl+C" not in summary
    told = {one["code"]: one for one in job_answers.replay_gaps(result)}
    assert set(told) == {"INPUTS_NOT_RUN", "INPUTS_TIMED_OUT"} and told["INPUTS_NOT_RUN"]["message"].startswith("These inputs were not tried")


def test_an_input_that_ends_later_than_the_fuzzer_allows_is_too_slow(tmp_path):
    """The fuzzer had allowed 1 second and the replay 15. So an input that took three seconds, as before, ended in time and looked repaired."""
    code, findings = "case ${1##*/} in *late) sleep 1.4;; *never) sleep 30;; esac\nexit 0\n", []
    result, status = _replay(tmp_path, code, ("1-good", "2-late", "3-never", "4-crash-1-late", "crash-late"), timeout_seconds=3, slow_after=1.0, findings=findings)
    assert [(row["timeout"], row["outcome_reason"], row["runs"]) for row in result["results"]] == [
        (False, "clean_exit", 1), (True, "timeout", 2), (True, "timeout", 1), (False, "clean_exit", 1), (False, "clean_exit", 1)]
    took = result["results"][1]["took_seconds"]
    assert 1.4 <= took < 3 and [row["took_seconds"] for row in result["results"]] == [None, took, None, None, None]
    assert (status, result["timeout_count"], result["slow_after_seconds"], result["timeout_seconds"]) == ("failure", 2, 1.0, 3)
    late, never = findings
    assert late["input_time"] == {"allowed_seconds": 1.0, "took_seconds": took} and never["input_time"] == {"allowed_seconds": 1.0, "waited_seconds": 3}
    assert late["message"].startswith(f"The run on the input 2-late did not finish in 1 second. With more time it ended after {took:g} seconds. Its output is in")
    assert never["message"].startswith("The run on the input 3-never did not finish in 3 seconds. Its output is in")
    assert f"- Did not finish in 1 s: 2, of which 1 ended later, after {took:g} s\n" in (tmp_path / "rep/replay-summary.md").read_text()


def test_one_slow_run_can_be_a_busy_machine(tmp_path):
    findings = []
    result, status = _replay(tmp_path, "[[ -e $0.ran ]] && exit 0\ntouch $0.ran; sleep 1.2\n", slow_after=1.0, findings=findings)
    (row,) = result["results"]
    assert (status, row["status"], row["runs"], row["took_seconds"], findings) == ("success", "not_reproduced", 2, None, [])


def test_a_replay_waits_as_long_as_the_fuzzer_did(tmp_path):
    result, status = _replay(tmp_path, "sleep 1.4\n", timeout_seconds=1, slow_after=1.8)
    assert (status, result["timeout_seconds"], result["results"][0]["runs"]) == ("success", 2, 1)


def test_valgrind_can_not_say_what_was_too_slow_for_the_fuzzer(tmp_path):
    with pytest.raises(qa_tools.QAToolError, match="Valgrind makes every program many times slower") as caught:
        _replay(tmp_path, "exit 0\n", slow_after=1.0, use_valgrind=True)
    assert caught.value.code == "SLOW_AFTER_NOT_POSSIBLE"


def test_an_input_that_crashes_late_is_a_crash(tmp_path):
    result, status = _replay(tmp_path, "sleep 1.2; kill -SEGV $$\n", timeout_seconds=3, slow_after=1.0)
    (row,) = result["results"]
    assert (status, row["status"], row["runs"], row["took_seconds"]) == ("failure", "still_repro", 1, None)


@pytest.mark.parametrize("limit", [0, 3])
def test_a_replay_without_a_reason_to_end_tries_all(tmp_path, limit):
    result, _ = _replay(tmp_path, "[[ $1 == *slow* ]] && sleep 30\nexit 0\n", ("1-slow", "2-slow", "3-good"), timeout_seconds=1, max_timeouts=limit)
    assert (result["timeout_count"], result["not_run_count"], result["cancelled"]) == (2, 0, False)


def test_a_replay_can_keep_everything(tmp_path):
    result, _ = _replay(tmp_path, "head -c 30M /dev/zero\n", max_output_mb=0)
    assert (tmp_path / "raw/case-0001.stdout.log").stat().st_size == 30 * 2**20
    assert result["output_cut_count"] == 0 and result["max_output_mb"] is None and not job_answers.replay_gaps(result)


@pytest.mark.parametrize("limit", [-1, 1, 17])
def test_a_limit_that_would_lose_a_crash_report_is_refused(tmp_path, limit):
    with pytest.raises(qa_tools.QAToolError, match="at least 18") as caught:
        _replay(tmp_path, "exit 0\n", max_output_mb=limit)
    assert caught.value.code == "BAD_MAX_OUTPUT"


REPORT = Path(__file__).parent / "fixtures/crash-logs/logs/gcc-pie.txt"


@pytest.mark.parametrize("before, after, limit", [
    (40 * 2**20, 0, 20),
    # At the least limit too: a report that ends just before the part that is left out, while the program goes on printing.
    (int(15.9 * 2**20), 60 * 2**20, 18),
])
def test_a_crash_after_a_long_output_is_still_named(tmp_path, before, after, limit):
    result, _ = _replay(tmp_path, f"head -c {before} /dev/zero | tr '\\0' a >&2; echo >&2; cat {shlex.quote(str(REPORT))} >&2\n"
                                  f"head -c {after} /dev/zero | tr '\\0' b >&2; sleep 1.5; kill -ABRT $$\n", max_output_mb=limit)
    (one,) = result["results"]
    assert one["status"] == "still_repro" and one["crash_key"]["kind"] == "bad-access" and one["output_cut"]
    again = crash_report.read_report(tmp_path / "raw/case-0001.stderr.log")
    assert again["crash_key"] == one["crash_key"]


def test_the_output_of_a_control_is_cut_too(tmp_path):
    good = tmp_path / "good/one"
    good.parent.mkdir()
    good.write_bytes(b"x")
    code = f"[[ $1 == {good} ]] && head -c 30M /dev/zero\nexit $STATUS\n"
    result, _ = _replay(tmp_path, code.replace("$STATUS", "0"), control_path=good)
    # The case has the same name, but printed nothing.
    assert result["results"][0]["output_cut"] == [] and result["output_cut_count"] == 1
    assert [log["file"] for log in result["control_output_cut"]] == ["raw/control.stdout.log"]
    again = tmp_path / "again"
    again.mkdir()
    with pytest.raises(qa_tools.QAToolError) as caught:
        _replay(again, code.replace("$STATUS", "3"), control_path=good)
    assert caught.value.code == "CONTROL_FAILED" and b"[SPT left out" in (again / "raw/control.stdout.log").read_bytes()


def test_a_process_that_is_left_over_goes_on_at_the_end_of_the_cut_file(tmp_path):
    _replay(tmp_path, "head -c 30M /dev/zero | tr '\\0' a\n(sleep 1; echo late) &\n")
    time.sleep(1.5)
    text = (tmp_path / "raw/case-0001.stdout.log").read_bytes()
    assert text.endswith(b"alate\n") and b"\0" not in text and len(text) < 21 * 2**20


def test_the_middle_of_a_growing_output_takes_no_space(tmp_path):
    log = tmp_path / "log"
    with log.open("wb") as writer:
        writer.write(b"first" + b"a" * 8_000_000 + b"last")
        writer.flush()
        os.fsync(writer.fileno())
        used = log.stat().st_blocks
        qa_tools.free_middle(log, 1_000_000)
        if log.stat().st_blocks == used:
            pytest.skip("this file system can't free a part of a file")
        writer.write(b"later")
    text = log.read_bytes()
    assert log.stat().st_blocks * 512 < 1_100_000 and len(text) == 8_000_014
    assert text.startswith(b"first" + b"a" * 800_000) and text.endswith(b"a" * 100_000 + b"lastlater")
    assert qa_tools.cut_output(log, 1_000_000) == 8_000_014 and b"\0" not in log.read_bytes()
    qa_tools.free_middle(tmp_path / "none", 1)


def afl_status(number: int, second: int) -> bytes:
    """A status line as AFL++ prints it, with its colors."""
    days, minutes = second // 86400, second // 60
    return (b"\x1b[1;94m[*] \x1b[0mFuzzing test case #%d (9 total, \x1b[0;31m2 crashes saved\x1b[0m, state: in progress, mode=explore, "
            b"map=5, ascii=0, run_time=%d:%02d:%02d:%02d, cvg=1.00%%)...\x1b[0m\n"
            % (number, days, minutes // 60 % 24, minutes % 60, second % 60))


def test_an_afl_log_keeps_one_status_line_a_minute_and_all_others(tmp_path):
    log = tmp_path / "afl.log"
    begin, cycle, warning = b"[+] Loaded a total of 8 seeds.\n", b"[*] Entering queue cycle 2\n", b"[!] WARNING: a slow input\n"
    head = qa_tools.AFL_LOG_THINNED + b"\n"
    with log.open("ab", buffering=0) as writer:
        writer.write(begin + afl_status(1, 0) + afl_status(2, 5))
        qa_tools.thin_afl_log(log)  # the first of the minute and the last one of all
        assert log.read_bytes() == begin + afl_status(1, 0) + afl_status(2, 5)
        # Other lines stay where they are, also between lines that go.
        writer.write(cycle + afl_status(3, 59) + warning + afl_status(4, 60) + afl_status(5, 61) + afl_status(6, 62) + b"[*] Fuz")
        qa_tools.thin_afl_log(log)
        kept = head + begin + afl_status(1, 0) + cycle + warning + afl_status(4, 60) + afl_status(6, 62)
        assert log.read_bytes() == kept + b"[*] Fuz"
        # AFL++ goes on in the same file, and a day later the same minute of the hour is another one.
        writer.write(b"zing on\n" + afl_status(7, 63) + afl_status(8, 86460))
        qa_tools.thin_afl_log(log)
    after = log.read_bytes()
    assert after == kept.replace(afl_status(6, 62), b"") + b"[*] Fuzzing on\n" + afl_status(8, 86460)
    qa_tools.thin_afl_log(log)
    assert log.read_bytes() == after and qa_tools.afl_started_fuzzing(log) and not qa_tools.log_was_trimmed(log)
    qa_tools.thin_afl_log(tmp_path / "none")


def test_an_afl_log_keeps_what_the_target_printed_and_how_each_start_ended(tmp_path):
    log = tmp_path / "afl.log"
    import fuzz_cores

    again = f"{fuzz_cores.AGAIN}\n".encode()
    # With AFL_DEBUG_CHILD the target's output is in the log, and can end without a new line.
    mixed = afl_status(1, 1) + b"n=5" + afl_status(2, 2) + b"n=6" + afl_status(3, 3)
    log.write_bytes(mixed + afl_status(4, 4) + afl_status(5, 5) + again + afl_status(6, 6) + afl_status(7, 7) + afl_status(8, 8))
    qa_tools.thin_afl_log(log)
    assert log.read_bytes() == (
        qa_tools.AFL_LOG_THINNED + b"\n" + mixed + afl_status(5, 5) + again + afl_status(6, 6) + afl_status(8, 8))


def test_a_stopped_minimise_ends(tmp_path, monkeypatch):
    target, cmin = tmp_path / "target", tmp_path / "afl-cmin"
    _exe(target, "#!/bin/bash\nexit 0\n")
    _exe(cmin, "#!/bin/sh\nexec sleep 60\n")
    source = tmp_path / "corpus"
    source.mkdir()
    (source / "a").write_bytes(b"one")
    monkeypatch.setattr(qa_tools.shutil, "which", lambda _name: str(cmin))
    cancel = threading.Event()
    cancel.set()
    began = time.monotonic()
    with (tmp_path / "log").open("w", encoding="utf-8") as log_stream, pytest.raises(qa_tools.QAToolError) as caught:
        qa_tools.manage_fixtures("minimise", [source], tmp_path / "kept", target_path=target, cancel_event=cancel,
                                 raw_dir=tmp_path / "raw", normalized_dir=tmp_path / "norm",
                                 report_dir=tmp_path / "rep", log_stream=log_stream)
    assert caught.value.code == "CANCELLED" and time.monotonic() - began < 20


def test_a_campaign_without_a_time_runs_until_it_is_stopped_and_can_go_on(tmp_path):
    target = tmp_path / "endless"
    _exe(target, "#!/bin/bash\n"
                 'printf "%s\\n" "$@" > "$(dirname "$0")/args"\n'
                 "echo found > \"$1/new-input-$$\"\n"
                 "trap 'echo \"stat::number_of_executed_units: 500\"; exit 0' USR1\n"
                 "while :; do sleep 0.1; done\n")
    state = tmp_path / "state"
    for job, resume in (("one", False), ("two", True)):
        cancel = threading.Event()
        threading.Timer(2.0, cancel.set).start()
        camp, status = _fuzz_libfuzzer(tmp_path, job, target, state_dir=state, resume=resume, cancel_event=cancel, timeout_seconds=0)
        assert (status, camp["cancelled"], camp["ended_early"], camp["planned_seconds"]) == ("success", True, False, 0)
        assert "-max_total_time=0" in (tmp_path / "args").read_text().split()
    # The second job has the input that the first one found.
    assert len(list((state / "libfuzzer-corpus").glob("new-input-*"))) == 2 and camp["resumed"] is True
    summaries = [path.read_text() for path in tmp_path.rglob("fuzz-summary.md")]
    assert summaries and all("- Stopped by Ctrl+C or a stop signal, after 0:0" in text and " of 0" not in text for text in summaries)


@pytest.mark.parametrize("engine", ["afl", "libfuzzer"])
def test_a_campaign_has_no_longest_time(tmp_path, engine):
    def refused(seconds):
        with (tmp_path / "log").open("w", encoding="utf-8") as log_stream, pytest.raises(qa_tools.QAToolError) as caught:
            qa_tools.run_fuzz_native(
                engine, target_path=tmp_path / "none", build_source=None, corpus_dir=None, allow_default_seed=True,
                timeout_seconds=seconds, max_runs=None, raw_dir=tmp_path / "raw", evidence_dir=tmp_path / "ev",
                normalized_dir=tmp_path / "norm", report_dir=tmp_path / "rep", log_stream=log_stream)
        return caught.value.code
    assert refused(0) == refused(60 * 24 * 3600) == "TARGET_MISSING"
    assert refused(-1) == "BAD_TIMEOUT"


def test_a_fault_in_the_findings_of_a_failed_job_keeps_its_report(tmp_path, monkeypatch):
    monkeypatch.setenv("JOB_ID", "fault")

    def broken(*_args):
        raise OSError("no space")

    monkeypatch.setattr(qa_native, "_add_findings", broken)
    target = tmp_path / "broken"
    _exe(target, "#!/bin/bash\nkill -SEGV $$\n")
    earlier = _campaign(tmp_path, "libfuzzer", {"a": b"one"})
    out = tmp_path / "out"
    out.mkdir()
    assert qa_native.main(["fuzz", "--engine", "libfuzzer", "--target", str(target), "--from-campaign", str(earlier),
                           "--workspace", str(tmp_path), "--artifacts-dir", str(out)]) == 1
    report = jobs.report(out / "job-report.json")
    assert report["error_code"] == "EMPTY_CORPUS" and "findings could not be written" in report["message"]


def test_a_crash_that_is_writing_its_core_dump_is_no_timeout(tmp_path, monkeypatch):
    target = tmp_path / "target"
    _exe(target, "#!/bin/bash\nsleep 1.5\nkill -SEGV $$\n")
    run = {"cwd": tmp_path, "env": qa_tools.clean_env(tmp_path), "stdout_path": tmp_path / "out"}
    assert qa_tools.run_bounded([str(target)], timeout=1, **run) == (124, True, "")
    # Linux marks a crashed process so while a program of the host reads its core dump.
    monkeypatch.setattr(qa_tools, "_dumps_core", lambda _pid: True)
    assert qa_tools.run_bounded([str(target)], timeout=1, **run) == (-signal.SIGSEGV, False, "SIGSEGV")
    assert qa_tools._check_seed([str(target)], tmp_path, run["env"], 1) == "crash"
    monkeypatch.setattr(qa_tools, "CORE_DUMP_SECONDS", 0.1)
    assert qa_tools.run_bounded([str(target)], timeout=1, **run) == (124, True, "")


@pytest.mark.parametrize("hard, expected", [(resource.RLIM_INFINITY, "1 1"), (0, "0 0")])
def test_the_command_turns_core_dumps_off_for_its_target(tmp_path, hard, expected):
    # Core dumps that go to a program are off with a limit of 1 only, not with 0.
    if hard and resource.getrlimit(resource.RLIMIT_CORE)[1] != hard:
        pytest.skip("the hard core limit is lowered here")
    target = tmp_path / "target"
    _exe(target, '#!/usr/bin/env python3\nimport os, resource\n'
                 'print(*resource.getrlimit(resource.RLIMIT_CORE), os.environ["ASAN_OPTIONS"])\n')
    (tmp_path / "cases").mkdir()
    (tmp_path / "cases/a").write_bytes(b"one")
    (tmp_path / "out").mkdir()
    done = subprocess.run(
        [sys.executable, str(ROOT / "commands/qa_native.py"), "replay", "--target", "target", "--cases", "cases",
         "--workspace", str(tmp_path), "--artifacts-dir", str(tmp_path / "out")],
        env={**os.environ, "JOB_ID": "limit"}, capture_output=True, text=True, timeout=60, check=False,
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, hard)),
    )
    assert done.returncode == 0, done.stdout + done.stderr
    printed = (tmp_path / "out/results/replay-runner/raw/case-0001.stdout.log").read_text(encoding="utf-8")
    assert printed.startswith(expected + " ") and "disable_coredump=0" in printed


@pytest.mark.parametrize("full", ["job-report.json", "manifest.json", "early", "before its last state", None])
def test_a_job_that_cannot_keep_its_report_never_says_that_it_ended_well(tmp_path, monkeypatch, full):
    latest, lines, real, seen = tmp_path / "heartbeat.json", tmp_path / "lines", qa_tools.write_json_atomic, []

    def write(path, payload):
        if Path(path).name == full:
            raise OSError(28, "No space left on device")
        real(path, payload)
        if Path(path) == latest:
            seen.append(json.loads(latest.read_text())["status"])

    monkeypatch.setattr(qa_tools, "write_json_atomic", write)
    if full == "manifest.json":
        monkeypatch.setattr(qa_tools, "emit_manifest", lambda folder, _: write(folder / full, {}))

    def job():
        with qa_tools.Ending() as ending:
            beats = qa_tools.HeartbeatWriter(lines, {}, latest=latest, ending=ending)
            beats.emit(state="running", exec_count=1)
            if full == "before its last state":
                raise OSError(28, "No space left on device")
            beats.emit(state="completed", exec_count=2)
            held = json.loads(latest.read_text())
            assert held["data"]["state"] == "running" and len(lines.read_text().splitlines()) == 1
            if full == "early":
                raise OSError(28, "No space left on device")
            ending.save(tmp_path, {"status": "ok"}, "job")

    if full:
        with pytest.raises(OSError, match="No space"):
            job()
    else:
        job()
    beat, told = json.loads(latest.read_text()), [json.loads(line)["status"] for line in lines.read_text().splitlines()]
    if full:
        assert beat["status"] == "error" and beat["error"]["code"] == "REPORT_NOT_WRITTEN" and told[-1] == "error"
        assert not (tmp_path / "job-report.json").exists() and not (tmp_path / "manifest.json").exists()
    else:
        assert beat["status"] == told[-1] == "ok" and beat["data"]["exec_count"] == 2
        assert (tmp_path / "job-report.json").exists() and (tmp_path / "manifest.json").exists()
    assert full != "job-report.json" or "ok" not in seen


def test_a_heartbeat_that_cannot_be_written_at_the_end_does_not_say_running_for_ever(tmp_path, monkeypatch):
    latest, real, full = tmp_path / "heartbeat.json", qa_tools.write_json_atomic, []

    def write(path, payload):
        if full and Path(path) == latest:
            raise OSError(28, "No space left on device")
        real(path, payload)

    monkeypatch.setattr(qa_tools, "write_json_atomic", write)
    with qa_tools.Ending() as ending:
        beats = qa_tools.HeartbeatWriter(None, {}, latest=latest, ending=ending)
        beats.emit(state="completed")
        full.append(True)
        ending.save(tmp_path, {"status": "ok"}, "job")
    assert not latest.exists() and (tmp_path / "job-report.json").exists()


def test_a_last_heartbeat_that_does_not_fit_leaves_none_that_says_ok(tmp_path, monkeypatch):
    latest, real, calls = tmp_path / "heartbeat.json", qa_tools.write_json_atomic, []

    def write(path, payload):
        calls.append(Path(path).name)
        # There is room for an error only once the older file is gone.
        if calls.count("heartbeat.json") > 1 and latest.exists():
            raise OSError(28, "No space left on device")
        real(path, payload)

    monkeypatch.setattr(qa_tools, "write_json_atomic", write)
    with pytest.raises(ValueError, match="later"), qa_tools.Ending() as ending:
        beats = qa_tools.HeartbeatWriter(None, {}, latest=latest, ending=ending)
        beats.emit(state="completed")
        raise ValueError("later")
    assert json.loads(latest.read_text())["error"]["code"] == "REPORT_NOT_WRITTEN"


def test_the_last_heartbeat_is_written_after_a_failure(tmp_path, monkeypatch):
    log, latest, real, full = io.StringIO(), tmp_path / "heartbeat.json", qa_tools.write_json_atomic, []

    def write(path, payload):
        if full:
            raise OSError(28, "No space left on device")
        real(path, payload)

    monkeypatch.setattr(qa_tools, "write_json_atomic", write)
    beats = qa_tools.HeartbeatWriter(None, {}, log, latest=latest)
    beats.emit(state="running", exec_count=1)
    full.append(True)
    beats.emit(state="running", exec_count=2)
    beats.emit(state="running", exec_count=3)
    assert json.loads(latest.read_text())["data"]["exec_count"] == 1
    full.clear()
    beats.emit(state="completed", exec_count=4)
    beat = json.loads(latest.read_text())
    assert beat["data"]["exec_count"] == 4 and beat["status"] == "ok"
    assert log.getvalue().count("could not be written") == 1 and log.getvalue().count("written again") == 1


@pytest.mark.skipif(sys.platform != "linux", reason="the images run on Linux")
def test_nothing_that_a_job_says_waits_for_its_terminal(tmp_path):
    from test_native_screen import full_terminal

    script = """
import sys, time; from pathlib import Path
sys.path.insert(0, sys.argv[1]); import qa_tools
qa_tools.take_screen()
qa_tools.say("first"); qa_tools.say("second", sys.stderr)
(Path(sys.argv[2]) / "a").write_text("a")
qa_tools.emit_manifest(Path(sys.argv[2]), "job")
Path(sys.argv[2] + "/after").write_text("x")
"""
    ours, theirs = full_terminal()
    process = subprocess.Popen([sys.executable, "-c", script, str(ROOT / "commands"), str(tmp_path)], stderr=theirs)
    os.close(theirs)
    try:
        end = time.monotonic() + 10
        while not (tmp_path / "after").is_file() and time.monotonic() < end:
            time.sleep(0.05)
        assert (tmp_path / "after").is_file() and (tmp_path / "manifest.json").is_file()
    finally:
        os.close(ours)
        process.kill()
        process.wait()


def test_a_job_without_stderr_says_nothing_on_stdout(tmp_path):
    run = subprocess.run(["bash", "-c", 'exec "$@" 2>&-', "-", sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import qa_tools; "
                          "qa_tools.take_screen(); qa_tools.campaign_progress(); qa_tools.say('a line'); qa_tools.give_screen(); print('works')", str(ROOT / "commands")],
                         capture_output=True, text=True, timeout=60, check=False)
    assert (run.returncode, run.stdout) == (0, "works\n")


def test_the_json_line_stays_whole_and_after_what_was_said():
    """With 2>&1, a program finds the report in the one line that starts with a brace."""
    script = """
import sys; from pathlib import Path
sys.path.insert(0, sys.argv[1]); import qa_tools
qa_tools.take_screen()
for number in range(200): qa_tools.say(f"line {number}")
qa_tools.print_result({"job_id": "a", "tool": "fuzzing", "stage": "fuzz", "timestamp": "", "exit_code": 0, "status": "success", "long": "x" * 40000}, Path("/none"), "")
"""
    for _ in range(5):
        run = subprocess.run([sys.executable, "-c", script, str(ROOT / "commands")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             timeout=60, check=True)
        lines = run.stdout.splitlines()
        assert lines[:-1] == [f"line {number}" for number in range(200)] and json.loads(lines[-1])["status"] == "ok"
