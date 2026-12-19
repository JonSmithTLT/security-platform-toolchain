"""Offline unit tests for commands/qa_tools.py, qa_native.py, qa_protocol.py, and QA pipelines."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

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
    assert res_empty["fixed_count"] == 0 and res_empty["reproduced_count"] == 0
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
    assert res_mix["fixed_count"] == 1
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
    rows = [json.loads(line) for line in hb.read_text(encoding="utf-8").splitlines()]
    assert [r["state"] for r in rows] == ["running", "completed"]

    sym = tmp_path / "hb_link.jsonl"
    sym.symlink_to(hb)
    with pytest.raises(qa_tools.QAToolError) as exc:
        qa_tools.append_heartbeat(sym, {"state": "bad"})
    assert exc.value.code == "SYMLINK_REJECTED"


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
    nat = json.loads(capsys.readouterr().out)
    assert nat["lifecycle"] == {"graceful_sigterm": True, "state_resume": True, "heartbeat_jsonl": True}
    assert qa_protocol.main(["doctor"]) == 0
    proto = json.loads(capsys.readouterr().out)
    assert proto["lifecycle"] == {"graceful_sigterm": True, "state_resume": True, "heartbeat_jsonl": True}


def test_qa_native_cli_doctor_and_host_triage(tmp_path, monkeypatch, capsys):
    assert qa_native.main(["doctor"]) == 0
    doc = json.loads(capsys.readouterr().out)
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
    report = json.loads((out / "job-report.json").read_text(encoding="utf-8"))
    Draft7Validator(_load_schema("job-report.schema.json")).validate(report)
    assert (out / "manifest.json").is_file()


def test_qa_pipelines_conform_to_schema():
    yaml = pytest.importorskip("yaml")
    schema = _load_schema("pipeline.schema.json")
    validator = Draft7Validator(schema)
    for rel in (
        "examples/pipelines/qa-native-rocky8.yaml",
        "examples/pipelines/qa-protocol-rocky8.yaml",
    ):
        data = yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))
        validator.validate(data)
