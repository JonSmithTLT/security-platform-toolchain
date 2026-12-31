#!/usr/bin/env python3
"""Chain the Rocky Linux 8 images on one planted-bug target, offline, and check every hand-off.

native-rocky8 packages sanitized fixtures of examples/qa/native/campaign_bugs.h, qa-native fuzzes,
triages and replays the same bugs, also in a fuzz build that native-rocky8 compiled and handed over as a
package, and scripts/file_jobs.py validates and converts each job
directory as produced. qa-protocol runs its own built-in target, and its job directory goes through
the same validation. Each image's own qualification checks it against its own contract; this
checks that what one image hands on is what the next one needs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_qa as qa  # noqa: E402  (PLANTED_BUGS, run flags and the manifest check are shared)

ROOT = Path(__file__).resolve().parents[2]
FILE_JOBS = ROOT / "scripts/file_jobs.py"
PLANTED_BUGS = qa.PLANTED_BUGS
ASAN_KEYS = [key for key, bug in PLANTED_BUGS.items() if bug["libfuzzer"] is not None]
PLAIN_CRASH_KEYS = {key for key, bug in PLANTED_BUGS.items() if bug["plain"] == "crash"}
SANITIZERS = ["address", "undefined"]
# What triage names in replay output, from the clang harness or the gcc fixture alike. A fuzz campaign
# keeps ASan's defaults, so there libFuzzer's own signal handler names abort(). Replay and triage's
# reproduction run with ASan's handle_abort=1 (qa_tools.REPLAY_ASAN_OPTIONS), so in their logs ASan
# names it. Every other key is named as in the campaign log.
REPLAY_ABORT_CLASS = ("asan", "ABRT")
REPLAY_CLASS = {key: REPLAY_ABORT_CLASS if key == b"ABR" else bug["libfuzzer"] for key, bug in PLANTED_BUGS.items()}
# Bugs whose top frame is runtime code, not the planted function. Triage's dedup_hash keys on that
# frame line as printed. DFR's names the binary, so it changes with the binary's path (fuzz runs it
# from /tmp, replay from the saved copy). ABR's replay frame is in libc at a randomised address, so it
# changes on every replay, and its sanitizer and crash type differ from the fuzz log's (REPLAY_CLASS).
# So dedup_hash is recorded for them, not asserted. crash_key is required to be equal for every bug.
RUNTIME_TOP_FRAME_KEYS = {b"DFR", b"ABR"}
AFL_SECONDS = qa.PLANTED_AFL_SECONDS
# The two keys whose bugs change places in the "swapped" fixture: an input that crashes it finds the other bug.
SWAPPED_KEYS = (b"HOF", b"UAF")
# UBSan reports this overflow and the program goes on, so the campaign ends without a crash.
RUNTIME_ERROR_TARGET = """#include <limits.h>
#include <stddef.h>
#include <stdint.h>

static volatile int spt_total;

__attribute__((noinline)) static void spt_add(int step) {
    spt_total = spt_total + step;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    spt_total = INT_MAX;
    if (size > 0) {
        spt_add(data[0] + 1);
    }
    return 0;
}
"""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise SystemExit(f"Chain qualification failed: {reason}")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path: Path):
    return json.loads(path.read_bytes())


def amalgamate(fixed: bool, swapped: bool = False) -> bytes:
    """campaign_file.c with campaign_bugs.h inlined: package-fixture builds one harness.c, with no -D.
    With swapped, each of the two SWAPPED_KEYS reaches the bug of the other."""
    header = (qa.EXAMPLES_NATIVE / "campaign_bugs.h").read_text(encoding="utf-8")
    main = (qa.EXAMPLES_NATIVE / "campaign_file.c").read_text(encoding="utf-8")
    include = '#include "campaign_bugs.h"\n'
    require(main.count(include) == 1, "campaign_file.c no longer includes campaign_bugs.h once")
    if swapped:
        first, second = (f"SPT_FIRE({qa.PLANTED_FUNCTIONS[key]}())" for key in SWAPPED_KEYS)
        require(header.count(first) == header.count(second) == 1, "campaign_bugs.h no longer fires each bug once")
        header = header.replace(first, "SPT_FIRE(other)").replace(second, first).replace("SPT_FIRE(other)", second)
    prefix = '#pragma GCC diagnostic ignored "-Wunused-function"\n'
    if fixed:
        prefix += "#define SPT_FIXED 1\n"
    return (prefix + main.replace(include, header + "\n")).encode()


class Chain:
    def __init__(self, engine: str, out_root: Path):
        self.engine = engine
        self.out_root = out_root
        self.jobs: list[dict] = []

    def run(self, name: str, image: str, mounts: list[str], args: list[str], *, tool: str,
            expect_exit: int = 0, expect_status: str = "success", timeout: int = 180) -> tuple[Path, dict]:
        job_id = f"chain-{name}-{uuid.uuid4().hex[:10]}"
        out = self.out_root / name
        out.mkdir(mode=0o700)
        print(f"Running {name}", flush=True)
        cmd = qa._base_cmd(self.engine, image, [*mounts, "-v", f"{out}:/artifacts:rw,Z"], job_id) + args
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout)
        # The receipt a recipient would get from the producer, taken before anything else reads the job.
        require(proc.returncode == expect_exit,
                f"{name} exited {proc.returncode}, expected {expect_exit}; "
                f"stderr={proc.stderr.decode('utf-8', 'replace')[-400:]}")
        report = qa.job_files.report(out / "job-report.json")
        require(report["job_id"] == job_id and report["status"] == expect_status and report["exit_code"] == expect_exit,
                f"{name}: job {report['job_id']} status {report['status']} exit {report['exit_code']}")
        qa.verify_artifacts(out, job_id)
        receipt = sha256(out / "manifest.json")
        self.jobs.append({"name": name, "out": out, "job_id": job_id, "tool": tool,
                          "status": expect_status, "manifest_sha256": receipt})
        return out, report

    def file_job(self, command: str, args: list[str]) -> dict:
        artifacts = self.out_root / "file-jobs" / f"{command}-{uuid.uuid4().hex[:10]}"
        artifacts.parent.mkdir(mode=0o700, exist_ok=True)
        proc = subprocess.run([sys.executable, str(FILE_JOBS), command, "--artifacts", str(artifacts), *args],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
        try:
            response = json.loads(proc.stdout)
        except json.JSONDecodeError:
            response = {"status": "unparsed", "stdout": proc.stdout[-400:], "stderr": proc.stderr[-400:]}
        response["exit_code"] = proc.returncode
        receipt = artifacts / "job-report.json"
        response["report"] = qa.job_files.report(receipt) if receipt.is_file() else {}
        return response


def stage_native(chain: Chain, image: str, work: Path, summary: dict) -> dict[str, Path]:
    """S1. Package the planted target as sanitized fixtures (plain, fixed, two bugs swapped) and as the plain default build."""
    fixtures: dict[str, Path] = {}
    report: dict = {}
    for label, template, source in (
        ("sanitized-plain", "unit-sanitized", amalgamate(fixed=False)),
        ("sanitized-fixed", "unit-sanitized", amalgamate(fixed=True)),
        ("sanitized-swapped", "unit-sanitized", amalgamate(fixed=False, swapped=True)),
        ("derived-plain", "unit-derived", amalgamate(fixed=False)),
    ):
        src = work / "native-src" / label
        src.mkdir(mode=0o755, parents=True)
        (src / "harness.c").write_bytes(source)
        name = "spt_chain_" + label.replace("-", "_")
        out, _ = chain.run(
            f"native-{label}", image, ["-v", f"{src}:/workspace:ro,Z"],
            ["package-fixture", "--template", template, "--name", name, "--from-workspace"],
            tool="native-ci",
        )
        manifest = read_json(out / "results/native-ci/normalized/harness-manifest.json")
        expected_sanitizers = SANITIZERS if template == "unit-sanitized" else []
        require(manifest["template"] == template and manifest["status"] == "built"
                and manifest["sanitizers"] == expected_sanitizers,
                f"{label}: harness manifest {manifest['template']} {manifest['status']} {manifest['sanitizers']}")
        dest = work / "stage/native" / label
        dest.mkdir(mode=0o755, parents=True)
        with tarfile.open(out / "results/native-ci/raw/harness-package.tar.gz", "r:gz") as tar:
            tar.extractall(dest, filter="data")
        binary = dest / manifest["binary"]
        require(binary.resolve().is_relative_to(dest.resolve()), f"{label}: binary path {manifest['binary']!r} leaves the package")
        require(binary.is_file() and os.access(binary, os.X_OK), f"{label}: packaged binary missing or not executable")
        require(sha256(binary) == manifest["binary_sha256"], f"{label}: packaged binary differs from binary_sha256")
        fixtures[label] = binary
        report[label] = {"binary_sha256": manifest["binary_sha256"], "sanitizers": manifest["sanitizers"]}
    summary["native"] = report
    return fixtures


def check_campaign(out: Path, engine: str) -> tuple[dict, dict]:
    """The fuzz job's crash records, saved inputs, saved binary and replay commands agree."""
    camp = read_json(out / "results/fuzzing/normalized/fuzz-campaign.json")
    crashes = read_json(out / "results/fuzzing/normalized/crashes.json")["crashes"]
    evidence = out / "results/fuzzing/evidence"
    target = evidence / "target" / f"{engine}_target"
    require(camp["built_target"] == f"/artifacts/results/fuzzing/evidence/target/{engine}_target",
            f"{out.name}: built_target {camp['built_target']}")
    require(target.is_file() and sha256(target) == camp["target_sha256"],
            f"{out.name}: saved {engine} target differs from target_sha256")
    for crash in crashes:
        folder = "hangs" if crash["kind"] == "hang" else "crashes"
        saved = evidence / folder / Path(crash["path"]).name
        require(saved.is_file() and sha256(saved) == crash["sha256"], f"{out.name}: {crash['id']} differs from crashes.json")
        binary_rel, case_rel = crash["replay_command"].split(" ", 1)
        require((evidence / binary_rel).resolve() == target.resolve() and (evidence / case_rel).resolve() == saved.resolve(),
                f"{out.name}: replay command {crash['replay_command']!r} does not resolve from the evidence directory")
    require(sorted(camp["replay_commands"]) == sorted(c["replay_command"] for c in crashes),
            f"{out.name}: replay_commands differ from crashes.json")
    return camp, {Path(c["path"]).name: c for c in crashes}


def check_findings(out: Path, tool: str) -> list[dict]:
    """The findings of a crash job, after checking that its SARIF file has the same ones."""
    base = out / f"results/{tool}"
    result = read_json(base / "tool-result.json")
    findings = result["findings"]
    require(result["summary"]["total"] == len(findings), f"{out.name}: summary {result['summary']} for {len(findings)} findings")
    rows = read_json(base / f"normalized/{tool}.sarif")["runs"][0]["results"]
    require([(row["ruleId"], row["message"]["text"], row.get("partialFingerprints")) for row in rows]
            == [(f["rule_id"], f["message"], f.get("partial_fingerprints")) for f in findings],
            f"{out.name}: the SARIF results are not the findings")
    return findings


def crash_fingerprints(findings: list[dict]) -> list[str | None]:
    return [f.get("partial_fingerprints", {}).get("sptCrashKey/v1") for f in findings]


def triage(chain: Chain, image: str, name: str, workspace: Path, args: list[str]) -> dict:
    out, _ = chain.run(name, image, ["-v", f"{workspace}:/workspace:ro,Z"], ["triage-log", *args], tool="crash-triage")
    return read_json(out / "results/crash-triage/normalized/crash-triage.json")


def key_value(tri: dict, label: str) -> str:
    """The value of a triage record's crash key. Every planted bug crashes in a named function."""
    key = tri["crash_key"]
    require(key["value"] is not None and key["basis"] == "functions", f"{label}: no crash key: {key}")
    return key["value"]


def stage_libfuzzer(chain: Chain, image: str, work: Path, summary: dict) -> dict[bytes, dict]:
    """S2 and S3. Per sanitizer-visible key: fuzz with --build-source, triage against the saved
    binary, replay the saved input against it, and triage the replay log. The crash key must stay the same."""
    ws = work / "ws"
    per_key: dict[bytes, dict] = {}
    for key in ASAN_KEYS:
        label = key.decode().lower()
        keys = ws / "keys" / label
        keys.mkdir(mode=0o755, parents=True)
        (keys / "trigger").write_bytes(key + b"\n")
        fz, fuzz_report = chain.run(
            f"fuzz-libfuzzer-{label}", image, ["-v", f"{ws}:/workspace:ro,Z"],
            ["fuzz", "--engine", "libfuzzer", "--build-source", "campaign_libfuzzer.c",
             "--corpus", f"keys/{label}", "--timeout", "20", "--stop-at-crash"],
            tool="fuzzing", timeout=240,
        )
        camp, crashes = check_campaign(fz, "libfuzzer")
        found = qa._finding_keys(fz)
        require(camp["stop_reason"] == "crash_found" and found == {"crash": [key], "hang": []},
                f"libFuzzer on {key!r}: stop_reason={camp['stop_reason']} findings={found}")
        (crash_name, crash), = crashes.items()

        # H2: triage reads the fuzz job as handed on, against the binary that fuzz saved.
        t1 = triage(chain, image, f"triage-fuzz-{label}", fz, [
            "--log", "results/fuzzing/raw/libfuzzer.log",
            "--binary", "results/fuzzing/evidence/target/libfuzzer_target",
            "--input", f"results/fuzzing/evidence/crashes/{crash_name}", "--require-repro", "--campaign", ".",
        ])
        named = (t1["sanitizer"], t1["crash_type"])
        require(named == PLANTED_BUGS[key]["libfuzzer"], f"fuzz triage named {key!r} {named}")
        require(t1["reproduction"]["status"] == "reproduced", f"{key!r} did not reproduce against the saved binary")
        require(t1["binary_sha256"] == camp["target_sha256"] and t1["input_sha256"] == crash["sha256"],
                f"{key!r}: triage hashed a different binary or input than fuzz recorded")
        origin, identity = t1["identity"]["campaign"], t1["identity"]
        require(origin["job_id"] == fuzz_report["job_id"] and origin["started_at"] == camp["started_at"]
                and origin["target_match"] == "match" and origin["crash"] == crash,
                f"{key!r}: triage does not name the campaign that found the input: {origin}")
        require(identity["build_id_source"] == "binary" and identity["build_id"] == camp["target_build_id"] != "",
                f"{key!r}: triage and fuzz read different build IDs: {identity['build_id']!r}, {camp['target_build_id']!r}")

        # H3: replay the saved input against the saved binary, compare it with the campaign, then triage the replay log.
        rp, _ = chain.run(
            f"replay-libfuzzer-{label}", image, ["-v", f"{fz}:/workspace:ro,Z"],
            ["replay", "--target", "results/fuzzing/evidence/target/libfuzzer_target",
             "--cases", "results/fuzzing/evidence/crashes", "--timeout", "10",
             "--baseline", "results/fuzzing/normalized/crashes.json"],
            tool="replay-runner", expect_exit=1, expect_status="failure",
        )
        result = read_json(rp / "results/replay-runner/normalized/replay-result.json")
        (entry,) = result["results"]
        require(entry["status"] == "still_repro" and entry["binary_sha256"] == camp["target_sha256"]
                and entry["input_sha256"] == crash["sha256"],
                f"{key!r}: replay against the saved binary: {entry['status']}")
        require(entry["comparison"] == "same" and entry["matched_prior_crash"] is True and entry["signature_changed"] is False,
                f"{key!r}: the replay is not the campaign's crash: {entry['comparison']} {entry['comparison_reason']}")
        t2 = triage(chain, image, f"triage-replay-{label}", rp, ["--log", "results/replay-runner/raw/case-0001.stderr.log"])
        replay_named = (t2["sanitizer"], t2["crash_type"])
        require(replay_named == REPLAY_CLASS[key], f"{key!r}: replay triage named {replay_named}, expected {REPLAY_CLASS[key]}")
        crash_key = key_value(t1, f"triage of the {key!r} campaign log")
        require(key_value(t2, f"triage of the {key!r} replay log") == crash_key,
                f"{key!r}: crash_key changed between fuzz and replay: {t1['crash_key']}, {t2['crash_key']}")
        # The campaign and the replay each report the crash as one finding with this key, and nothing else.
        for out, tool in ((fz, "fuzzing"), (rp, "replay-runner")):
            require(crash_fingerprints(check_findings(out, tool)) == [crash_key],
                    f"{out.name}: the findings are not the one crash {crash_key}")
        require(camp["runtime_error_count"] == 0, f"{key!r}: {camp['runtime_error_count']} runtime errors beside the crash")
        dedup_equal = t2["dedup_hash"] == t1["dedup_hash"]
        if key in RUNTIME_TOP_FRAME_KEYS:
            # Keep the exception honest: drop the key from the set once its top frame is the planted
            # code (for ABR, only once its fuzz and replay classes also agree).
            require("campaign_bugs.h" not in t1["top_frame"] and any("campaign_bugs.h" in f for f in t1["frames"]),
                    f"{key!r}: expected a runtime top frame above the planted code: {t1['top_frame']}")
        else:
            require("campaign_bugs.h" in t1["top_frame"], f"{key!r}: top frame is not the planted code: {t1['top_frame']}")
            require(dedup_equal, f"{key!r}: dedup_hash changed between fuzz and replay")
        per_key[key] = {
            "class": named, "replay_class": replay_named, "crash": crash, "input": fz / "results/fuzzing/evidence/crashes" / crash_name, "input_sha256": crash["sha256"],
            "crash_key": crash_key, "dedup_hash": t1["dedup_hash"], "dedup_hash_equal": dedup_equal,
            "stack_hash_equal": t2["stack_hash"] == t1["stack_hash"],
            "top_frame": t1["top_frame"],
        }
    require(len({v["crash_key"] for v in per_key.values()}) == len(per_key), "two planted bugs have one crash_key")
    summary["libfuzzer"] = {
        key.decode(): {"class": "/".join(v["class"]), "replay_class": "/".join(v["replay_class"]),
                       "crash_key": v["crash_key"], "dedup_hash_equal_fuzz_vs_replay": v["dedup_hash_equal"],
                       "stack_hash_equal_fuzz_vs_replay": v["stack_hash_equal"]}
        for key, v in per_key.items()
    }
    return per_key


def replay_set(chain: Chain, image: str, name: str, stage: Path, target_rel: str, cases_rel: str,
               expect: dict[str, str], *, job: Path | None = None, baseline: str | None = None,
               compared: dict[str, str] | None = None) -> tuple[Path, dict[str, dict]]:
    """Replay a case directory against one binary; expect maps case name to still_repro or fixed.
    With job, target_rel is inside that job directory, mounted read-only at /job.
    baseline is a file in stage, and compared maps case name to the expected comparison with it."""
    reproduced = any(v == "still_repro" for v in expect.values())
    mounts = ["-v", f"{stage}:/workspace:ro,Z"]
    target_arg, target_file = target_rel, stage / target_rel
    if job is not None:
        mounts += ["-v", f"{job}:/job:ro,Z"]
        target_arg, target_file = f"/job/{target_rel}", job / target_rel
    out, _ = chain.run(
        name, image, mounts,
        ["replay", "--target", target_arg, "--cases", cases_rel, "--timeout", "10",
         *(["--baseline", baseline] if baseline else [])],
        tool="replay-runner", expect_exit=1 if reproduced else 0, expect_status="failure" if reproduced else "success",
    )
    target_sha = sha256(target_file)
    results = read_json(out / "results/replay-runner/normalized/replay-result.json")["results"]
    by_input = {}
    for idx, entry in enumerate(results, 1):
        case = stage / cases_rel / entry["input"]
        require(entry["binary_sha256"] == target_sha and entry["input_sha256"] == sha256(case),
                f"{name}: {entry['input']} replayed a different binary or input")
        by_input[entry["input"]] = dict(entry, log=f"results/replay-runner/raw/case-{idx:04d}.stderr.log")
    got = {k: v["status"] for k, v in by_input.items()}
    require(got == expect, f"{name}: replay statuses {got}, expected {expect}")
    comparisons = {k: v["comparison"] for k, v in by_input.items()}
    wanted = compared if compared is not None else dict.fromkeys(expect, "no_baseline")
    require(comparisons == wanted, f"{name}: compared with the baseline: {comparisons}, expected {wanted}")
    # Two inputs of one bug are one finding, so the occurrences account for every crash.
    counted = sum(f["occurrences"] for f in check_findings(out, "replay-runner") if f["severity"] == "high")
    require(counted == list(expect.values()).count("still_repro"), f"{name}: the findings count {counted} crashes")
    return out, by_input


def stage_native_replay(chain: Chain, image: str, work: Path, per_key: dict[bytes, dict],
                        fixtures: dict[str, Path], summary: dict) -> Path:
    """S4. The libFuzzer-found inputs against the native fixtures; triage names the gcc build's bugs as
    the clang harness's replay does, and gives them the same crash keys. Each replay is compared with the
    campaigns: the same bugs, two other bugs, no crash, or no report to compare."""
    stage = work / "stage"
    cases = stage / "cases-libfuzzer"
    cases.mkdir(mode=0o755)
    for key, info in per_key.items():
        (cases / key.decode()).write_bytes(info["input"].read_bytes())
        require(sha256(cases / key.decode()) == info["input_sha256"], "copied input differs from crashes.json")
    (stage / "campaigns.json").write_text(
        json.dumps({"schema_version": "1.0.0", "crashes": [info["crash"] for info in per_key.values()]}), encoding="utf-8")
    names = [k.decode() for k in per_key]
    rel = {label: binary.relative_to(stage).as_posix() for label, binary in fixtures.items()}
    plain_out, plain = replay_set(chain, image, "replay-native-sanitized-plain", stage, rel["sanitized-plain"],
                                  "cases-libfuzzer", dict.fromkeys(names, "still_repro"),
                                  baseline="campaigns.json", compared=dict.fromkeys(names, "same"))
    replay_set(chain, image, "replay-native-sanitized-fixed", stage, rel["sanitized-fixed"],
               "cases-libfuzzer", dict.fromkeys(names, "not_reproduced"),
               baseline="campaigns.json", compared=dict.fromkeys(names, "not_reproduced"))
    swapped = {k.decode(): "changed" if k in SWAPPED_KEYS else "same" for k in per_key}
    replay_set(chain, image, "replay-native-sanitized-swapped", stage, rel["sanitized-swapped"],
               "cases-libfuzzer", dict.fromkeys(names, "still_repro"), baseline="campaigns.json", compared=swapped)
    # The default plain build misses exactly the bugs PLANTED_BUGS marks silent without a sanitizer.
    # Its crashes print no report, so there is nothing to compare.
    silent = {k.decode(): PLANTED_BUGS[k]["plain"] is None for k in per_key}
    replay_set(chain, image, "replay-native-derived-plain", stage, rel["derived-plain"], "cases-libfuzzer",
               {name: "not_reproduced" if quiet else "still_repro" for name, quiet in silent.items()}, baseline="campaigns.json",
               compared={name: "not_reproduced" if quiet else "not_comparable" for name, quiet in silent.items()})
    gcc_classes = {}
    for key, info in per_key.items():
        tri = triage(chain, image, f"triage-native-{key.decode().lower()}", plain_out,
                     ["--log", plain[key.decode()]["log"]])
        gcc = (tri["sanitizer"], tri["crash_type"])
        gcc_classes[key.decode()] = "/".join(gcc)
        require(gcc == info["replay_class"], f"{key!r}: gcc fixture triage named {gcc}, clang harness replay {info['replay_class']}")
        require(key_value(tri, f"triage of {key!r} in the gcc fixture") == info["crash_key"],
                f"{key!r}: the gcc fixture has another crash_key than the clang harness: {tri['crash_key']}")
    summary["native_replay"] = {"gcc_classes": gcc_classes, "swapped": swapped}
    return plain_out


def stage_runtime_errors(chain: Chain, image: str, work: Path, summary: dict) -> None:
    """S4b. UBSan reports an error and the target goes on: a completed campaign without a crash says so."""
    ws, bin_dir = work / "ws", work / "ws/bin"
    bin_dir.mkdir(mode=0o700)
    (ws / "runtime_error.c").write_text(RUNTIME_ERROR_TARGET, encoding="utf-8")
    seeds = ws / "seeds-runtime"
    seeds.mkdir(mode=0o755)
    (seeds / "s1").write_bytes(b"A\n")
    qa._compile_in_image(chain.engine, image, ws, bin_dir, "clang",
                         ["-g", "-O1", "-fsanitize=fuzzer,undefined", "/workspace/runtime_error.c"], "runtime_error")
    fz, report = chain.run(
        "fuzz-libfuzzer-runtime-errors", image, ["-v", f"{ws}:/workspace:ro,Z"],
        ["fuzz", "--engine", "libfuzzer", "--target", "bin/runtime_error", "--corpus", "seeds-runtime", "--timeout", "10"],
        tool="fuzzing",
    )
    camp = read_json(fz / "results/fuzzing/normalized/fuzz-campaign.json")
    require(camp["stop_reason"] == "completed" and camp["crash_count"] == 0,
            f"the campaign with runtime errors: stop_reason={camp['stop_reason']} crash_count={camp['crash_count']}")
    kinds = [error["kind"] for error in camp["runtime_errors"]]
    require(camp["runtime_error_count"] == 1 and kinds == ["integer-overflow"],
            f"expected one signed overflow, got {camp['runtime_error_count']}: {camp['runtime_errors']}")
    findings = check_findings(fz, "fuzzing")
    require([(f["rule_id"], f["severity"]) for f in findings] == [("crash-integer-overflow", "medium")],
            f"the findings of a campaign with a runtime error: {findings}")
    # The conversion of the saved log finds it too.
    response = chain.file_job("convert", ["--input", str(fz / "results/fuzzing/raw/libfuzzer.log"), "--format", "sanitizer"])
    require(response["exit_code"] == 0 and response["report"].get("finding_count") == 1,
            f"convert the log with a runtime error: {json.dumps(response, default=str)[:400]}")
    summary["runtime_errors"] = {"count": camp["runtime_error_count"], "kinds": kinds, "message": report["message"],
                                 "exec_count": camp["exec_count"], "crash_key": camp["runtime_errors"][0]["crash_key"]["value"]}


def stage_afl(chain: Chain, image: str, work: Path, per_key: dict[bytes, dict], fixtures: dict[str, Path],
              summary: dict) -> Path:
    """S5. AFL++ (--build-source) finds plain-build crashes; they replay against its saved binary
    and the native fixtures. On the sanitized fixture each has the crash key of libFuzzer's finding."""
    ws = work / "ws"
    seeds = ws / "seeds"
    seeds.mkdir(mode=0o755)
    (seeds / "s1").write_bytes(b"AAAA\n")
    (seeds / "s2").write_bytes(b"hello\n")
    fz, _ = chain.run(
        "fuzz-afl", image, ["-v", f"{ws}:/workspace:ro,Z"],
        ["fuzz", "--engine", "afl", "--build-source", "campaign_file.c", "--corpus", "seeds",
         "--timeout", str(AFL_SECONDS)],
        tool="fuzzing", timeout=AFL_SECONDS + 240,
    )
    camp, crashes = check_campaign(fz, "afl")
    require(not camp["ended_early"], "AFL++ ended before its time budget; " + qa._campaign_facts(fz, camp))
    found = qa._finding_keys(fz)
    crash_keys = sorted(set(found["crash"]))
    require(set(crash_keys) <= PLAIN_CRASH_KEYS and len(crash_keys) >= qa.PLANTED_AFL_MIN_CRASH_KEYS,
            f"AFL++ crash keys {crash_keys}")
    require(camp["crash_count"] == len(found["crash"]), "AFL++ crash_count does not match its saved crashes")
    # AFL++ does not keep the target's output: a finding for each saved input, no crash key, and errors are not known.
    findings = check_findings(fz, "fuzzing")
    require(len(findings) == len(crashes) and not any(crash_fingerprints(findings)) and camp["runtime_error_count"] is None,
            f"AFL++: {len(findings)} findings for {len(crashes)} saved inputs, runtime_error_count {camp['runtime_error_count']}")
    # Only crash-* files: a hang can be any input on a loaded host.
    stage = work / "stage"
    cases = stage / "cases-afl"
    cases.mkdir(mode=0o755)
    for name, crash in crashes.items():
        if crash["kind"] == "crash":
            (cases / name).write_bytes((fz / "results/fuzzing/evidence/crashes" / name).read_bytes())
    names = sorted(p.name for p in cases.iterdir())
    require(len(names) == camp["crash_count"], "AFL++ crash records differ from crash_count")
    # The saved binary is replayed in place, from the fuzz job as handed on, with the cases alongside it.
    original = fz / "results/fuzzing/evidence/target/afl_target"
    require(os.access(original, os.X_OK), "AFL++ saved target is not executable")
    replay_set(chain, image, "replay-afl-saved", stage, "results/fuzzing/evidence/target/afl_target",
               "cases-afl", dict.fromkeys(names, "still_repro"), job=fz)
    for label, status in (("sanitized-fixed", "not_reproduced"), ("sanitized-plain", "still_repro")):
        replayed, results = replay_set(chain, image, f"replay-afl-native-{label}", stage,
                                       fixtures[label].relative_to(stage).as_posix(), "cases-afl",
                                       dict.fromkeys(names, status))
    # One crash file for each planted bug that AFL++ found.
    for key, name in {(cases / name).read_bytes()[:3]: name for name in reversed(names)}.items():
        tri = triage(chain, image, f"triage-afl-{key.decode().lower()}", replayed, ["--log", results[name]["log"]])
        require(key_value(tri, f"triage of AFL++'s {name}") == per_key[key]["crash_key"],
                f"{key!r}: AFL++'s input has another crash_key than libFuzzer's: {tri['crash_key']}")
    summary["afl"] = {"crash_keys": [k.decode() for k in crash_keys], "crash_files": len(names),
                      "exec_count": camp["exec_count"], "engine_seconds": camp["engine_seconds"],
                      "planned_seconds": camp["planned_seconds"]}
    return fz


# A fuzz build as a project would do it, in build mode: the parser with its bugs is a shared library of the project,
# which only the build tree has, and the harness links to it. "fuzz" has AFL++'s driver, which runs many inputs in one
# process. "file" is an ordinary program with a main() of its own, and "plain" is that program without coverage.
PACKAGE_BUILD = """
set -euo pipefail
version=$1
for kind in fuzz file plain; do
    compiler=/opt/spt/afl/$version/bin/afl-gcc-fast
    main=(-DSPT_MAIN)
    if [[ $kind == fuzz ]]; then main=(-fsanitize=fuzzer); fi
    if [[ $kind == plain ]]; then compiler=gcc; fi
    flags=(-g -O1 -fno-delete-null-pointer-checks -fsanitize=address)
    mkdir -p "$version/$kind"
    "$compiler" "${flags[@]}" -fPIC -shared -Wl,-soname,libplanted.so.1 campaign_libfuzzer.c \
        -o "$version/$kind/libplanted.so.1"
    "$compiler" "${flags[@]}" "${main[@]}" main.c "$version/$kind/libplanted.so.1" -o "$version/$kind/harness"
    LD_LIBRARY_PATH=$version/$kind spt-fuzz-package --target "$version/$kind/harness" --output "$version/package-$kind"
done
# The same again by a build script that calls its own compiler, so that only the link is for the fuzzer.
if [[ $version == gcc8 ]]; then
    gcc -g -O1 -fno-delete-null-pointer-checks -fsanitize=address -c campaign_libfuzzer.c main.c
    /opt/spt/afl/gcc8/bin/afl-gcc-fast -fsanitize=address,fuzzer campaign_libfuzzer.o main.o -o blind
    spt-fuzz-package --target blind --output "$version/package-blind" 2>&1 | grep "can see almost no code in the program"
fi
# The same harness for a campaign on several cores: without a sanitizer, and also with CMPLOG.
compiler=/opt/spt/afl/$version/bin/afl-gcc-fast
others=()
for kind in fast cmplog; do
    if [[ $kind == cmplog ]]; then export AFL_LLVM_CMPLOG=1; fi
    flags=(-g -O1 -fno-delete-null-pointer-checks)
    mkdir -p "$version/$kind"
    "$compiler" "${flags[@]}" -fPIC -shared -Wl,-soname,libplanted.so.1 campaign_libfuzzer.c \
        -o "$version/$kind/libplanted.so.1"
    "$compiler" "${flags[@]}" -fsanitize=fuzzer main.c "$version/$kind/libplanted.so.1" -o "$version/$kind/harness"
    LD_LIBRARY_PATH=$version/$kind spt-fuzz-package --target "$version/$kind/harness" --output "$version/other-$kind"
done
LD_LIBRARY_PATH=$version/fuzz spt-fuzz-package --target "$version/fuzz/harness" --output "$version/package-cores" \
    --plain "$version/other-fast" --cmplog "$version/other-cmplog"
"""
PACKAGE_MAIN = """#include <stdint.h>
#include <stdio.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
#ifdef SPT_MAIN
int main(int argc, char **argv) {
    uint8_t buf[4096];
    FILE *fh = argc > 1 ? fopen(argv[1], "rb") : NULL;
    return fh ? LLVMFuzzerTestOneInput(buf, fread(buf, 1, sizeof(buf), fh)) : 2;
}
#endif
"""
PACKAGE_SECONDS = 20

# A program that asks for 1.5 GiB and then takes long. The build without the sanitizer has no memory limit, so AFL++
# takes that for a hang there. The build with it ends at the request.
HUGE_MAIN = """#include <stdint.h>
#include <stdlib.h>
#include <time.h>
static void *volatile kept;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 0 && data[0] == 'H') {
        struct timespec now, start;
        kept = malloc((size_t)3 << 29);
        clock_gettime(CLOCK_MONOTONIC, &start);
        do clock_gettime(CLOCK_MONOTONIC, &now); while (now.tv_sec - start.tv_sec < 4);
        free(kept);
    }
    return size > 1 && data[1] == 'x';
}
"""
HUGE_BUILD = """
set -euo pipefail
compiler=/opt/spt/afl/$1/bin/afl-gcc-fast
mkdir huge-fast huge-fuzz
"$compiler" -g -O1 -fsanitize=fuzzer huge.c -o huge-fast/harness
spt-fuzz-package --target huge-fast/harness --output other-huge
"$compiler" -g -O1 -fsanitize=address,fuzzer huge.c -o huge-fuzz/harness
spt-fuzz-package --target huge-fuzz/harness --output package-huge --plain other-huge
"""


def huge_request(chain: Chain, native: str, image: str, project: Path, stage: Path, version: str) -> dict:
    """A huge memory request that a build without the sanitizer saved as a hang is in the result as a crash."""
    (project / "huge.c").write_text(HUGE_MAIN, encoding="utf-8")
    command = qa._base_cmd(chain.engine, native, ["-v", f"{project}:{project}:rw,Z", "-w", str(project)])
    built = subprocess.run([*command, "build", "--", "bash", "-c", HUGE_BUILD, "build", version],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=240)
    require(built.returncode == 0, f"the build with a huge request: {built.stdout[-600:]}{built.stderr[-1200:]}")
    (project / "package-huge").rename(stage / "huge")
    fz, _ = chain.run("fuzz-package-huge", image, ["-v", f"{stage}:/workspace:ro,Z"],
                      ["fuzz", "--engine", "afl", "--package", "huge", "--corpus", "seeds", "--cores", "3", "--timeout", "25"],
                      tool="fuzzing", timeout=150)
    results = fz / "results/fuzzing"
    camp = read_json(results / "normalized/fuzz-campaign.json")
    # AFL++'s names of crashes have a signal, those of hangs have none.
    were_hangs = [item for item in (results / "raw/afl-out").glob("*/*/id:*") if item.parent.name != "queue" and ",sig:" not in item.name]
    require([worker["build"] for worker in camp["workers"]].count("plain") >= 1 and were_hangs,
            "no build without the sanitizer saved a hang: " + qa._campaign_facts(fz, camp))
    # Both views: the cause and its size from the target itself, and what AFL++ said.
    findings = [item for item in read_json(results / "tool-result.json")["findings"] if item["rule_id"] == "crash-huge-allocation"]
    listed = [item for item in read_json(results / "normalized/crashes.json")["crashes"] if item["engine_report"]["kind"] == "hang"]
    # It is one bug, also if the build with the sanitizer saved such inputs as crashes.
    require(len(findings) == 1 and listed and findings[0]["occurrences"] == camp["crash_count"] and all(
                item["raw"]["requested_bytes"] == 3 << 29 and "saved it as a hang" in item["message"]
                and item["location"]["file"].endswith("huge.c") for item in findings)
            and all(item["run_again"] == "crash" and item["engine_report"]["build"] == "plain" for item in listed), f"the finding of a huge memory request: {findings} {listed}")
    asked = qa.job_files.beat(fz / "heartbeat.json")["huge_requests"]
    require([(item["requested_bytes"], item["place"].split(":")[0], item["saved_as"] in ("hang", "crash")) for item in asked] == [(3 << 29, "huge.c", True)],
            f"the huge memory request in heartbeat.json: {asked}")
    crashes = [item.read_bytes()[:1] for item in (results / "evidence/crashes").iterdir()]
    require(camp["hang_count"] == 0 and crashes and set(crashes) == {b"H"} and len(crashes) == camp["crash_count"],
            f"a huge memory request is listed as a hang: {crashes} {sorted(item.name for item in were_hangs)}; " + qa._campaign_facts(fz, camp))
    return {"crash_count": camp["crash_count"], "taken_for_hangs": len(were_hangs)}


def stage_package(chain: Chain, native: str, image: str, work: Path, per_key: dict[bytes, dict], summary: dict) -> None:
    """S5b. A fuzz build compiled by native-rocky8 with each of its GCCs, handed to qa-native as a package. AFL++ finds
    bugs in the project's shared library, and each has the crash key of libFuzzer's finding. A changed package is refused."""
    report = {}
    for version, runtime in (("gcc8", "lib/libasan.so.5"), ("gcc16", "lib/libasan.so.8")):
        project = work / "package" / version
        project.mkdir(mode=0o755, parents=True)
        for name in ("campaign_bugs.h", "campaign_libfuzzer.c"):
            (project / name).write_bytes((qa.EXAMPLES_NATIVE / name).read_bytes())
        (project / "main.c").write_text(PACKAGE_MAIN, encoding="utf-8")
        print(f"Building the fuzz packages with {version}", flush=True)
        command = qa._base_cmd(chain.engine, native, ["-v", f"{project}:{project}:rw,Z", "-w", str(project)])
        built = subprocess.run([*command, "build", "--", "bash", "-c", PACKAGE_BUILD, "build", version],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=240)
        require(built.returncode == 0, f"the {version} fuzz build: {built.stdout[-600:]}{built.stderr[-1200:]}")
        # Hand over the package alone: the build tree, with its libraries, stays behind.
        stage = work / "stage" / f"package-{version}"
        stage.mkdir(mode=0o755)
        for kind in ("fuzz", "file", "plain", "cores", *(["blind"] if version == "gcc8" else [])):
            (project / version / f"package-{kind}").rename(stage / kind)
        (stage / "seeds").mkdir(mode=0o755)
        (stage / "seeds/s1").write_bytes(b"AAAA\n")
        manifest = read_json(stage / "fuzz/fuzz-package.json")
        covered = {entry["path"]: entry.get("covered") for entry in manifest["files"]}
        require(manifest["instrumentation"] == "afl" and manifest["afl_plugins"] == [version]
                and manifest["sanitizers"] == ["address"] and "-O1" in manifest["flags"]
                and covered["lib/libplanted.so.1"] is True and covered[runtime] is False,
                f"{version}: the manifest says {manifest}")
        mounts = ["-v", f"{stage}:/workspace:ro,Z"]
        fz, _ = chain.run(f"fuzz-package-{version}", image, mounts,
                          ["fuzz", "--engine", "afl", "--package", "fuzz", "--corpus", "seeds",
                           "--timeout", str(PACKAGE_SECONDS)],
                          tool="fuzzing", timeout=PACKAGE_SECONDS + 120)
        camp = read_json(fz / "results/fuzzing/normalized/fuzz-campaign.json")
        found = sorted(set(qa._finding_keys(fz)["crash"]))
        require(not camp["ended_early"] and set(found) <= set(ASAN_KEYS)
                and len(found) >= qa.PLANTED_GCC_MIN_CRASH_KEYS and set(found) & qa.SANITIZER_ONLY_KEYS,
                f"AFL++ on the {version} package found {found}; " + qa._campaign_facts(fz, camp))
        require(camp["package"]["manifest_sha256"] == sha256(stage / "fuzz/fuzz-package.json")
                and camp["target_libraries"]["libplanted.so.1"] == sha256(stage / "fuzz/lib/libplanted.so.1"),
                f"{version}: the campaign records another package: {camp['package']}")
        # On three cores the fast builds help the one with the sanitizer. Bugs that only a sanitizer sees come from that
        # one, also when another core made the input. Each bug is there once, although each process saved its own.
        cores_fz, _ = chain.run(f"fuzz-package-{version}-cores", image, [*mounts],
                                ["fuzz", "--engine", "afl", "--package", "cores", "--corpus", "seeds", "--cores", "3",
                                 "--timeout", str(PACKAGE_SECONDS)], tool="fuzzing", timeout=PACKAGE_SECONDS + 120)
        cores_camp = read_json(cores_fz / "results/fuzzing/normalized/fuzz-campaign.json")
        cores_found = qa._finding_keys(cores_fz)["crash"]
        qa.require_cores(cores_fz, cores_camp, ["target", "cmplog", "plain"], f"the {version} package on three cores")
        require(set(cores_found) <= set(ASAN_KEYS) and set(cores_found) & qa.SANITIZER_ONLY_KEYS
                and len(set(cores_found)) >= qa.PLANTED_GCC_MIN_CRASH_KEYS and cores_camp["duplicate_count"] > 0,
                f"AFL++ on the {version} package with three cores found {cores_found}; " + qa._campaign_facts(cores_fz, cores_camp))
        # The summary names the bugs by itself, with the keys that a replay gives them.
        for out, inputs in ((fz, found), (cores_fz, cores_found)):
            crashes = [item for item in read_json(out / "results/fuzzing/tool-result.json")["findings"] if not item["rule_id"].endswith("-hang")]
            named = {(item.get("partial_fingerprints") or {}).get("sptCrashKey/v1") for item in crashes}
            require(named == {per_key[key]["crash_key"] for key in inputs}, f"{version}: the findings name the bugs {named}, and the inputs are {inputs}")
        if version == "gcc8":
            report["huge_request"] = huge_request(chain, native, image, project, stage, version)
            blind_fz, _ = chain.run("fuzz-package-blind", image, mounts, ["fuzz", "--engine", "afl", "--package", "blind", "--corpus", "seeds",
                                                                          "--timeout", "8"], tool="fuzzing", timeout=120)
            blind = read_json(blind_fz / "results/fuzzing/normalized/fuzz-campaign.json")
            require(blind["engine_details"]["edges_total"] == 0 and any("runs blind" in text for text in blind["limitations"]),
                    "nobody says that the fuzzer sees no code: " + qa._campaign_facts(blind_fz, blind))
        require(not any("runs blind" in text for text in camp["limitations"]), f"{version}: a good build is called blind")
        # afl-fuzz must start an ordinary program too: it takes some texts in a target for a driver like the one above.
        plain_fz, _ = chain.run(f"fuzz-package-{version}-file", image, mounts,
                                ["fuzz", "--engine", "afl", "--package", "file", "--corpus", "seeds", "--timeout", "8"],
                                tool="fuzzing", timeout=120)
        plain_camp = read_json(plain_fz / "results/fuzzing/normalized/fuzz-campaign.json")
        require(plain_camp["exec_count"] > 100 and plain_camp["seed_count_out"] > 1,
                f"AFL++ on the ordinary {version} program: " + qa._campaign_facts(plain_fz, plain_camp))
        # One input for each bug, replayed on the fuzz build and on the build without coverage.
        cases = stage / "cases"
        cases.mkdir(mode=0o755)
        for item in sorted((fz / "results/fuzzing/evidence/crashes").glob("crash-*")):
            (cases / item.read_bytes()[:3].decode()).write_bytes(item.read_bytes())
        for kind in ("fuzz", "plain"):
            rp, _ = chain.run(f"replay-package-{version}-{kind}", image, mounts,
                              ["replay", "--package", kind, "--cases", "cases", "--timeout", "10"],
                              tool="replay-runner", expect_exit=1, expect_status="failure")
            results = read_json(rp / "results/replay-runner/normalized/replay-result.json")["results"]
            keys = {entry["input"]: (entry["crash_key"] or {}).get("value") for entry in results}
            require(keys == {key.decode(): per_key[key]["crash_key"] for key in found},
                    f"{version} {kind}: the replayed package has the crash keys {keys}")
        key = found[0].decode()
        log = next(f"results/replay-runner/raw/case-{number:04d}.stderr.log"
                   for number, entry in enumerate(results, 1) if entry["input"] == key)
        out, _ = chain.run(f"triage-package-{version}", image, [*mounts, "-v", f"{rp}:/job:ro,Z"],
                           ["triage-log", "--log", f"/job/{log}", "--package", "plain", "--input", f"cases/{key}",
                            "--require-repro"], tool="crash-triage")
        frames = read_json(out / "results/crash-triage/normalized/crash-triage.json")["debugger"]["frames"]
        require(any(qa.PLANTED_FUNCTIONS[found[0]] in frame for frame in frames),
                f"{version}: gdb does not name the planted function in the packaged library: {frames}")
        chain.run(f"minimise-package-{version}", image, mounts,
                  ["fixtures", "--mode", "minimise", "--input", "seeds", "--package", "fuzz"], tool="corpus-tools")
        # AFL++ cannot fuzz the build without coverage, and nothing runs once a file of the package has changed.
        for name, change, code in (("uncovered", None, "PACKAGE_NOT_INSTRUMENTED"),
                                   ("changed", stage / "fuzz/lib/libplanted.so.1", "PACKAGE_CHANGED")):
            if change is not None:
                with change.open("ab") as stream:
                    stream.write(b"x")
            _, refusal = chain.run(f"refuse-package-{version}-{name}", image, mounts,
                                   ["fuzz", "--engine", "afl", "--package", "plain" if change is None else "fuzz",
                                    "--corpus", "seeds"],
                                   tool="fuzzing", expect_exit=1, expect_status="error")
            require(refusal["error_code"] == code, f"{version}: the {name} package gave {refusal}")
        report[version] = {"crash_keys": [key.decode() for key in found], "exec_count": camp["exec_count"]}
    summary["package"] = report


def stage_protocol(chain: Chain, image: str, summary: dict) -> None:
    """S7. A qa-protocol job goes through the same recipient checks."""
    out, _ = chain.run("protocol-clean", image, [], ["run", "--builtin-benign", "--mode", "clean", "--max-cases", "4"],
                       tool="protocol-fuzzing")
    camp = read_json(out / "results/protocol-fuzzing/normalized/protocol-campaign.json")
    # The job exits 0 even when cases fail, so a clean run has to be checked here.
    require(camp["test_case_count"] > 0 and camp["failure_count"] == 0,
            f"clean boofuzz run: {camp['test_case_count']} cases, {camp['failure_count']} failures")
    summary["protocol"] = {"test_case_count": camp["test_case_count"], "failure_count": camp["failure_count"]}


def stage_file_jobs(chain: Chain, afl_out: Path, native_plain_replay: Path, per_key: dict[bytes, dict],
                    summary: dict) -> None:
    """S6. Every job directory validates as produced; reports convert with the expected finding counts."""
    validated: dict[str, int] = {}
    for job in list(chain.jobs):
        response = chain.file_job("validate", [
            "--input", str(job["out"]), "--mode", "job", "--expect-job-id", job["job_id"],
            "--expect-tool", job["tool"], "--expect-status", job["status"],
            "--manifest-sha256", job["manifest_sha256"],
        ])
        report = response["report"]
        require(response["exit_code"] == 0 and response.get("status") == "ok" and report.get("status") == "success"
                and report.get("error_count") == 0 and report.get("receipt_checked") is True
                and report.get("producer_job_id") == job["job_id"] and report.get("validated_count", 0) > 0,
                f"validate {job['name']}: {json.dumps(response, default=str)[:800]}")
        validated[job["name"]] = report["validated_count"]
    summary["validated_jobs"] = validated

    afl_camp = read_json(afl_out / "results/fuzzing/normalized/fuzz-campaign.json")
    response = chain.file_job("convert", ["--input", str(afl_out / "results")])
    require(response["exit_code"] == 0 and response["report"].get("finding_count") == afl_camp["crash_count"],
            f"convert AFL++ job: {json.dumps(response, default=str)[:600]}")

    # Every sanitizer log of the gcc fixture's replay converts to a finding, abort()'s included.
    counts: dict[str, int] = {}
    results = read_json(native_plain_replay / "results/replay-runner/normalized/replay-result.json")["results"]
    for idx, entry in enumerate(results, 1):
        log = native_plain_replay / f"results/replay-runner/raw/case-{idx:04d}.stderr.log"
        response = chain.file_job("convert", ["--input", str(log), "--format", "sanitizer"])
        detail = json.dumps(response, default=str)[:400]
        require(response["exit_code"] == 0 and response["report"].get("finding_count", 0) >= 1,
                f"convert sanitizer log {entry['input']}: {detail}")
        counts[entry["input"]] = response["report"]["finding_count"]
        # The crash has the key that the campaign gave it. A report about the same line is part of it.
        crash_key = per_key[entry["input"].encode()]["crash_key"]
        require(crash_fingerprints(response["report"]["results"]["findings"]) == [crash_key],
                f"convert sanitizer log {entry['input']}: the findings are not the one crash {crash_key}")
    summary["convert"] = {"afl_findings": afl_camp["crash_count"], "sanitizer_findings": counts}


def image_id(engine: str, image: str) -> str:
    proc = subprocess.run([engine, "image", "inspect", "--format", "{{.Id}}", image],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=False)
    return proc.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--engine", choices=["docker", "podman"], default="docker")
    parser.add_argument("--native-image", required=True)
    parser.add_argument("--qa-image", required=True)
    parser.add_argument("--protocol-image", default=None)
    parser.add_argument("--output", type=Path, default=None, help="keep every job directory in this new directory")
    parser.add_argument("--summary-out", type=Path, default=None)
    args = parser.parse_args()
    require(os.getuid() != 0, "run as the receiving user, not root")

    summary: dict = {
        "engine": args.engine,
        "images": {name: {"ref": ref, "id": image_id(args.engine, ref)}
                   for name, ref in (("native", args.native_image), ("qa_native", args.qa_image),
                                     ("qa_protocol", args.protocol_image)) if ref},
    }
    with tempfile.TemporaryDirectory(prefix="spt-chain-") as tmp:
        work = Path(tmp).resolve()  # file_jobs.py refuses a path with a symlink in it
        os.chmod(work, 0o755)
        out_root = args.output.resolve() if args.output else work / "jobs"
        out_root.mkdir(mode=0o700)
        ws = work / "ws"
        ws.mkdir(mode=0o755)
        for name in qa.PLANTED_SOURCES:
            (ws / name).write_bytes((qa.EXAMPLES_NATIVE / name).read_bytes())
        (work / "stage").mkdir(mode=0o755)
        chain = Chain(args.engine, out_root)
        fixtures = stage_native(chain, args.native_image, work, summary)
        per_key = stage_libfuzzer(chain, args.qa_image, work, summary)
        plain_replay = stage_native_replay(chain, args.qa_image, work, per_key, fixtures, summary)
        stage_runtime_errors(chain, args.qa_image, work, summary)
        afl_out = stage_afl(chain, args.qa_image, work, per_key, fixtures, summary)
        stage_package(chain, args.native_image, args.qa_image, work, per_key, summary)
        if args.protocol_image:
            stage_protocol(chain, args.protocol_image, summary)
        stage_file_jobs(chain, afl_out, plain_replay, per_key, summary)
    text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    if args.summary_out:
        args.summary_out.write_bytes(text.encode())
    print(text, end="")
    print("ALL CHAIN QUALIFICATION CHECKS PASSED", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
