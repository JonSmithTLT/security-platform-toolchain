#!/usr/bin/env python3
"""Chain the Rocky Linux 8 images on one planted-bug target, offline, and check every hand-off.

native-rocky8 packages sanitized fixtures of examples/qa/native/campaign_bugs.h, qa-native fuzzes,
triages and replays the same bugs, and scripts/file_jobs.py validates and converts each job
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

ROOT = Path(__file__).resolve().parents[1]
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


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise SystemExit(f"Chain qualification failed: {reason}")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path: Path):
    return json.loads(path.read_bytes())


def amalgamate(fixed: bool) -> bytes:
    """campaign_file.c with campaign_bugs.h inlined: package-fixture builds one harness.c, with no -D."""
    header = (qa.EXAMPLES_NATIVE / "campaign_bugs.h").read_text(encoding="utf-8")
    main = (qa.EXAMPLES_NATIVE / "campaign_file.c").read_text(encoding="utf-8")
    include = '#include "campaign_bugs.h"\n'
    require(main.count(include) == 1, "campaign_file.c no longer includes campaign_bugs.h once")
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
        report = read_json(out / "job-report.json")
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
        response["report"] = read_json(receipt) if receipt.is_file() else {}
        return response


def stage_native(chain: Chain, image: str, work: Path, summary: dict) -> dict[str, Path]:
    """S1. Package the planted target as sanitized fixtures (plain, fixed) and as the plain default build."""
    fixtures: dict[str, Path] = {}
    report: dict = {}
    for label, template, fixed in (
        ("sanitized-plain", "unit-sanitized", False),
        ("sanitized-fixed", "unit-sanitized", True),
        ("derived-plain", "unit-derived", False),
    ):
        src = work / "native-src" / label
        src.mkdir(mode=0o755, parents=True)
        (src / "harness.c").write_bytes(amalgamate(fixed))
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
        saved = evidence / "crashes" / Path(crash["path"]).name
        require(saved.is_file() and sha256(saved) == crash["sha256"], f"{out.name}: {crash['id']} differs from crashes.json")
        binary_rel, case_rel = crash["replay_command"].split(" ", 1)
        require((evidence / binary_rel).resolve() == target.resolve() and (evidence / case_rel).resolve() == saved.resolve(),
                f"{out.name}: replay command {crash['replay_command']!r} does not resolve from the evidence directory")
    require(sorted(camp["replay_commands"]) == sorted(c["replay_command"] for c in crashes),
            f"{out.name}: replay_commands differ from crashes.json")
    return camp, {Path(c["path"]).name: c for c in crashes}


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
             "--corpus", f"keys/{label}", "--timeout", "20"],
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

        # H3: replay the saved input against the saved binary, then triage the replay log.
        rp, _ = chain.run(
            f"replay-libfuzzer-{label}", image, ["-v", f"{fz}:/workspace:ro,Z"],
            ["replay", "--target", "results/fuzzing/evidence/target/libfuzzer_target",
             "--cases", "results/fuzzing/evidence/crashes", "--timeout", "10"],
            tool="replay-runner", expect_exit=1, expect_status="failure",
        )
        result = read_json(rp / "results/replay-runner/normalized/replay-result.json")
        (entry,) = result["results"]
        require(entry["status"] == "still_repro" and entry["binary_sha256"] == camp["target_sha256"]
                and entry["input_sha256"] == crash["sha256"],
                f"{key!r}: replay against the saved binary: {entry['status']}")
        t2 = triage(chain, image, f"triage-replay-{label}", rp, ["--log", "results/replay-runner/raw/case-0001.stderr.log"])
        replay_named = (t2["sanitizer"], t2["crash_type"])
        require(replay_named == REPLAY_CLASS[key], f"{key!r}: replay triage named {replay_named}, expected {REPLAY_CLASS[key]}")
        crash_key = key_value(t1, f"triage of the {key!r} campaign log")
        require(key_value(t2, f"triage of the {key!r} replay log") == crash_key,
                f"{key!r}: crash_key changed between fuzz and replay: {t1['crash_key']}, {t2['crash_key']}")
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
            "class": named, "replay_class": replay_named, "input": fz / "results/fuzzing/evidence/crashes" / crash_name, "input_sha256": crash["sha256"],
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
               expect: dict[str, str], *, job: Path | None = None) -> tuple[Path, dict[str, dict]]:
    """Replay a case directory against one binary; expect maps case name to still_repro or fixed.
    With job, target_rel is inside that job directory, mounted read-only at /job."""
    reproduced = any(v == "still_repro" for v in expect.values())
    mounts = ["-v", f"{stage}:/workspace:ro,Z"]
    target_arg, target_file = target_rel, stage / target_rel
    if job is not None:
        mounts += ["-v", f"{job}:/job:ro,Z"]
        target_arg, target_file = f"/job/{target_rel}", job / target_rel
    out, _ = chain.run(
        name, image, mounts,
        ["replay", "--target", target_arg, "--cases", cases_rel, "--timeout", "10"],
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
    return out, by_input


def stage_native_replay(chain: Chain, image: str, work: Path, per_key: dict[bytes, dict],
                        fixtures: dict[str, Path], summary: dict) -> Path:
    """S4. The libFuzzer-found inputs against the native fixtures; triage names the gcc build's bugs as
    the clang harness's replay does, and gives them the same crash keys."""
    stage = work / "stage"
    cases = stage / "cases-libfuzzer"
    cases.mkdir(mode=0o755)
    for key, info in per_key.items():
        (cases / key.decode()).write_bytes(info["input"].read_bytes())
        require(sha256(cases / key.decode()) == info["input_sha256"], "copied input differs from crashes.json")
    names = [k.decode() for k in per_key]
    rel = {label: binary.relative_to(stage).as_posix() for label, binary in fixtures.items()}
    plain_out, plain = replay_set(chain, image, "replay-native-sanitized-plain", stage, rel["sanitized-plain"],
                                  "cases-libfuzzer", dict.fromkeys(names, "still_repro"))
    replay_set(chain, image, "replay-native-sanitized-fixed", stage, rel["sanitized-fixed"],
               "cases-libfuzzer", dict.fromkeys(names, "fixed"))
    # The default plain build misses exactly the bugs PLANTED_BUGS marks silent without a sanitizer.
    replay_set(chain, image, "replay-native-derived-plain", stage, rel["derived-plain"], "cases-libfuzzer",
               {k.decode(): "fixed" if PLANTED_BUGS[k]["plain"] is None else "still_repro" for k in per_key})
    gcc_classes = {}
    for key, info in per_key.items():
        tri = triage(chain, image, f"triage-native-{key.decode().lower()}", plain_out,
                     ["--log", plain[key.decode()]["log"]])
        gcc = (tri["sanitizer"], tri["crash_type"])
        gcc_classes[key.decode()] = "/".join(gcc)
        require(gcc == info["replay_class"], f"{key!r}: gcc fixture triage named {gcc}, clang harness replay {info['replay_class']}")
        require(key_value(tri, f"triage of {key!r} in the gcc fixture") == info["crash_key"],
                f"{key!r}: the gcc fixture has another crash_key than the clang harness: {tri['crash_key']}")
    summary["native_replay"] = {"gcc_classes": gcc_classes}
    return plain_out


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
    for label, status in (("sanitized-fixed", "fixed"), ("sanitized-plain", "still_repro")):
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
        afl_out = stage_afl(chain, args.qa_image, work, per_key, fixtures, summary)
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
