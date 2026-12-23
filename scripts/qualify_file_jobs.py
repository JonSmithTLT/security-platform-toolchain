#!/usr/bin/env python3
"""Run the file jobs from this checkout inside a locally loaded Python image.

The image must provide CPython 3.11 or 3.12, the reporting wheels and Git, as
the python-runtime image does. Each job runs as the calling user, offline, with
a read-only copy of the job files and a private work directory.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
# Copy only what the file jobs load in a checkout. Never mount the checkout itself.
FILES = ("scripts/file_jobs.py", "scripts/spt", "catalog/file-jobs.json",
         "common/emit-job-report.py", "common/emit-artifact-manifest.py",
         "scripts/check_smoke_job.py", "scripts/candidate_data.py", "scripts/cve-index-smoke.py")
FOLDERS = ("commands/file_jobs", "schemas", "images/schema-validator", "images/result-normalizers",
           "images/intel-ingest", "images/rag-indexer", "images/diff-impact", "images/eval-runner")
SAMPLES = ROOT / "examples/validate-job-report"
DATASET, VERSION = "bulletins", "issue-7"
SOURCES = {
    "releases/notes.md": "The cobalt ferry resumes service on Tuesday.",
    # Only this file's path holds the search word.
    "cobalt.txt": "The ivory ferry runs on Sunday.",
}
CHANGED = ["added folder/new.txt", "changed file.txt", "removed.txt"]
WORKING = ["changed file.txt", "drafts/new note.txt"]
# Use the image's own report writer, schemas, shell helpers and jq, not the staged copies.
HELPERS = """
source /usr/local/lib/spt/logging.sh
log_info "Checking the installed helpers"
mkdir -p "$ARTIFACTS_DIR/results/sample"
jq -n '{schema_version: "1.0.0", tool: "sample", findings: []}' > "$ARTIFACTS_DIR/results/sample/tool-result.json"
emit-job-report --tool sample --results-file "$ARTIFACTS_DIR/results/sample/tool-result.json" "$@"
emit-artifact-manifest
"""


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    require(path.is_file() and not path.is_symlink(), f"missing file: {path}")
    info = path.stat()
    require((info.st_uid, info.st_gid) == (os.getuid(), os.getgid()) and
            os.access(path, os.R_OK | os.W_OK), f"check output ownership: {path}")
    return path.read_bytes()


def expect(data, **fields):
    for key, expected in fields.items():
        actual = data[key]
        require(type(actual) is type(expected) and actual == expected, f"unexpected {key}")


def history(repo):
    """Make two known commits without the caller's Git config, hooks or identity."""
    repo.mkdir()

    def git(*args):
        env = {"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        return subprocess.run(
            ["git", "-c", "user.name=Example", "-c", "user.email=example@example.invalid",
             "-c", "core.hooksPath=/dev/null", *args],
            cwd=repo, env=env, check=True, capture_output=True, text=True, timeout=15,
        ).stdout.strip()

    def save(label):
        git("add", "--all")
        git("commit", "-qm", label)
        return git("rev-parse", "HEAD")

    git("init", "-q")
    (repo / "unchanged.txt").write_text("stable\n")
    (repo / "removed.txt").write_text("old\n")
    (repo / "changed file.txt").write_text("first\n")
    first = save("first")
    (repo / "changed file.txt").write_text("second\n")
    (repo / "removed.txt").unlink()
    (repo / "added folder").mkdir()
    (repo / "added folder/new.txt").write_text("new\n")
    return first, save("second")


def modify(repo):
    (repo / "changed file.txt").write_text("a local change\n")
    (repo / "drafts").mkdir()
    (repo / "drafts/new note.txt").write_text("untracked\n")


def stage(code):
    for name in FILES:
        target = code / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    for name in FOLDERS:
        (code / name).mkdir(parents=True)
        for source in sorted((ROOT / name).iterdir()):
            if source.is_file() and source.suffix in (".py", ".json"):
                shutil.copyfile(source, code / name / source.name)
    for path in code.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)


class Runner:
    program = ("python3", "-I", "-B", "/spt/scripts/file_jobs.py")

    def __init__(self, engine, image, code, work):
        identity = (["--userns=keep-id"] if engine == "podman" else ["--user", f"{os.getuid()}:{os.getgid()}"])
        self.command = [
            engine, "run", "--rm", "--pull=never", "--network=none", "--read-only", *identity,
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec",
            "-v", f"{code}:/spt:ro,Z", "-v", f"{work}:/work:rw,Z", "-w", "/work", image,
        ]
        self.work = work

    def start(self, job_id, *command, code=0, **env):
        """Run any command in the image, with the same limits and mounts as a file job."""
        settings = [part for key, value in {"JOB_ID": job_id, **env}.items() for part in ("-e", f"{key}={value}")]
        proc = subprocess.run([*self.command[:5], *settings, *self.command[5:], *command],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
        require(proc.returncode == code, f"{job_id}: expected exit {code}, got {proc.returncode}: "
                + proc.stderr[-800:].decode(errors="replace") + proc.stdout[-800:].decode(errors="replace"))
        return proc

    def __call__(self, job_id, *arguments, code=0):
        return json.loads(self.start(job_id, *self.program, *arguments, code=code).stdout)

    def job(self, job_id, folder, tool, *arguments, fail=False):
        """Run a job that writes a report, and check the report against its exit code."""
        reply = self(job_id, *arguments, "--artifacts", f"/work/{folder}", code=int(fail))
        expect(reply, status="error" if fail else "ok")
        out = self.work / folder
        report = json.loads(read(out / "job-report.json"))
        result = json.loads(read(out / "results" / tool / "tool-result.json"))
        expect(report, job_id=job_id, tool=tool, exit_code=int(fail),
               status="failure" if fail else "success", results=result)
        require(read(out / "manifest.json"), "missing manifest")
        return report, out


def convert(run, work):
    report = work / "reports/semgrep/raw/semgrep.json"
    report.parent.mkdir(parents=True)
    sample = {"results": [{"check_id": "style", "path": "notes.txt", "start": {"line": 3}}]}
    report.write_text(json.dumps(sample))
    data, out = run.job("convert", "convert", "result-normalizers",
                        "convert", "--input", "/work/reports/semgrep/raw/semgrep.json")
    expect(data, normalized_count=1, finding_count=1, error_count=0)
    finding, = json.loads(read(out / "results/semgrep/tool-result.json"))["findings"]
    expect(finding, rule_id="style", location={"file": "notes.txt", "line_start": 3})
    hit, = json.loads(read(out / "results/result-normalizers/normalized/result-normalizers.sarif"))["runs"][0]["results"]
    expect(hit, ruleId="style")
    broken = work / "broken/semgrep/raw/semgrep.json"
    broken.parent.mkdir(parents=True)
    broken.write_text("{")
    data, _ = run.job("convert-bad", "convert-bad", "result-normalizers",
                      "convert", "--input", "/work/broken/semgrep/raw/semgrep.json", fail=True)
    expect(data, normalized_count=0, error_count=1)


def evaluate(run, work):
    (work / "status.txt").write_text("ready\n")
    cases = work / "cases"
    cases.mkdir()
    for name, text in (("pass", "ready"), ("fail", "published")):
        (cases / f"{name}.jsonl").write_text(json.dumps(
            {"name": name, "file": "/work/status.txt", "contains": text}) + "\n")
    (cases / "empty.jsonl").write_text("\n")
    data, out = run.job("eval", "eval", "eval-runner", "eval", "--cases", "/work/cases/pass.jsonl")
    expect(data, case_count=1, pass_count=1, fail_count=0)
    row, = json.loads(read(out / "results/eval-runner/raw/eval-results.json"))["results"]
    expect(row, name="pass", file="/work/status.txt", passed=True)
    data, _ = run.job("eval-fail", "eval-fail", "eval-runner", "eval", "--cases", "/work/cases/fail.jsonl",
                      fail=True)
    expect(data, case_count=1, pass_count=0, fail_count=1)
    data, _ = run.job("eval-empty", "eval-empty", "eval-runner", "eval", "--cases", "/work/cases/empty.jsonl",
                      fail=True)
    expect(data, case_count=0)


def diff(run, work):
    repo = work / "repo"
    first, last = history(repo)
    data, out = run.job("pair", "pair", "diff-impact", "diff", "--input", "/work/repo",
                        "--base", first, "--head", last)
    impact = json.loads(read(out / "results/diff-impact/raw/impact.json"))
    expect(impact, mode="commits", base_commit=first, head_commit=last, changed_files=CHANGED)
    expect(data, mode="commits", changed_file_count=len(CHANGED))
    modify(repo)
    data, out = run.job("local", "local", "diff-impact", "diff", "--input", "/work/repo")
    expect(json.loads(read(out / "results/diff-impact/raw/impact.json")), mode="working-tree",
           changed_files=WORKING)
    run.job("missing", "missing", "diff-impact", "diff", "--input", "/work/repo", "--base", "no-such-commit",
            fail=True)


def documents(run, work):
    source = work / "documents"
    for name, text in SOURCES.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")
    data, out = run.job("export", "export", "intel-ingest", "export", "--input", "/work/documents",
                        "--dataset", DATASET, "--version", VERSION)
    chunks = read(out / "results/intel-ingest/raw/chunks.jsonl")
    expect(data, chunk_count=2, dataset=DATASET, dataset_version=VERSION, chunks_sha256=sha(chunks))
    digest = data["chunks_sha256"]
    data, out = run.job("index", "index", "rag-indexer", "index",
                        "--input", "/work/export/results/intel-ingest/raw/chunks.jsonl", "--chunks-sha256", digest)
    database = out / "results/rag-indexer/raw/rag-index.sqlite"
    expect(data, document_count=2, input_sha256=digest, index_sha256=sha(read(database)))
    search = ("query", "--index", "/work/index/results/rag-indexer/raw/rag-index.sqlite",
              "--index-sha256", data["index_sha256"], "--chunks-sha256", digest, "--query")
    reply = run("query", *search, "cobalt")
    expect(reply, status="ok")
    hit, = reply["result"]["records"]
    expect(hit, source_path="/work/documents/releases/notes.md", dataset=DATASET,
           dataset_version=VERSION, text=SOURCES["releases/notes.md"])
    expect(run("query", *search, "saffron"), status="empty")
    wrong = run("query", *search[:-3], "--chunks-sha256", sha(b"stale"), "--query", "cobalt", code=1)
    expect(wrong["error"], code="WRONG_INPUT")
    (work / "nothing").mkdir()
    run.job("empty", "empty", "intel-ingest", "export", "--input", "/work/nothing",
            "--dataset", DATASET, "--version", VERSION, fail=True)
    return hit


def check_validation(out, target, bad):
    """Check the evidence for one job report, not only the validator's exit code."""
    folder = out / "results/schema-validator"
    result = json.loads(read(folder / "tool-result.json"))
    report = json.loads(read(out / "job-report.json"))
    raw = json.loads(read(folder / "raw/validation-summary.json"))
    high = int(bad)
    expect(result, schema_version="1.0.0", tool="schema-validator", target=target)
    expect(result["summary"], total=high, critical=0, high=high, medium=0, low=0, info=0)
    expect(report, schema_version="1.0.0", results=result)
    for counts in (report, raw):
        expect(counts, mode="schemas", validated_count=1, skipped_count=0, error_count=high)
    expect(raw, contract_errors=[])
    row, = raw["validations"]
    expect(row, path=target, schema="job-report.schema.json", valid=not bad)
    if not bad:
        expect(row, errors=[])
        expect(result, findings=[])
        return
    finding, = result["findings"]
    expect(finding, severity="high", rule_id=row["schema"], location={"file": target}, message=row["errors"][0])
    # The message names the field and the rule. It never repeats the value it found.
    require("$.status" in finding["message"] and "enum" in finding["message"],
            "expected the status field and its enum rule")


def validate(run, work):
    for name, status in (("valid", "failure"), ("invalid", "finished")):
        bad = name == "invalid"
        source = work / "reports" / name / "job-report.json"
        source.parent.mkdir(parents=True)
        shutil.copyfile(SAMPLES / name / "job-report.json", source)
        expect(json.loads(source.read_bytes()), status=status)
        target = f"/work/reports/{name}/job-report.json"
        _, out = run.job(f"report-{name}", f"report-{name}", "schema-validator", "validate",
                         "--input", target, fail=bad)
        check_validation(out, target, bad)
    # Check a whole job from another process. The wrong identity must fail.
    for name, tool in (("whole", "schema-validator"), ("whole-bad", "eval-runner")):
        bad = name == "whole-bad"
        data, _ = run.job(name, name, "schema-validator", "validate", "--input", "/work/report-valid",
                          "--expect-job-id", "report-valid", "--expect-tool", tool, fail=bad)
        expect(data, mode="job", validated_count=3, error_count=int(bad))


def helpers(run, work):
    """The image's installed report writer accepts a valid report and refuses an invalid one."""
    shell = ("/bin/bash", "-euo", "pipefail", "-c", HELPERS, "helpers")
    for name, options, code in (("helpers", (), 0), ("helpers-bad", ("--extra", "status=finished"), 1)):
        (work / name).mkdir()
        proc = run.start(name, *shell, *options, code=code, ARTIFACTS_DIR=f"/work/{name}")
        report = work / name / "job-report.json"
        if code:
            require(b"finished" in proc.stderr and not report.exists(), "expected a refused job report")
            continue
        expect(json.loads(read(report)), job_id=name, tool="sample", status="success",
               results={"schema_version": "1.0.0", "tool": "sample", "findings": []})
        files = {row["path"] for row in json.loads(read(work / name / "manifest.json"))["artifacts"]}
        require(files == {"job-report.json", "results/sample/tool-result.json"}, "incomplete manifest")


def candidates(run, work):
    proc = subprocess.run([sys.executable, "-I", "-B", ROOT / "scripts/candidate_data.py", "fixture",
                           "--output", work / "snapshot"], check=True, capture_output=True, timeout=30)
    digest = json.loads(proc.stdout)["result"]["data_sha256"]
    (work / "names.txt").write_text("spt-sample==1.2.3\nspt-absent\n")
    lookup = ("candidates", "--input", "/work/names.txt", "--data", "/work/snapshot", "--max-age-days", "1")
    data, out = run.job("lookup", "lookup", "dependency-review", *lookup, "--data-sha256", digest)
    expect(data, lookup_status="candidates", package_count=2, candidate_count=1, version_evaluated=False)
    row, = json.loads(read(out / "results/dependency-review/raw/enrichment-candidates.json"))["candidates"]
    expect(row, cve="demo-1", input_locator="line 1", match_status="candidate", version_evaluated=False)
    data, _ = run.job("lookup-bad", "lookup-bad", "dependency-review", *lookup, "--data-sha256", sha(b"stale"),
                      fail=True)
    expect(data, lookup_status="failed", error_code="DATA_MISMATCH")


def inventory(run, work):
    data, out = run.job("send", "send", "re-lightweight", "inventory", "--input", "/work/documents")
    expect(data, file_count=len(SOURCES), inspected=False)
    listed = read(out / "results/re-lightweight/raw/inventory.jsonl")
    rows = {row["path"]: row["sha256"] for row in map(json.loads, listed.splitlines())}
    require(rows == {name: sha((text + "\n").encode()) for name, text in SOURCES.items()}, "wrong inventory")
    shutil.copytree(work / "documents", work / "received")
    check = ("verify", "--input", "/work/received", "--inventory-sha256", data["inventory_sha256"],
             "--inventory", "/work/send/results/re-lightweight/raw/inventory.jsonl")
    data, _ = run.job("receive", "receive", "re-lightweight", *check)
    expect(data, verified=True, file_count=len(SOURCES))
    (work / "received/cobalt.txt").write_text("changed\n")
    data, _ = run.job("receive-bad", "receive-bad", "re-lightweight", *check, fail=True)
    expect(data, verified=False, file_count=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("docker", "podman"), required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory for inputs and reports")
    parser.add_argument("image", help="local Python image reference or ID")
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error("use a non-root receiving user")
    if not args.image or args.image.startswith("-") or any(c.isspace() for c in args.image):
        parser.error("expected a local image reference")
    try:
        require(not args.output.is_symlink(), "choose a new output directory")
        output = args.output.resolve()
        require(":" not in str(output), "use an output path without a colon")
        output.mkdir(mode=0o700)
        code, work = output / "code", output / "work"
        stage(code)
        work.mkdir(mode=0o700)
        run = Runner(args.engine, args.image, code, work)
        convert(run, work)
        evaluate(run, work)
        diff(run, work)
        hit = documents(run, work)
        validate(run, work)
        helpers(run, work)
        candidates(run, work)
        inventory(run, work)
    except (KeyError, IndexError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"File job qualification failed: {exc}") from exc
    print(f"Verified {hit['source_path']} ({VERSION}) | {hit['text']}")
    print(f"File job checks passed in {args.image}. Inspect {work}.")


if __name__ == "__main__":
    main()
