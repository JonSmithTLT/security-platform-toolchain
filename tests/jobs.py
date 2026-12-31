"""The report and the heartbeats of a job in a test: checked against the promised form, and then as the job itself keeps them."""

import hashlib
import json
import sys
from pathlib import Path

import answers

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "commands"))
import job_answers  # noqa: E402


def told(source):
    """The answer in job-report.json or in a line of standard output. `source` is its path or its text."""
    return answers.check(json.loads(source.read_bytes() if isinstance(source, Path) else source))


def report(source):
    return job_answers.report_of(told(source))


def beat(source):
    """The numbers of a heartbeat, and whether it is the last one."""
    said = told(source)
    return {**job_answers.fields_of(said), "finished": said["status"] != "running"}


def beats(path):
    return [beat(line) for line in path.read_text(encoding="utf-8").splitlines()]


def scanned(proc, path):
    """The report of a scan, whose answer is also the only thing on standard output. `reason` is why it did not scan."""
    said = told(path)
    assert told(proc.stdout) == said and proc.stdout.count("\n") == 1, proc.stdout
    kept = job_answers.report_of(said)
    return {**kept, **({"reason": kept["message"]} if said["error"] else {})}


def file_job(reply, out, code=0):
    """The report of a file job. Its line on standard output is the same answer, with the paths of its files."""
    said, kept = told(reply), told(out / "job-report.json")
    files = said["data"].pop("files")
    assert said == kept
    assert files == {"report": str(out / "job-report.json"), "manifest": str(out / "manifest.json"),
                     "manifest_sha256": hashlib.sha256((out / "manifest.json").read_bytes()).hexdigest()}
    assert (kept["error"] or {}).get("code") == ("JOB_FAILED" if code else None) and kept["data"]["job"]["exit_code"] == code
    return {**job_answers.report_of(kept), "status": "failure" if code else "success"}


def lacks(job):
    """The codes and counts of the gaps in a report."""
    return [(gap["code"], gap.get("count")) for gap in job["gaps"]]


def unwritable_report(tmp_path):
    """Put a stand-in before emit-job-report that cannot write a file, as on a full disk. It still prints."""
    emit = tmp_path / "fake-bin/emit-job-report"
    emit.write_text(f"""#!/bin/bash
[[ $1 == --only-print ]] || {{ echo "No space left on device" >&2; exit 1; }}
exec "{tmp_path}/runtime/emit-job-report" "$@"
""", encoding="utf-8")
    emit.chmod(0o755)


def not_written(proc, out, tool):
    """A scan whose report could not be written says so to the program that asked, and leaves none."""
    said = told(proc.stdout)
    assert proc.returncode == 20 and said["error"]["code"] == "REPORT_NOT_WRITTEN" and str(out) in said["error"]["message"]
    assert said["data"]["job"]["tool"] == tool and said["data"]["job"]["exit_code"] == 20 and not (out / "job-report.json").exists()
