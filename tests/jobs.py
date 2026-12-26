"""The report and the heartbeats of a job in a test: checked against the promised form, and then as the job itself keeps them."""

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
