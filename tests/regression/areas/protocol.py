"""Protocol fuzzing. boofuzz makes the same messages in the same order each time, so two versions can be compared case by case."""

import json
import os
import subprocess
import time

import job

IMAGE = "qa-protocol"
# boofuzz wants to write core files. Docker started by hand can forbid that.
CORE = ["--ulimit", "core=-1:-1"]


def findings(out):
    """What was found, without texts for people and without places in files."""
    told = json.loads((out / "results/protocol-fuzzing/tool-result.json").read_text())["findings"]
    return sorted(({key: row.get(key) for key in ("id", "rule_id", "severity", "confidence", "occurrences", "check", "message_path", "fields")}
                   | {"first_case": (row.get("first_case") or {}).get("name")} for row in told), key=lambda row: row["id"])


def template(kit):
    """The campaign that a new user starts with, to its last case, against the server that comes with it."""
    out = kit.work / "template"
    out.mkdir()
    done = job.run(kit.image(IMAGE), "run", "--campaign", "campaign_template.py", "--target-script", "stateful_target.py", "--max-cases", "0", "--timeout", "10m",
                   mounts=[(kit.input("protocol/stateful"), "/workspace:ro"), (out, "/artifacts")], options=[*CORE, "-e", "JOB_ID=regression"])
    campaign = job.answer(job.last_json(done["out"]))["data"]["campaign"]
    kit.measure("template", done, size=job.size_of(out))
    kit.fact("template/campaign", {key: campaign[key] for key in ("test_case_count", "failure_count", "failing_case_ids", "boofuzz_version")})
    kit.fact("template/findings", findings(out))
    kit.score("template/planted fault", [sum(row["rule_id"] == "check-internal-error-reply" for row in findings(out)), 1])
    # The bytes of each case, as sizes: the messages themselves can hold a time or a port.
    lines = set()
    for part in sorted((out / "results/protocol-fuzzing/raw/segments").glob("seg-*/part-*.spr")):
        said = job.run(kit.image(IMAGE), "records", "--file", f"/in/{part.name}", mounts=[(part.parent, "/in:ro")])["out"]
        for row in map(json.loads, said.splitlines()):
            if row.get("kind") in ("send", "case-end"):
                lines.add(f"{row['case']} {row['case_name']} {row['kind']} {row.get('traffic', '')} {row.get('transferred', '')} {row.get('verdict', '')}".strip())
    kit.lines("template/cases", lines)


def outside(kit, command, out, *options, target):
    """The program that starts the target in a container of its own. It runs on the host and is not in the image."""
    line = ["python3.12", "-B", str(kit.source("commands/qa_protocol_target.py")), command, "--fuzzer-image", kit.image(IMAGE), "--artifacts-dir", str(out), *map(str, options),
            "--", "docker", "run", *target]
    begin = time.monotonic()
    done = subprocess.run(line, capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=1800,
                          env={**os.environ, "JOB_ID": f"regression-{out.name}-{os.getpid()}"})
    if not (out / "job-report.json").exists():
        raise job.Failed(f"{command}: exit code {done.returncode} {done.stderr[-1500:]}")
    return {"code": done.returncode, "seconds": round(time.monotonic() - begin, 2)}, job.answer(json.loads((out / "job-report.json").read_text()))


def campaign(kit, name, script, port, cases, target):
    out, state = kit.work / name, kit.work / f"{name}-state"
    state.mkdir()
    done, reply = outside(kit, "run", out, "--state-dir", state, "--workspace", kit.input(f"protocol/{name}"), "--campaign", script, "--port", port,
                          "--max-cases", cases, "--timeout", "15m", target=target)
    if reply["error"]:
        raise job.Failed(f"{name}: {reply['error']} {reply['data']}"[:1500])
    about = reply["data"]["campaign"]
    kit.measure(name, done, size=job.size_of(out))
    kit.fact(f"{name}/campaign", {"exit_code": done["code"], "test_case_count": about["test_case_count"], "failure_count": about["failure_count"]})
    kit.fact(f"{name}/findings", findings(out))
    return out, state


def replayed(kit, name, old, state, target):
    out = kit.work / name
    done, reply = outside(kit, "replay", out, "--from-job", old, "--from-state-dir", state, target=target)
    kit.measure(name, done)
    if reply["error"]:
        raise job.Failed(f"{name}: {reply['error']} {reply['data']}"[:1500])
    (told,) = [value for value in (json.loads(path.read_text()) for path in out.glob("results/protocol-fuzzing/normalized/*.json")) if "verdicts" in value]
    kit.fact(name, {"exit_code": done["code"], "findings": sorted([row["id"], row["rule_id"], row["verdict"], row.get("needs")] for row in told["results"])})
    kit.score(name, [told["verdicts"]["reproduced"], len(told["results"])])


def real_programs(kit):
    # A real program: Mosquitto with an MQTT script. The first cases of a long campaign.
    place = kit.input("protocol/mosquitto")
    campaign(kit, "mosquitto", "mqtt.py", 1883, 600, ["-v", f"{place}:/p:ro", "--entrypoint", "/p/mosquitto", kit.image("tools-base"), "-c", "/p/mosquitto.conf"])


def crashes(kit):
    """A server that a message ends. It gets a new container each time, and a replay has to bring both faults back."""
    place = kit.input("protocol/stateful")
    target = ["-v", f"{place}:/p:ro", "--entrypoint", "python3.12", kit.image("tools-base"), "/p/stateful_target.py", "--host", "0.0.0.0", "--port", "9000", "--allow-crash"]
    out, state = campaign(kit, "stateful", "crash_campaign.py", 9000, 0, target)
    if kit.keep:
        kit.keep_folder("protocol-job", out)
        kit.keep_folder("protocol-job-state", state)
    replayed(kit, "replay", out, state, target)
    # The saved job of the oldest version. A newer one still has to read it.
    replayed(kit, "replay-of-1.0", kit.input("jobs/protocol/job"), kit.input("jobs/protocol/state"), target)


def protocol(kit):
    for part in (template, crashes, real_programs):
        part(kit)


PARTS = {"protocol": protocol}
