"""The bugs of a campaign as pages for a ticket, each with what somebody else needs to see it: `spt run ticket`.

What a page says comes from commands/finding_report.py. Here is only what `spt run` knows beyond that job: the program, its source and its files.
"""

import contextlib
import hashlib
import io
import json
import os
import platform
import re
import shlex
import shutil
import tarfile
import tempfile
from pathlib import Path

import run_jobs as jobs
import run_record as records
from run_record import Problem

import origin
from commands import finding_report

PAGE, FILES = "ticket.md", "files.tar.gz"
MOST = 50   # A campaign with more different bugs has one that hides the others.
INSIDE = Path("/artifacts")
KINDS = {"hang": "slow-input"}


def own(root, path):
    """The bytes of a file that a container left in `root`. A link in it can't lead to another place."""
    path = Path(path)
    if not path.parent.resolve().is_relative_to(root.resolve()):
        raise Problem("NO_FILES", f"{path} leads out of its folder.")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        return stream.read()


def rows_of(path, name):
    rows = jobs.loaded(path).get(name)
    return [one for one in rows if isinstance(one, dict)] if isinstance(rows, list) else []


def bugs(first):
    """Each different bug of a campaign, as (finding, the input, its kind, its run). The input is the first one that showed it.
    All inputs that take too long are one, because nobody knows yet whether they are more than one endless loop."""
    found = {}
    for part in jobs.parts(first):
        job = part.output / "results/fuzzing"
        crashes, rows = rows_of(job / "normalized/crashes.json", "crashes"), rows_of(job / "tool-result.json", "findings")
        for finding in rows:
            with contextlib.suppress(KeyError, TypeError, AttributeError, ValueError):   # A container wrote it, and it can be damaged.
                key = next(iter((finding.get("partial_fingerprints") or {}).values()), None)
                fits = [one for one in crashes if one.get("sha256") == finding.get("raw_source")] or [one for one in crashes if key and (one.get("crash_key") or {}).get("value") == key]
                if fits and fits[0]["path"].startswith(f"{INSIDE}/"):
                    kind = fits[0].get("kind")
                    found.setdefault(kind if kind == "hang" else str(key or finding["id"]), (finding, part.output / Path(fits[0]["path"]).relative_to(INSIDE), kind, part))
    return sorted(found.values(), key=lambda bug: bug[2] == "hang")   # It can be from an earlier job than a crash, and says less.


def version(run):
    source = run.data["source"]
    if not source["commit"]:
        return None
    edits = list(records.each_file(source))
    return f"commit {source['commit']}" + (f" with edits that are in no commit: {', '.join(edits[:5])}{f' and {len(edits) - 5} more' if len(edits) > 5 else ''}" if edits else "")


def commands(run, target, limit=None):
    """The two commands that show the crash, for the folder with the files: in SPT's image, and without SPT. `limit` is for an input that took too long: how many
    seconds the fuzzer allowed, because the replay itself waits longer."""
    image = next(row for row in run.data["images"] if row["for"] == "fuzz")
    name = image["name"].rpartition(":")[0] + f":{image['version']}"
    try:   # A release has a name with its version, which means the same on each machine.
        known = re.fullmatch(r"\d[\w.-]*", image["version"] or "") and jobs.image("fuzz", name)["id"] == image["id"]
    except Problem:
        known = False
    name = name if known else image["name"]
    spt = ('mkdir -p out && docker run --rm --network none --user "$(id -u):$(id -g)" -e JOB_ID=ticket \\\n'
           f'  -v "$PWD:/workspace:ro" -v "$PWD/out:/artifacts" \\\n  {shlex.quote(name)} \\\n  replay --package program --cases input --settings none') + (f" --slow-after {limit:g}" if limit else "")
    return spt, f"LD_LIBRARY_PATH=program/lib {shlex.quote(f'program/{target}')} input/*", image


def packed(path, files):
    with tarfile.open(path, "x:gz") as archive:
        for name, (data, runs) in files.items():
            row = tarfile.TarInfo(name)
            row.size, row.mode = len(data), 0o755 if runs else 0o644
            archive.addfile(row, io.BytesIO(data))


def write(first, bug):
    """One ticket. The same one is not written twice, and one that a person changed stays."""
    finding, case, kind, part = bug
    project, tickets = first.data["project"], first.folder / "tickets"
    # A container wrote the finding, so nothing in it may become a path.
    label = "bug-" + hashlib.sha256(json.dumps([finding.get("partial_fingerprints"), finding.get("id")]).encode()).hexdigest()[:12]
    package = jobs.package_of(first)
    about = jobs.loaded(package / "fuzz-package.json")
    tickets.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".", dir=tickets))
    try:
        name = KINDS.get(kind, "crash")
        (work / name).write_bytes(data := own(part.output, case))
        files = {f"input/{name}": (data, False)}
        log = None
        if (finding.get("evidence") or {}).get("file"):
            log = work / "log.txt"
            log.write_bytes(own(part.output, part.output / "results/fuzzing" / finding["evidence"]["file"]).replace(os.fsencode(f"{project}/"), b""))
            files["log.txt"] = log.read_bytes(), False
        for row in about["files"]:
            files[f"program/{row['path']}"] = own(package, package / row["path"]), True
        files["program/fuzz-package.json"] = own(package, package / "fuzz-package.json"), False

        facts = finding_report.log_facts(str(log), finding) if log else {}
        # The folder of the project means nothing on another machine.
        finding = json.loads(json.dumps(finding).replace(json.dumps(f"{project}/")[1:-1], ""))
        spt, plain, image = commands(first, about["target"], (finding.get("input_time") or {}).get("allowed_seconds"))
        glibc = (about.get("built_on") or {}).get("glibc")
        root = Path(first.data["source"]["repository"] or project)
        said = finding_report.build_record(
            finding_report.for_the_reader(finding, "log.txt" if log else None, True), where="product", stack_frames=facts.get("frames"), access_bytes=facts.get("access_bytes"),
            inputs=[{**finding_report.input_facts(str(work / name)), "file": f"input/{name}"}],
            logs=[{"tool": (finding.get("raw") or {}).get("tool") or "log", "file": "log.txt", "attached": True}] if log else None,
            # A program can name any file in its log, such as one with passwords that Git ignores. So only what is in Git is shown, and no file with an edit that is in no commit.
            source_files=records.in_git(Path(project)) - {os.path.relpath(root / path, project) for path in records.each_file(first.data["source"])}, source_root=project if records.changed_since(first, build=False) == [] and first.data["source"]["edits_total"] <= len(first.data["source"]["edits"]) else None,
            program={"name": Path(about["target"]).name, "version": version(first), "repository": origin.of(root) if root.is_dir() else None},
            replay={"spt_command": spt, "plain_command": plain,
                    "program": f"the folder program in {FILES}, which belongs to this report. It is for Linux on {platform.machine()}{f' with glibc {glibc} or newer' if glibc else ''}. "
                               f"Unpack {FILES} in an empty folder, and run the command there. The image belongs to SPT {image['version'] or ''}".rstrip() + ", the tools that wrote this report. Who doesn't have it can take the command without SPT"})
        (work / PAGE).write_text(finding_report.render(said), encoding="utf-8")
        (work / name).unlink()
        if log:
            log.unlink()
        for number in range(1, 1000):
            place = tickets / (label + (f"-{number}" if number > 1 else ""))
            if (place / PAGE).is_file() and (place / FILES).is_file() and (place / PAGE).read_bytes() == (work / PAGE).read_bytes():
                break
            if not os.path.lexists(place):
                packed(work / FILES, files)
                work.chmod(0o755)
                work.rename(place)
                break
    finally:
        shutil.rmtree(work, ignore_errors=True)
    where = finding.get("location") or {}
    return {"title": said["what"]["title"], "file": where.get("file"), "line": where.get("line_start"), "page": str(place / PAGE), "files": str(place / FILES)}
