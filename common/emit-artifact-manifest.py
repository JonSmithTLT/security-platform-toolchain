#!/usr/bin/env python3
"""Emit an SPT artifact manifest for files under ARTIFACTS_DIR."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import stat
import sys


# Python's own table without the host's mime.types files, and one answer for the types that differ between
# Python releases. The same artifacts then get the same manifest types in every image and on every host.
TYPES = mimetypes.MimeTypes()
for suffix, mime in {
    ".js": "text/javascript", ".mjs": "text/javascript",
    ".md": "text/markdown", ".markdown": "text/markdown", ".rst": "text/x-rst",
}.items():
    TYPES.add_type(mime, suffix)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def role_for(relative: str) -> str:
    name = Path(relative).name
    if relative == "job-report.json":
        return "job-report"
    if relative == "manifest.json":
        return "manifest"
    if name == "tool-result.json":
        return "tool-result"
    if relative.startswith("logs/"):
        return "log"
    if relative.startswith("sbom/"):
        return "sbom"
    if "/raw/" in relative:
        return "raw-output"
    if "/evidence/" in relative:
        return "evidence"
    return "other"


def tool_for(relative: str) -> str | None:
    parts = Path(relative).parts
    if len(parts) >= 2 and parts[0] == "results":
        return parts[1]
    if len(parts) >= 2 and parts[0] == "logs":
        return Path(parts[1]).stem
    return None


def shown(path: Path, artifacts_dir: Path) -> str:
    # From the bytes, because Python reads each letter outside ASCII as broken under some settings of the language.
    return os.fsencode(path.relative_to(artifacts_dir)).decode("utf-8", "backslashreplace")


def places(artifacts_dir: Path, leave_out: list[str]) -> tuple[list[Path], list[Path]]:
    """Each link and each file, and what cannot be looked at."""
    found: list[Path] = []
    closed: list[Path] = []

    def cannot_open(error: OSError) -> None:
        if Path(error.filename) == artifacts_dir:
            raise error
        closed.append(Path(error.filename))

    for folder, folders, files in os.walk(artifacts_dir, onerror=cannot_open) if artifacts_dir.exists() else ():
        here = Path(folder)
        if here == artifacts_dir:
            # What earlier jobs left in this folder has manifests of its own.
            folders[:], files = ([name for name in names if name not in ("earlier", *leave_out)] for names in (folders, files))
        found += [here / name for name in folders if os.path.islink(here / name)]
        for path in (here / name for name in files):
            try:
                mode = path.lstat().st_mode
            except FileNotFoundError:
                continue
            except OSError:
                closed.append(path)
                continue
            if stat.S_ISLNK(mode) or stat.S_ISREG(mode):
                found.append(path)
    return sorted(found), sorted(closed)


def readable(path: Path) -> bool:
    try:
        path.open("rb").close()
    except OSError:
        return False
    return True


def own_part(relative: str, artifacts_dir: Path) -> str:
    """The path as the job that wrote the file sees it: a job in a folder of its own has its `results` and `logs` there."""
    top, _, rest = relative.partition("/")
    job = artifacts_dir / top
    if not rest or top in ("results", "logs"):
        return relative
    # A job that was killed has no report yet.
    is_job = (job / "job-report.json").is_file() or all((job / name).is_dir() for name in ("results", "logs"))
    return rest if is_job else relative


# Why something is not in the manifest: for one place on stderr, and for all of them in a gap.
LINK, NAME, CLOSED = "LINKS_LEFT_OUT", "NAMES_NOT_UTF8", "NOT_READABLE"
WHY = {
    LINK: ("it is a link", "The manifest does not list these links, because what they lead to can be outside the folder."),
    NAME: ("its name is not valid UTF-8", "The manifest does not list these files, because their names are not valid UTF-8."),
    CLOSED: ("it cannot be read", "The manifest does not list these files, or what is in these folders, because they cannot be read."),
}
MAX_PLACES = 20  # As in commands/answer.py, which is not beside this program in every image.


def gaps(left_out: dict[str, list[str]]) -> list[dict]:
    return [{"code": code, "message": WHY[code][1], "count": len(names), "at": names[:MAX_PLACES]} for code, names in left_out.items() if names]


def leads_elsewhere(output: Path, artifacts_dir: Path) -> bool:
    """Whether somebody named a device, a pipe or a link, such as /dev/stdout, and wants the manifest where that leads.

    A link among the artifacts can be from anyone, so it is replaced."""
    top = artifacts_dir.resolve()
    # Also each folder on the way: one of them can be a link among the artifacts that leads out of them.
    inside = any(top in (place, *place.parents) for place in (folder.resolve() for folder in output.absolute().parents))
    return not inside and (output.is_symlink() or output.exists() and not output.is_file())


def write_whole(output: Path, partial: Path, text: str) -> None:
    """Write under another name first, so that a stop in the middle leaves no half manifest."""
    partial.unlink(missing_ok=True)
    try:
        with partial.open("x", encoding="utf-8") as handle:
            handle.write(text)
        partial.replace(output)
    except OSError:
        partial.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts-dir", default=os.environ.get("ARTIFACTS_DIR", "/artifacts"))
    parser.add_argument("--output", default=None)
    parser.add_argument("--job-id", default=os.environ.get("JOB_ID") or "unknown")
    parser.add_argument("--leave-out", action="append", default=[], metavar="NAME", help="a file or folder at the top of the artifacts that is not listed")
    parser.add_argument("--gaps", action="store_true", help="write no manifest. Print what it would leave out, as the gaps of an SPT answer. "
                        "The report of a job needs them before the manifest, which has the checksum of the report")
    args = parser.parse_args()

    artifacts_dir = Path(args.artifacts_dir)
    output = Path(args.output) if args.output else artifacts_dir / "manifest.json"
    # A name that stays the same, so that what a killed start left is known here and in job_folder.py.
    partial = output.with_name(output.name + ".partial")
    entries = []
    found, closed = places(artifacts_dir, args.leave_out)
    left_out: dict[str, list[str]] = {LINK: [], NAME: [], CLOSED: []}

    def leave(path: Path, why: str) -> None:
        left_out[why].append(shown(path, artifacts_dir))
        if not args.gaps:
            print(f"[WARN] Not in the manifest, because {WHY[why][0]}: {json.dumps(left_out[why][-1])}", file=sys.stderr)

    # What a long job found must not get lost over a file that nobody can read, so none of these ends the program.
    for path in closed:
        leave(path, CLOSED)
    for path in found:
        if path in (output, partial):
            continue
        relative = shown(path, artifacts_dir)
        # What is behind a link can be outside this folder, and is not in it when somebody copies the folder.
        if path.is_symlink():
            leave(path, LINK)
            continue
        if relative.encode() != os.fsencode(path.relative_to(artifacts_dir)):
            leave(path, NAME)
            continue
        if args.gaps:
            if not readable(path):
                leave(path, CLOSED)
            continue
        try:
            digest, size = sha256(path), path.stat().st_size
        except OSError:
            leave(path, CLOSED)
            continue
        own = own_part(relative, artifacts_dir)
        mime_type = TYPES.guess_type(path.name)[0] or "application/octet-stream"
        entry = {
            "path": relative,
            "sha256": digest,
            "size_bytes": size,
            "mime_type": mime_type,
            "role": role_for(own),
        }
        tool = tool_for(own)
        if tool:
            entry["tool"] = tool
        entries.append(entry)

    if args.gaps:
        print(json.dumps(gaps(left_out)))
        return 0
    manifest = {
        "schema_version": "1.0.0",
        "job_id": args.job_id,
        "generated_at": utc_now(),
        "artifacts": entries,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(manifest, indent=2) + "\n"
    direct = leads_elsewhere(output, artifacts_dir)
    if direct:
        output.write_text(text, encoding="utf-8")
    else:
        write_whole(output, partial, text)
    # On stdout, this line would be in the middle of a manifest that went there.
    print(f"[INFO] Artifact manifest written to {output}", file=sys.stderr if direct else sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
