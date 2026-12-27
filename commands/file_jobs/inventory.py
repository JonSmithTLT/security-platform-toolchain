"""Inventory a stable file set or verify it against an independently approved inventory."""

import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
import subprocess
import tempfile


FORMAT = "spt.file-inventory/1"
SHA = re.compile(r"[0-9a-f]{64}")
LIMIT = 1024 * 1024
SYSTEM = {"PATH": os.defpath, "LC_ALL": "C"}


def configure(parser, command):
    parser.add_argument("--input", type=Path, required=True, help="regular file or complete directory tree")
    if command == "inventory":
        parser.add_argument("--inspect", action="store_true", help="add file identification and bounded strings")
    else:
        parser.add_argument("--inventory", type=Path, required=True, help="sender's inventory.jsonl")
        parser.add_argument("--inventory-sha256", required=True, help="independently approved inventory digest")


def _name(value):
    if (not isinstance(value, str) or not value or "\\" in value or PureWindowsPath(value).drive
            or any(s in ("", ".", "..") for s in value.split("/"))
            or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF or ord(c) == 127 for c in value)):
        # Bytes that are not UTF-8 arrive as surrogates.
        raise ValueError(f"Unsupported path {value!r}. Use a relative UTF-8 path without backslashes, "
                         "traversal, drives or control characters.")
    return value


def _regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"Expected a regular file without links: {path}")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _snapshot(root):
    if root.resolve(strict=True) != root:
        raise ValueError("Choose an input without symbolic links or '..'.")
    scope = "directory" if root.is_dir() else "file"
    base = root if scope == "directory" else root.parent
    pending, files = [root], {}
    while pending:
        path = pending.pop()
        if stat.S_ISDIR(path.lstat().st_mode):
            # Unlike a glob, iterdir propagates unreadable-branch failures.
            pending.extend(path.iterdir())
        else:
            key = _name(path.relative_to(base).as_posix())
            files[key] = (path, _regular(path))
    if not files:
        raise ValueError("No regular files to inventory. Check the input directory.")
    return scope, files


def _open(path):
    return os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")


def _digest(path):
    with _open(path) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _identify(path, *flags):
    result = subprocess.run(["file", "-E", "-b", *flags, "--", str(path)], env=SYSTEM,
                            stdin=subprocess.DEVNULL, capture_output=True)
    value = result.stdout.decode("utf-8", errors="replace").strip()
    if result.returncode or not value:
        raise ValueError(f"file failed for {path}. Check the host file utility and magic database.")
    return value


def _extract(path, dest):
    # Keep complete lines up to both limits. Drain the pipe to check the worker's actual exit.
    truncated = False
    with dest.open("xb") as output, subprocess.Popen(
        ["strings", "-a", "-n", "6", "--", str(path)], env=SYSTEM,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as proc:
        left = LIMIT
        for _ in range(200):
            line = proc.stdout.readline(left + 1)
            if not line:
                break
            if len(line) > left:
                truncated = True
                break
            output.write(line)
            left -= len(line)
        while proc.stdout.read(65536):
            truncated = True
        if proc.wait():
            raise ValueError(f"strings failed for {path}. Check the host binutils installation.")
    return truncated


def _create(raw, scope, files, inspect):
    if inspect and not all(shutil.which(tool, path=SYSTEM["PATH"]) for tool in ("file", "strings")):
        raise ValueError("For --inspect install file with its magic database and GNU binutils, or omit --inspect.")
    inventory = raw / "inventory.jsonl"
    with inventory.open("x", encoding="utf-8") as stream:
        for number, key in enumerate(sorted(files), 1):
            path, stamp = files[key]
            row = dict(format=FORMAT, scope=scope, file_count=len(files), path=key,
                       size_bytes=stamp[2], sha256=_digest(path), mime_type=None, description=None,
                       strings_path=None, strings_truncated=False)
            if inspect:
                name = f"{number:06}.strings.txt"
                row.update(mime_type=_identify(path, "--mime-type"), description=_identify(path),
                           strings_path=name, strings_truncated=_extract(path, raw / name))
            line = json.dumps(row, sort_keys=True) + "\n"
            if len(line) > LIMIT:
                raise ValueError(f"Inventory row for {key} exceeds 1 MiB.")
            stream.write(line)
    return _digest(inventory)


def _unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("Duplicate JSON field in inventory.")
    return row


def _read(path, approved, scope):
    if not SHA.fullmatch(approved):
        raise ValueError("Supply the sender's independent lowercase SHA-256 for inventory.jsonl.")
    if path.resolve(strict=True) != path:
        raise ValueError("Choose an inventory without links or '..'.")
    stamp = _regular(path)
    if _digest(path) != approved:
        raise ValueError("Inventory digest mismatch. Check the approved receipt and transfer.")
    expected = {}
    count = None
    with _open(path) as stream:
        for number, line in enumerate(iter(lambda: stream.readline(LIMIT + 1), b""), 1):
            if len(line) > LIMIT or not line.endswith(b"\n"):
                raise ValueError(f"Invalid or incomplete inventory row {number}.")
            row = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
            if not isinstance(row, dict) or row.get("format") != FORMAT or row.get("scope") != scope:
                raise ValueError(f"Check the inventory format and input scope on row {number}.")
            key = _name(row.get("path"))
            if key in expected:
                raise ValueError(f"Duplicate inventory path: {key}")
            if number == 1:
                count = row.get("file_count")
            if (type(row.get("file_count")) is not int or row["file_count"] != count
                    or type(row.get("size_bytes")) is not int or row["size_bytes"] < 0
                    or not isinstance(row.get("sha256"), str) or not SHA.fullmatch(row["sha256"])):
                raise ValueError(f"Invalid inventory count, size or digest on row {number}.")
            if row.get("strings_path") is None:
                valid = all(row.get(k, "") is None for k in ("mime_type", "description", "strings_path"))
                valid = valid and row.get("strings_truncated") is False
            else:
                valid = all(isinstance(row.get(k), str) and row[k].strip() for k in ("mime_type", "description"))
                valid = (valid and row["strings_path"] == f"{number:06}.strings.txt"
                         and type(row.get("strings_truncated")) is bool)
            if not valid:
                raise ValueError(f"Invalid inspection metadata on inventory row {number}.")
            expected[key] = (row["size_bytes"], row["sha256"])
    if not expected or len(expected) != count or _regular(path) != stamp:
        raise ValueError("Empty, incomplete or changing inventory. Request a complete stable copy.")
    return expected


def _verify(args, scope, files):
    # Never open a path obtained from the transferred inventory.
    expected = _read(args.inventory.absolute(), args.inventory_sha256, scope)
    missing = expected.keys() - files.keys()
    extra = files.keys() - expected.keys()
    if missing:
        raise ValueError(f"Missing file: {min(missing)}")
    if extra:
        raise ValueError(f"Unexpected file: {min(extra)}")
    for key in sorted(files):
        path, stamp = files[key]
        size, digest = expected[key]
        if stamp[2] != size:
            raise ValueError(f"File size mismatch: {key}")
        if _digest(path) != digest:
            raise ValueError(f"File digest mismatch: {key}")
    return args.inventory_sha256


def execute(args, job):
    root = args.input.absolute()
    verifying = args.command == "verify"
    fields = dict(operation=args.command, file_count=0, total_bytes=0)
    if verifying:
        fields["verified"] = False
    else:
        fields["inspected"] = args.inspect
    try:
        scope, files = _snapshot(root)
        with tempfile.TemporaryDirectory(dir=job.results) as stage:
            raw = Path(stage) / "raw"
            raw.mkdir()
            digest = _verify(args, scope, files) if verifying else _create(raw, scope, files, args.inspect)
            if _snapshot(root) != (scope, files):
                raise ValueError("Input changed during the job. Retry with a stable copy.")
            raw.replace(job.raw)
    except (OSError, ValueError, RuntimeError) as exc:
        return job.finish(1, str(args.input), message=str(exc), **fields)
    fields.update(file_count=len(files), total_bytes=sum(stamp[2] for _, stamp in files.values()),
                  inventory_sha256=digest, scope=scope)
    if verifying:
        fields["verified"] = True
    job.log.write_text(f"{args.command} completed for {len(files)} file(s).\n", encoding="utf-8")
    gaps = []
    if not verifying and args.inspect:
        cut = sum(json.loads(line)["strings_truncated"] for line in (job.raw / "inventory.jsonl").open(encoding="utf-8"))
        if cut:
            gaps.append(job.emitter.job_answers.gap(
                "STRINGS_LEFT_OUT", "Files with more strings than were kept. strings_truncated in inventory.jsonl names them", count=cut))
    return job.finish(0, str(args.input), gaps=gaps, **fields)
