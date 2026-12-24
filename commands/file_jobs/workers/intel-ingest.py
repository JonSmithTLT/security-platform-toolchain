#!/usr/bin/env python3
"""Chunk offline intelligence files into portable JSONL records."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import stat
import sys
import tempfile
from collections import Counter
from pathlib import Path


SUPPORTED_SUFFIXES = {".txt", ".md", ".json", ".jsonl", ".csv", ".yml", ".yaml"}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def checked_mode(path: Path) -> int:
    mode = path.lstat().st_mode
    if stat.S_ISLNK(mode):
        raise ValueError(f"symbolic link in input: {path}")
    return mode


def iter_files(root: Path) -> tuple[list[Path], list[Path]]:
    """Return the files to read and the files of a type that this worker cannot read."""
    # Check ancestors first so an explicit path cannot select through a link.
    for parent in reversed(root.parents):
        checked_mode(parent)
    pending = [root]
    files, unsupported = [], []
    while pending:
        path = pending.pop()
        mode = checked_mode(path)
        if stat.S_ISDIR(mode):
            # iterdir propagates traversal errors that a recursive glob can hide.
            pending.extend(path.iterdir())
        elif stat.S_ISREG(mode):
            if path == root or path.suffix.lower() in SUPPORTED_SUFFIXES:
                files.append(path)
            else:
                unsupported.append(path)
        else:
            raise ValueError(f"expected a regular file or directory: {path}")
    return sorted(files), sorted(unsupported)


def by_type(paths: list[Path]) -> str:
    counts = Counter(path.suffix.lower() or "no extension" for path in paths)
    listed = [f"{count} {suffix}" for suffix, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]
    return ", ".join(listed[:10] + ["other types"] * (len(listed) > 10))


def chunks(text: str, size: int = 2400) -> list[str]:
    clean = "\n".join(line.rstrip() for line in text.splitlines()).strip()
    if not clean:
        return []
    return [clean[index:index + size] for index in range(0, len(clean), size)]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--chunks-out", required=True)
    parser.add_argument("--manifest-out", required=True)
    args = parser.parse_args()

    source = Path(args.input)
    chunks_out = Path(args.chunks_out)
    manifest_out = Path(args.manifest_out)
    chunks_out.parent.mkdir(parents=True, exist_ok=True)
    manifest_out.parent.mkdir(parents=True, exist_ok=True)

    if not args.dataset.strip() or not args.version.strip():
        raise ValueError("set a dataset and version")
    files, unsupported = iter_files(source)
    if not files:
        found = f", found only {by_type(unsupported)}" if unsupported else ""
        raise ValueError(f"no input files found, check the input mount and supported suffixes{found}")
    skipped = [{"path": str(path), "reason": "unsupported_type"} for path in unsupported]
    imported_at = utc_now()
    count = 0
    digest = hashlib.sha256()
    # Never publish a valid prefix if a later document is unreadable.
    with tempfile.TemporaryDirectory(dir=chunks_out.parent) as directory:
        staged = Path(directory) / "chunks.jsonl"
        with staged.open("wb") as out:
            for path in files:
                text = path.read_text(encoding="utf-8")
                before = count
                for ordinal, chunk in enumerate(chunks(text), start=1):
                    if not chunk.strip():
                        continue
                    record = {
                        "id": sha256_text(f"{args.dataset}|{args.version}|{path}|{ordinal}|{chunk}")[:24],
                        "dataset": args.dataset,
                        "dataset_version": args.version,
                        "imported_at": imported_at,
                        "source_path": str(path),
                        "chunk_index": ordinal,
                        "text": chunk,
                        "sha256": sha256_text(chunk),
                    }
                    row = (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
                    out.write(row)
                    digest.update(row)
                    count += 1
                if count == before:
                    skipped.append({"path": str(path), "reason": "no_text"})
        if count == 0:
            raise ValueError("no non-empty chunks in the selected input")
        manifest = {
            "schema_version": "1.0.0",
            "dataset": args.dataset,
            "dataset_version": args.version,
            "imported_at": imported_at,
            "input": str(source),
            "file_count": len(files),
            "skipped_count": len(skipped),
            "skipped_types": by_type([Path(item["path"]) for item in skipped]),
            "skipped_files": sorted(skipped, key=lambda item: item["path"]),
            "chunk_count": count,
            "chunks_sha256": digest.hexdigest(),
        }
        receipt = Path(directory) / "manifest.json"
        receipt.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        staged.replace(chunks_out)
        receipt.replace(manifest_out)
    if skipped:
        print(f"intel-ingest: left out {len(skipped)} files, see skipped_files in the manifest", file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print(f"intel-ingest: {exc}", file=sys.stderr)
        raise SystemExit(1)
