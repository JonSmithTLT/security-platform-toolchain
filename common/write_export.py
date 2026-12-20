"""Small producer helper for spt.export/1-draft. The caller owns the staging directory."""

import json
import subprocess
import sys
import tempfile
from itertools import groupby
from pathlib import Path

from .spt_export import InvalidExport, MAX_BYTES, MAX_FILES, MAX_JSON, MAX_RECORDS, require, verify


def encode(value):
    try:
        line = json.dumps(value, allow_nan=False, ensure_ascii=False, separators=(",", ":"))
        raw = (line + "\n").encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise InvalidExport("cannot encode JSON") from exc
    require(len(raw) <= MAX_JSON, "JSON exceeds local budget")
    return raw


def write_export(target, header, records, *, rows_per_part=500):
    """Write (record, original_bytes) pairs, checking the full result before handoff.

    Supply a new path under an existing, private, single-writer directory.
    The helper owns the parts list and evidence coordinates.
    """
    target = Path(target)
    if target.exists() or target.is_symlink():
        raise FileExistsError(target)
    job_id = header.get("job_id")
    require(isinstance(job_id, str) and job_id.strip() and len(job_id) <= 256 and "\0" not in job_id,
            "invalid job ID")
    require("parts" not in header, "writer owns parts")
    require(type(rows_per_part) is int and rows_per_part > 0, "invalid part size")
    with tempfile.TemporaryDirectory(dir=target.parent) as temporary:
        root = Path(temporary) / "snapshot"
        (root / "records").mkdir(parents=True)
        (root / "evidence").mkdir()
        parts = []
        total = 0
        evidence = "evidence/source.bin"
        with (root / evidence).open("xb") as source:
            batches = groupby(enumerate(records), key=lambda item: item[0] // rows_per_part)
            for number, batch in batches:
                require(len(parts) < MAX_FILES - 3, "too many parts")
                parts.append(f"records/{number + 1:06}.jsonl")
                with (root / parts[-1]).open("xb") as part:
                    for index, (record, original) in batch:
                        require(index < MAX_RECORDS, "too many records")
                        require("evidence" not in record, "writer owns evidence coordinates")
                        require(isinstance(original, bytes) and original, "expected evidence bytes")
                        span = {"path": evidence, "offset": source.tell(), "length": len(original)}
                        row = encode({**record, "evidence": span})
                        total += len(original) + len(row)
                        require(total <= MAX_BYTES, "snapshot exceeds local budget")
                        source.write(original)
                        part.write(row)

        (root / "spt-export.json").write_bytes(encode({**header, "parts": parts}))
        subprocess.run(
            [sys.executable, str(Path(__file__).with_name("emit-artifact-manifest.py")),
             "--artifacts-dir", str(root), "--job-id=" + job_id],
            capture_output=True, check=True, timeout=60,
        )
        result = verify(root)
        root.rename(target)
        return result
