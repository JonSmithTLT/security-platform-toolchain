"""Write small finished exports like those of export-verbose, for tests and for the check of the servers."""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from commands import search_index  # noqa: E402

VARIABLE = {"type": {"name": "int", "path": "/int", "size": 4}, "storage": "EDI:4", "stack_offset": None,
            "source": "DEFAULT", "comment": None}


def function(name, address, code="", **changes):
    end = f"{int(address, 16) + 0x3f:08x}"
    return dict({
        "format": search_index.FORMAT, "kind": "function", "id": f"function:{address}", "name": name, "status": "complete",
        "address": address, "entry": address, "qualified_name": name, "namespace": None, "signature": f"int {name}(int channel)",
        "body": [{"start": address, "end": end}], "parameters": [dict(VARIABLE, name="channel")], "locals": [], "tags": [],
        "external": None, "comments": {"function": None, "repeatable": None, "listing": []},
        "disassembly": [{"address": address, "bytes": "c3", "text": "RET"}], "callees": [], "callers": [], "strings": [],
        "constants": [], "is_external": False, "thunk_target": None, "data_references": [], "decompiled": {"c": code, "signature": None, "error": None}}, **changes)


def text(value, address):
    return {"format": search_index.FORMAT, "kind": "string", "id": f"string:{address}", "name": "s_" + value.split()[0],
            "status": "complete", "address": address, "label": None, "data_type": {"name": "string", "path": "/string", "size": -1},
            "length": len(value), "value": value, "comments": {}, "references": []}


STATION = [
    function("readSensorValue", "00101000", "int readSensorValue(int channel)\n{\n  return adc[channel] * 0x1f40;\n}",
             constants=[{"hex": "0x1f40", "signed": 8000, "count": 1}]),
    function("station_report", "00101100", "void station_report(void)\n{\n  int v = readSensorValue(3);\n  printf(\"sensor lost\");\n}",
             strings=[{"from": "00101108", "address": "00102000", "value": "sensor lost"}],
             comments={"function": "Prints a warning when the probe fails.", "repeatable": None, "listing": []}),
    function("FUN_00101200", "00101200", "undefined FUN_00101200(void)\n{\n  return 0xffffffff;\n}",
             constants=[{"hex": "0xffffffff", "signed": -1, "count": 1}]),
    {"format": search_index.FORMAT, "kind": "data_type", "id": "data_type:/Station", "name": "Station", "status": "complete",
     "path": "/Station", "category": "/", "class": "structure", "size": 4, "description": None,
     "members": [{"offset": 0, "ordinal": 0, "name": "calibrationOffset", "type": None, "size": 4, "comment": "in millivolts"}]},
    text("sensor lost", "00102000"),
]


def export(folder, records=STATION, *, name="station", sha="a" * 64, revision=None, created="2026-01-01T00:00:00Z"):
    """Write what export-verbose writes, with one part per kind."""
    (folder / "records").mkdir(parents=True, exist_ok=True)
    parts, counts = [], {}
    for kind in ("data_type", "string", "global", "function"):
        rows = [row for row in records if row["kind"] == kind]
        data = "".join(json.dumps(row) + "\n" for row in rows).encode()
        path = f"records/{kind}-00001.jsonl"
        (folder / path).write_bytes(data)
        parts.append({"path": path, "kind": kind, "records": len(rows), "bytes": len(data),
                      "sha256": hashlib.sha256(data).hexdigest()})
        late = sum(row["status"] == "timed_out" for row in rows)
        counts[kind] = {"total": len(rows), "complete": len(rows) - late, "timed_out": late, "error": 0}
    source = revision and {"server": "lab", "repository": "Weather", "program_path": f"/v1/{name}", "revision": revision}
    (folder / "manifest.json").write_text(json.dumps({
        "format": search_index.FORMAT, "state": "complete", "created": created, "source": source,
        "program": {"name": name, "file_name": name, "sha256": None if revision else sha, "language": "x86:LE:64:default",
                    "compiler": "gcc", "analysis_timed_out": False},
        "tools": {"ghidra": "12.2"}, "kinds": list(counts), "counts": counts, "decompile_errors": [], "parts": parts}))
    return folder
